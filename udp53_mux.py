#!/usr/bin/env python3
"""Share one UDP port (normally 53) between DNSTT and Hysteria2.

Why this exists
---------------
Both services are useful on UDP 53, but only one process can bind a given
address and port.  This small multiplexer owns the public socket and decides,
for every datagram, which local backend should receive it:

* A strictly validated DNS *query* for a TXT record in the configured DNSTT
  zone goes to DNSTT.
* Every other strictly validated DNS query is dropped.  In particular, this
  program is never a general DNS resolver and never forwards arbitrary DNS
  questions anywhere, so it cannot be used as an open resolver/amplifier.
* Anything that is not a strictly validated DNS query goes to Hysteria2,
  whose traffic is QUIC rather than DNS.

The strict DNS check matters.  A loose check (for example, only looking at
the packet length) would eventually misclassify QUIC, and forwarding all
DNS-looking traffic would expose an unwanted DNS service.  Conversely, the
checks here follow the fixed contract for this script and allow the one
additional record normally used by EDNS0, so ordinary recursive resolvers
carrying DNSTT queries are not rejected merely for sending an OPT record.

Addressing
----------
The listener binds only the configured ``listen_ip``.  It deliberately does
not bind the wildcard address: on Ubuntu, systemd-resolved commonly owns
127.0.0.53:53, while the public address can still be bound separately.

Hysteria2 keeps one connected UDP socket per client address, because a QUIC
connection needs a stable backend-side port and there are few of them.  DNSTT
is the opposite shape: a recursive resolver uses a fresh source port per
query (one phone was measured at about 655 queries a second, with about
1,700 sockets live), and its session is named by a ClientID inside the query,
not by address.  So DNSTT shares one connected socket, and replies find their
client through a pending table: the DNS transaction ID is rewritten to one
that is unique among pending queries, the original ID, client and question
are remembered for a few seconds, and a reply is delivered only if its ID is
still pending and its question matches.  Measured on a 1-vCPU VPS, that plus
the C-speed validation below cut mux CPU per DNSTT exchange from 429 to
243 microseconds and removed the loopback conntrack entry every query used
to make.  A consequence of ordinary UDP proxying either way is that a
backend sees this process's local ephemeral socket, not the original client
IP; preserving the client IP on the wire would require transparent proxying
and special routing, which is outside this script's contract.

Only the Python 3 standard library is used.  The event loop is single
threaded and bounded, which is intentional for a small 1-vCPU VPS.

Configuration (JSON, path from argv[1]):
    {
      "listen_ip": "1.2.3.4",
      "listen_port": 53,
      "zone": "t.example.com",
      "dnstt": "127.0.0.1:10053",
      "hysteria": "127.0.0.1:443"
    }

``zone`` may be empty; DNS queries are then all dropped and non-DNS traffic
still reaches Hysteria2.
"""

import argparse
import ipaddress
import json
import selectors
import signal
import socket
import struct
import sys
import time
from collections import OrderedDict
from dataclasses import dataclass


DEFAULT_CONFIG = "/etc/vps-autoscript/udp53.json"

DNS_HEADER = struct.Struct("!HHHHHH")
DNS_TYPE_TXT = 16
DNS_CLASS_IN = 1

MAX_DATAGRAM = 65535
MAX_MAPPINGS = 4096
# QUIC connections can be quiet between bursts.  Five minutes avoids
# changing the backend-side source port underneath an idle-but-live
# Hysteria2 connection too aggressively.
HYSTERIA_IDLE_TIMEOUT = 300.0
# dnstt-server holds a query at most 1 s (upstream maxResponseDelay)
# before answering, so 5 s is a real margin over any reply this table
# will ever match; a resolver retrying later sends a fresh query, which
# DNSTT does not care about (its session is named inside the query).
DNSTT_PENDING_TIMEOUT = 5.0
# Bounded state is essential on a public UDP port, where source
# addresses can be spoofed cheaply.  At 655 queries a second and a
# 1 s server hold, live pending is in the hundreds, so half the
# 16-bit ID space is ample and always leaves a free ID to allocate.
MAX_DNSTT_PENDING = 32768
# 1 s, so pending and idle state is reaped near its timeout, not late.
CLEANUP_INTERVAL = 1.0
# Drain a ready socket in a bounded batch.  This reduces selector overhead
# under load without letting one busy client starve every other socket.
MAX_PACKETS_PER_EVENT = 64

# Request generous kernel buffers; the kernel silently caps these at its own
# sysctl limits.  The listener and the one DNSTT socket each aggregate all
# clients, so they get more than a per-client Hysteria2 socket.
LISTEN_BUFFER = 4 * 1024 * 1024
BACKEND_BUFFER = 512 * 1024

# The label bytes the strict contract allows, for translate() below.
# ASCII ranges, spelled out: str.isalnum() would also accept non-ASCII
# letters, which are not valid in these labels.
_LABEL_BYTES = (b"-_0123456789"
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")


def log(message):
    """Write one sparing operational line to stderr (journald-friendly)."""
    print(f"udp53_mux: {message}", file=sys.stderr, flush=True)


@dataclass
class Backend:
    name: str
    family: int
    address: tuple
    display: str


@dataclass
class Mapping:
    # Hysteria2 only; DNSTT has no per-client socket to map.
    client_address: tuple
    sock: socket.socket
    last_seen: float


def parse_backend(name, value):
    """Resolve a configured ``host:port`` (or ``[ipv6]:port``) once.

    Resolving at startup, rather than per packet, keeps DNS lookups out of
    the hot path and makes a bad configuration fail immediately and visibly.
    The normal configuration uses loopback literals anyway.
    """
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a 'host:port' string")
    value = value.strip()

    if value.startswith("["):
        closing = value.find("]")
        if closing < 0 or closing + 2 > len(value) or value[closing + 1] != ":":
            raise ValueError(f"{name} must be 'host:port' or '[ipv6]:port'")
        host = value[1:closing]
        port_text = value[closing + 2:]
    else:
        host, separator, port_text = value.rpartition(":")
        if not separator or not host:
            raise ValueError(f"{name} must be a 'host:port' string")

    try:
        port = int(port_text)
    except ValueError:
        raise ValueError(f"{name} has a non-numeric port: {value!r}") from None
    if not 1 <= port <= 65535:
        raise ValueError(f"{name} port is out of range: {port}")

    try:
        results = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)
    except socket.gaierror as exc:
        raise ValueError(f"cannot resolve {name} backend {value!r}: {exc}") from exc
    if not results:
        raise ValueError(f"cannot resolve {name} backend {value!r}")

    family, _socktype, _proto, _canonname, address = results[0]
    return Backend(name=name, family=family, address=address, display=value)


def normalise_zone(value):
    """Return the lower-case zone without a trailing dot, or ``""``.

    DNS names are case-insensitive and resolvers may randomise letter case,
    so comparison is done in lower case while the original datagram bytes
    are forwarded unchanged.
    """
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError("zone must be a string")
    zone = value.strip().rstrip(".").lower()
    if not zone:
        return ""

    labels = zone.split(".")
    # Wire length: one length byte per label, the labels, and the root zero.
    if sum(len(label) + 1 for label in labels) + 1 > 255:
        raise ValueError("zone is longer than 255 bytes on the wire")
    for label in labels:
        if not 1 <= len(label) <= 63 or not all(
            char.isascii() and (char.isalnum() or char in "-_")
            for char in label
        ):
            raise ValueError(f"invalid zone: {value!r}")
    return zone


def load_config(path):
    with open(path, "r", encoding="utf-8") as handle:
        raw = json.load(handle)
    if not isinstance(raw, dict):
        raise ValueError("config must be a JSON object")

    listen_ip = raw.get("listen_ip")
    if not isinstance(listen_ip, str) or not listen_ip.strip():
        raise ValueError("listen_ip is required")
    listen_ip = listen_ip.strip()
    try:
        parsed_ip = ipaddress.ip_address(listen_ip)
    except ValueError:
        raise ValueError(f"listen_ip is not an IP address: {listen_ip!r}") from None
    if parsed_ip.is_unspecified:
        # Refuse 0.0.0.0 / :: rather than quietly colliding with
        # systemd-resolved or exposing interfaces the operator did not name.
        raise ValueError("listen_ip must be a specific address, not the wildcard")

    try:
        listen_port = int(raw.get("listen_port", 53))
    except (TypeError, ValueError):
        raise ValueError("listen_port must be a number") from None
    if not 1 <= listen_port <= 65535:
        raise ValueError(f"listen_port is out of range: {listen_port}")

    return {
        "listen_ip": listen_ip,
        "family": socket.AF_INET6 if parsed_ip.version == 6 else socket.AF_INET,
        "listen_port": listen_port,
        "zone": normalise_zone(raw.get("zone", "")),
        "backends": {
            "dnstt": parse_backend("dnstt", raw.get("dnstt", "127.0.0.1:10053")),
            "hysteria": parse_backend(
                "hysteria", raw.get("hysteria", "127.0.0.1:443")
            ),
        },
    }


def parse_dns_query(data):
    """Return ``(labels, qtype, qclass, question)``, else None.

    ``labels`` are the lower-case qname labels as bytes and ``question``
    is the wire question (qname, qtype, qclass) exactly as received.
    ``None`` means only "not a DNS query under this contract"; the caller
    treats such datagrams as Hysteria2/QUIC.  A return value means the
    datagram really is a DNS query, after which the caller either forwards
    the narrow DNSTT case or drops it -- it is never sent to Hysteria2.

    Contract checks, unchanged from the readable per-byte version this
    replaced: at least a header, QR=0, opcode=0, TC=0, Z=0, qdcount=1,
    ancount=0, nscount=0, arcount<=1, an uncompressed qname with 1-63
    byte alphanumeric/hyphen/underscore labels and a total wire length
    of at most 255 bytes, followed by qtype and qclass.  The checks are
    written at C speed (one flags mask, translate() per label, labels
    kept as bytes) because this runs per query on a 1-vCPU box: the
    per-byte generator plus decode/lower/join measured about 70
    microseconds a query there, this about 11-13, with no classification
    difference over the equivalence cases in the tests.
    """
    if len(data) < DNS_HEADER.size:
        return None

    _query_id, flags, qdcount, ancount, nscount, arcount = DNS_HEADER.unpack_from(data)

    # QR (a response), opcode (not a standard query), TC (a truncated
    # UDP query is not usable here) and the single reserved Z bit, in
    # one mask.  Only Z is tested of its neighbours: AD and CD are
    # legitimately used by modern resolvers, so rejecting them would
    # break real DNSTT traffic for no gain.
    if flags & 0xFA40:
        return None
    if qdcount != 1 or ancount != 0 or nscount != 0 or arcount > 1:
        # arcount may be 1 for the EDNS0 OPT record most resolvers send.
        return None

    offset = DNS_HEADER.size
    labels = []
    while True:
        if offset >= len(data):
            return None
        length = data[offset]
        offset += 1
        if length == 0:  # Root label: end of the name.
            break
        if length > 63:
            # This also rejects compression pointers (top two bits set)
            # and the other reserved label types.  A question name in a
            # genuine query has nothing earlier to point back to.
            return None
        if offset + length > len(data):
            return None
        label = data[offset:offset + length]
        offset += length
        if label.translate(None, _LABEL_BYTES):
            return None  # a byte outside the allowed set survived
        labels.append(label.lower())

    # Wire length of the qname, including length bytes and the root zero.
    if offset - DNS_HEADER.size > 255:
        return None
    if offset + 4 > len(data):  # qtype and qclass must both be present.
        return None
    qtype, qclass = struct.unpack_from("!HH", data, offset)
    return labels, qtype, qclass, data[DNS_HEADER.size:offset + 4]


def zone_labels(zone):
    """The configured zone as lower-case byte labels, cached once.

    ``[]`` for no zone.  normalise_zone has already validated and
    lower-cased the text, so this is only the split, done at startup
    instead of per query.
    """
    return [label.encode("ascii") for label in zone.split(".")] if zone else []


def classify(data, zone):
    """Return ``(backend, question)``: ``"dnstt"``, ``"hysteria"`` or None.

    ``zone`` is zone_labels() output.  ``question`` is the wire question
    for a DNSTT query (the pending table matches the reply against it)
    and None otherwise.
    """
    query = parse_dns_query(data)
    if query is None:
        return "hysteria", None

    labels, qtype, qclass, question = query
    if (
        zone
        and qtype == DNS_TYPE_TXT
        and qclass == DNS_CLASS_IN
        and labels[-len(zone):] == zone
    ):
        return "dnstt", question

    # Any other DNS query -- another domain, another record type, or no
    # configured zone at all -- is dropped without a reply.  Replying or
    # forwarding would turn UDP 53 into a resolver/reflector for strangers.
    return None, None


def set_buffers(sock, size):
    for option in (socket.SO_RCVBUF, socket.SO_SNDBUF):
        try:
            sock.setsockopt(socket.SOL_SOCKET, option, size)
        except OSError:
            pass  # Buffer sizing is an optimisation, never a reason to die.


class Mux:
    def __init__(self, config, debug=False):
        self.config = config
        self.debug = debug
        self.selector = selectors.DefaultSelector()
        self.zone = zone_labels(config["zone"])
        self.mappings = {}  # client_address -> Hysteria2 Mapping
        # The same mappings again, least recently used first, so touch
        # and eviction at the cap are O(1) instead of a scan.
        self.lru = OrderedDict()
        # Rewritten DNS ID -> (client, original ID bytes, lower-case
        # wire question, expiry), oldest first.  Insertion order is
        # expiry order, so reaping and cap eviction read only the head.
        self.pending = OrderedDict()
        self.next_dnstt_id = 0
        self.running = True
        self.counts = {"dnstt": 0, "hysteria": 0, "dropped_dns": 0,
                       "replies": 0, "stale_replies": 0}

        self.listener = socket.socket(config["family"], socket.SOCK_DGRAM)
        set_buffers(self.listener, LISTEN_BUFFER)
        self.listener.bind((config["listen_ip"], config["listen_port"]))
        self.listener.setblocking(False)
        self.selector.register(self.listener, selectors.EVENT_READ, None)

        # The one DNSTT socket.  connect() on UDP sends nothing, so this
        # is fine while DNSTT is switched off; it fixes the peer so the
        # kernel delivers only that backend's replies here.
        backend = config["backends"]["dnstt"]
        self.dnstt_sock = socket.socket(backend.family, socket.SOCK_DGRAM)
        set_buffers(self.dnstt_sock, LISTEN_BUFFER)
        self.dnstt_sock.connect(backend.address)
        self.dnstt_sock.setblocking(False)
        self.selector.register(self.dnstt_sock, selectors.EVENT_READ, "dnstt")

    def debug_log(self, message):
        if self.debug:
            log(message)

    def stop(self, signum, _frame):
        # Only set a flag here.  Doing socket work inside a signal handler
        # invites re-entrancy problems; the loop notices within a second
        # and shuts down through the normal path.
        self.running = False
        self.debug_log(f"received signal {signum}")

    # -- Hysteria2 mapping lifecycle --------------------------------------

    def touch(self, mapping, now):
        """Mark traffic on a mapping, in either direction."""
        mapping.last_seen = now
        if mapping.client_address in self.lru:
            self.lru.move_to_end(mapping.client_address)

    def close_mapping(self, mapping):
        self.mappings.pop(mapping.client_address, None)
        self.lru.pop(mapping.client_address, None)
        try:
            self.selector.unregister(mapping.sock)
        except (KeyError, ValueError, OSError):
            pass
        try:
            mapping.sock.close()
        except OSError:
            pass

    def get_mapping(self, client_address, now):
        mapping = self.mappings.get(client_address)
        if mapping is not None:
            return mapping

        if len(self.mappings) >= MAX_MAPPINGS:
            # Bounded state is essential on a public UDP port, where
            # source addresses can be spoofed cheaply.  Evict the least
            # recently used mapping: the head of an OrderedDict, O(1).
            # DNSTT cannot reach this cap at all any more -- it has no
            # per-query socket -- so a DNS flood can no longer evict a
            # live QUIC connection, which the old shared cap had to be
            # carefully ordered to prevent.
            oldest = next(iter(self.lru.values()))
            if self.debug:
                self.debug_log(
                    f"mapping cap reached, evicting {oldest.client_address!r}")
            self.close_mapping(oldest)

        backend = self.config["backends"]["hysteria"]
        sock = socket.socket(backend.family, socket.SOCK_DGRAM)
        try:
            set_buffers(sock, BACKEND_BUFFER)
            sock.connect(backend.address)
            sock.setblocking(False)
            mapping = Mapping(client_address, sock, now)
            self.selector.register(sock, selectors.EVENT_READ, mapping)
        except Exception:
            sock.close()
            raise
        self.mappings[client_address] = mapping
        self.lru[client_address] = mapping
        return mapping

    def cleanup(self, now):
        expired = [
            mapping
            for mapping in self.mappings.values()
            if now - mapping.last_seen >= HYSTERIA_IDLE_TIMEOUT
        ]
        for mapping in expired:
            self.close_mapping(mapping)
        while self.pending:
            _client, _original, _question, expiry = \
                next(iter(self.pending.values()))
            if expiry > now:
                break
            self.pending.popitem(last=False)

    # -- packet paths ------------------------------------------------------

    def forward_dnstt(self, data, client_address, question, now):
        """Send one query on the shared socket; True when it went out."""
        if len(self.pending) >= MAX_DNSTT_PENDING:
            # A spoofed-source flood evicts its own oldest query, whose
            # reply then counts as stale and is dropped; state and the
            # ID space stay bounded either way.
            self.pending.popitem(last=False)
        query_id = self.next_dnstt_id
        while query_id in self.pending:  # never reuse a pending ID
            query_id = (query_id + 1) & 0xFFFF
        self.next_dnstt_id = (query_id + 1) & 0xFFFF
        self.pending[query_id] = (client_address, data[:2],
                                  question.lower(),
                                  now + DNSTT_PENDING_TIMEOUT)
        packet = query_id.to_bytes(2, "big") + data[2:]
        try:
            self.dnstt_sock.send(packet)
        except ConnectionRefusedError:
            # A connected UDP socket reports the ICMP refusal of an
            # earlier datagram once, here, and this packet did not go
            # out.  Consume it and send once more, so a backend that
            # was briefly down or has just restarted never poisons the
            # shared socket -- or eats the first query after it returns.
            try:
                self.dnstt_sock.send(packet)
            except OSError as exc:
                self.pending.pop(query_id, None)
                self.debug_log(f"send to dnstt failed: {exc}")
                return False
        except OSError as exc:
            self.pending.pop(query_id, None)
            self.debug_log(f"send to dnstt failed: {exc}")
            return False
        return True

    def handle_listener(self):
        for _ in range(MAX_PACKETS_PER_EVENT):
            try:
                data, client_address = self.listener.recvfrom(MAX_DATAGRAM)
            except (BlockingIOError, InterruptedError):
                return
            except OSError as exc:
                # One bad datagram or a transient kernel error must not take
                # down both tunnel services.
                self.debug_log(f"listener recv error: {exc}")
                return
            if not data:
                continue

            backend_name, question = classify(data, self.zone)
            if backend_name is None:
                self.counts["dropped_dns"] += 1
                if self.debug:
                    self.debug_log(f"dropped DNS query from {client_address}")
                continue

            now = time.monotonic()
            if backend_name == "dnstt":
                if not self.forward_dnstt(data, client_address, question, now):
                    continue  # UDP has no delivery promise; client retries
            else:
                try:
                    mapping = self.get_mapping(client_address, now)
                    mapping.sock.send(data)
                except (BlockingIOError, InterruptedError):
                    continue
                except OSError as exc:
                    # Includes ECONNREFUSED when a backend is briefly down.
                    # Keep the mapping: the error is consumed once, and a
                    # later datagram can succeed after the backend restarts.
                    self.debug_log(f"send to hysteria failed: {exc}")
                    continue
                self.touch(mapping, now)
            self.counts[backend_name] += 1
            if self.debug:  # never format a string per packet when off
                self.debug_log(
                    f"{client_address} -> {backend_name} ({len(data)} bytes)"
                )

    def handle_dnstt(self):
        for _ in range(MAX_PACKETS_PER_EVENT):
            try:
                data = self.dnstt_sock.recv(MAX_DATAGRAM)
            except (BlockingIOError, InterruptedError):
                return
            except ConnectionRefusedError:
                continue  # consumed once; the socket itself is fine
            except OSError as exc:
                self.debug_log(f"recv from dnstt failed: {exc}")
                return
            if len(data) < DNS_HEADER.size:
                self.counts["stale_replies"] += 1
                continue
            query_id = int.from_bytes(data[:2], "big")
            entry = self.pending.get(query_id)
            if entry is None:
                # Late, duplicate, evicted or never ours.  Dropping is
                # the whole point of the table: a resolver only ever
                # gets an answer to a query it is still waiting on.
                self.counts["stale_replies"] += 1
                continue
            client_address, original, question, expiry = entry
            if data[DNS_HEADER.size:DNS_HEADER.size + len(question)] \
                    .lower() != question:
                # dnstt-server echoes the question exactly, FORMERR
                # included (checked against the pinned binary), so a
                # mismatch is a stale ID collision, not this query's
                # answer.  Keep the pending entry: its real reply may
                # still be coming.
                self.counts["stale_replies"] += 1
                continue
            del self.pending[query_id]
            if expiry <= time.monotonic():
                self.counts["stale_replies"] += 1
                continue
            try:
                self.listener.sendto(original + data[2:], client_address)
            except OSError as exc:
                self.debug_log(f"reply to {client_address} failed: {exc}")
                continue
            self.counts["replies"] += 1

    def handle_backend(self, mapping):
        for _ in range(MAX_PACKETS_PER_EVENT):
            # The mapping may have been evicted or expired while this batch
            # of selector events was being processed.
            if self.mappings.get(mapping.client_address) is not mapping:
                return
            try:
                data = mapping.sock.recv(MAX_DATAGRAM)
            except (BlockingIOError, InterruptedError):
                return
            except OSError as exc:
                self.debug_log(f"recv from hysteria failed: {exc}")
                return
            if not data:
                continue
            try:
                self.listener.sendto(data, mapping.client_address)
            except (BlockingIOError, InterruptedError):
                continue
            except OSError as exc:
                self.debug_log(f"reply to {mapping.client_address} failed: {exc}")
                continue
            self.touch(mapping, time.monotonic())
            self.counts["replies"] += 1

    # -- main loop ---------------------------------------------------------

    def run(self):
        next_cleanup = time.monotonic() + CLEANUP_INTERVAL
        try:
            while self.running:
                # A one-second ceiling makes SIGTERM prompt even when the
                # signal arrives while select() is waiting.
                try:
                    events = self.selector.select(timeout=1.0)
                except (InterruptedError, OSError) as exc:
                    self.debug_log(f"selector error: {exc}")
                    events = []
                for key, _mask in events:
                    if key.data is None:
                        self.handle_listener()
                    elif key.data == "dnstt":
                        self.handle_dnstt()
                    else:
                        self.handle_backend(key.data)

                now = time.monotonic()
                if now >= next_cleanup:
                    self.cleanup(now)
                    next_cleanup = now + CLEANUP_INTERVAL
        finally:
            for mapping in list(self.mappings.values()):
                self.close_mapping(mapping)
            try:
                self.selector.unregister(self.listener)
            except (KeyError, ValueError, OSError):
                pass
            self.listener.close()
            self.dnstt_sock.close()
            self.selector.close()


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Multiplex DNSTT and Hysteria2 on one UDP port."
    )
    parser.add_argument(
        "config",
        nargs="?",
        default=DEFAULT_CONFIG,
        help=f"JSON config path (default: {DEFAULT_CONFIG})",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="log every forwarded/dropped datagram (off by default)",
    )
    args = parser.parse_args(argv)

    try:
        config = load_config(args.config)
        mux = Mux(config, debug=args.debug)
    except (OSError, ValueError) as exc:
        log(f"cannot start: {exc}")
        return 1

    signal.signal(signal.SIGTERM, mux.stop)
    signal.signal(signal.SIGINT, mux.stop)

    backends = config["backends"]
    log(
        f"listening on {config['listen_ip']}:{config['listen_port']} UDP; "
        f"zone={config['zone'] or '(none)'}; "
        f"dnstt={backends['dnstt'].display}; "
        f"hysteria={backends['hysteria'].display}"
    )
    mux.run()
    log(
        "stopped; forwarded "
        f"dnstt={mux.counts['dnstt']} hysteria={mux.counts['hysteria']} "
        f"replies={mux.counts['replies']} "
        f"dropped_dns={mux.counts['dropped_dns']} "
        f"stale_replies={mux.counts['stale_replies']}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
