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

Each (client address, backend) pair gets its own connected UDP socket to the
backend.  That mapping is how replies find the correct client even when many
clients use the same public port.  A consequence of ordinary UDP proxying is
that a backend sees this process's local ephemeral socket, not the original
client IP; preserving the client IP on the wire would require transparent
proxying and special routing, which is outside this script's contract.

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
from dataclasses import dataclass


DEFAULT_CONFIG = "/etc/vps-autoscript/udp53.json"

DNS_HEADER = struct.Struct("!HHHHHH")
DNS_TYPE_TXT = 16
DNS_CLASS_IN = 1

MAX_DATAGRAM = 65535
MAX_MAPPINGS = 4096
IDLE_TIMEOUTS = {
    # A DNS exchange should be over long before a minute, even through a
    # slow recursive resolver.  Keeping these briefly limits state held for
    # one-off or spoofed source addresses.
    "dnstt": 60.0,
    # QUIC connections can be quiet between bursts.  Five minutes avoids
    # changing the backend-side source port underneath an idle-but-live
    # Hysteria2 connection too aggressively.
    "hysteria": 300.0,
}
CLEANUP_INTERVAL = 5.0
# Drain a ready socket in a bounded batch.  This reduces selector overhead
# under load without letting one busy client starve every other socket.
MAX_PACKETS_PER_EVENT = 64

# Request generous kernel buffers; the kernel silently caps these at its own
# sysctl limits.  The listener aggregates all clients, so it gets more than
# an individual per-client backend socket.
LISTEN_BUFFER = 4 * 1024 * 1024
BACKEND_BUFFER = 512 * 1024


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
    key: tuple
    client_address: tuple
    backend_name: str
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
    """Return ``(qname, qtype, qclass)`` for a strict DNS query, else None.

    ``None`` means only "not a DNS query under this contract"; the caller
    treats such datagrams as Hysteria2/QUIC.  A return value means the
    datagram really is a DNS query, after which the caller either forwards
    the narrow DNSTT case or drops it -- it is never sent to Hysteria2.

    Contract checks: at least a header, QR=0, opcode=0, TC=0, Z=0,
    qdcount=1, ancount=0, nscount=0, arcount<=1, an uncompressed qname
    with 1-63 byte alphanumeric/hyphen/underscore labels and a total wire
    length of at most 255 bytes, followed by qtype and qclass.
    """
    if len(data) < DNS_HEADER.size:
        return None

    _query_id, flags, qdcount, ancount, nscount, arcount = DNS_HEADER.unpack_from(data)

    if flags & 0x8000:  # QR: this is a response, not a query.
        return None
    if flags & 0x7800:  # Opcode must be a standard query (0).
        return None
    if flags & 0x0200:  # TC: a truncated UDP query is not usable here.
        return None
    if flags & 0x0040:  # Z: the reserved bit must be zero.
        # Only the single reserved Z bit is tested.  The neighbouring AD
        # and CD bits are legitimately used by modern resolvers, so
        # rejecting them would break real DNSTT traffic for no gain.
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
        # Test ASCII ranges directly: str.isalnum() would also accept
        # non-ASCII letters, which are not valid in these labels.
        if not all(
            byte in b"-_"
            or 0x30 <= byte <= 0x39  # 0-9
            or 0x41 <= byte <= 0x5A  # A-Z
            or 0x61 <= byte <= 0x7A  # a-z
            for byte in label
        ):
            return None
        labels.append(label.decode("ascii").lower())

    # Wire length of the qname, including length bytes and the root zero.
    if offset - DNS_HEADER.size > 255:
        return None
    if offset + 4 > len(data):  # qtype and qclass must both be present.
        return None
    qtype, qclass = struct.unpack_from("!HH", data, offset)
    return ".".join(labels), qtype, qclass


def classify(data, zone):
    """Return ``"dnstt"``, ``"hysteria"``, or ``None`` to drop."""
    query = parse_dns_query(data)
    if query is None:
        return "hysteria"

    qname, qtype, qclass = query
    if (
        zone
        and qtype == DNS_TYPE_TXT
        and qclass == DNS_CLASS_IN
        and (qname == zone or qname.endswith("." + zone))
    ):
        return "dnstt"

    # Any other DNS query -- another domain, another record type, or no
    # configured zone at all -- is dropped without a reply.  Replying or
    # forwarding would turn UDP 53 into a resolver/reflector for strangers.
    return None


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
        self.mappings = {}  # (client_address, backend_name) -> Mapping
        self.running = True
        self.counts = {"dnstt": 0, "hysteria": 0, "dropped_dns": 0, "replies": 0}

        self.listener = socket.socket(config["family"], socket.SOCK_DGRAM)
        set_buffers(self.listener, LISTEN_BUFFER)
        self.listener.bind((config["listen_ip"], config["listen_port"]))
        self.listener.setblocking(False)
        self.selector.register(self.listener, selectors.EVENT_READ, None)

    def debug_log(self, message):
        if self.debug:
            log(message)

    def stop(self, signum, _frame):
        # Only set a flag here.  Doing socket work inside a signal handler
        # invites re-entrancy problems; the loop notices within a second
        # and shuts down through the normal path.
        self.running = False
        self.debug_log(f"received signal {signum}")

    # -- mapping lifecycle -------------------------------------------------

    def close_mapping(self, mapping):
        self.mappings.pop(mapping.key, None)
        try:
            self.selector.unregister(mapping.sock)
        except (KeyError, ValueError, OSError):
            pass
        try:
            mapping.sock.close()
        except OSError:
            pass

    def get_mapping(self, client_address, backend_name, now):
        key = (client_address, backend_name)
        mapping = self.mappings.get(key)
        if mapping is not None:
            return mapping

        if len(self.mappings) >= MAX_MAPPINGS:
            # Bounded state is essential on a public UDP port, where source
            # addresses can be spoofed cheaply.  Evicting the least recently
            # used mapping keeps memory and file descriptors sane; a live
            # client that was evicted simply gets a fresh mapping (and a new
            # backend-side port) on its next datagram.
            oldest = min(self.mappings.values(), key=lambda item: item.last_seen)
            self.debug_log(f"mapping cap reached, evicting {oldest.key!r}")
            self.close_mapping(oldest)

        backend = self.config["backends"][backend_name]
        sock = socket.socket(backend.family, socket.SOCK_DGRAM)
        try:
            set_buffers(sock, BACKEND_BUFFER)
            # connect() on UDP sends nothing; it fixes the peer so the
            # kernel delivers only this backend's replies to this socket
            # and plain send()/recv() can be used.
            sock.connect(backend.address)
            sock.setblocking(False)
            mapping = Mapping(key, client_address, backend_name, sock, now)
            self.selector.register(sock, selectors.EVENT_READ, mapping)
        except Exception:
            sock.close()
            raise
        self.mappings[key] = mapping
        return mapping

    def cleanup(self, now):
        expired = [
            mapping
            for mapping in self.mappings.values()
            if now - mapping.last_seen >= IDLE_TIMEOUTS[mapping.backend_name]
        ]
        for mapping in expired:
            self.close_mapping(mapping)

    # -- packet paths ------------------------------------------------------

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

            backend_name = classify(data, self.config["zone"])
            if backend_name is None:
                self.counts["dropped_dns"] += 1
                self.debug_log(f"dropped DNS query from {client_address}")
                continue

            now = time.monotonic()
            try:
                mapping = self.get_mapping(client_address, backend_name, now)
                mapping.sock.send(data)
            except (BlockingIOError, InterruptedError):
                continue  # UDP has no delivery promise; the client retries.
            except OSError as exc:
                # Includes ECONNREFUSED when a backend is briefly down.
                # Keep the mapping: the error is consumed once, and a later
                # datagram can succeed after the backend restarts.
                self.debug_log(f"send to {backend_name} failed: {exc}")
                continue
            mapping.last_seen = now
            self.counts[backend_name] += 1
            self.debug_log(
                f"{client_address} -> {backend_name} ({len(data)} bytes)"
            )

    def handle_backend(self, mapping):
        for _ in range(MAX_PACKETS_PER_EVENT):
            # The mapping may have been evicted or expired while this batch
            # of selector events was being processed.
            if self.mappings.get(mapping.key) is not mapping:
                return
            try:
                data = mapping.sock.recv(MAX_DATAGRAM)
            except (BlockingIOError, InterruptedError):
                return
            except OSError as exc:
                self.debug_log(f"recv from {mapping.backend_name} failed: {exc}")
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
            mapping.last_seen = time.monotonic()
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
        f"dropped_dns={mux.counts['dropped_dns']}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
