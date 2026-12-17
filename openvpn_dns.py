#!/usr/bin/env python3
"""DNS for OpenVPN clients, bound only to the tunnel gateways.

Why this exists
---------------
The web panel and the other script services live on the same public
IP as the OpenVPN server itself.  Injector apps (HTTP Custom and
friends) silently drop inner tunnel packets addressed to their own
server IP unless the imported profile carries
``allow-recursive-routing`` -- and some apps strip or ignore that
profile line, while a server-pushed copy is rejected outright
("cannot be used in this context ([PUSH-OPTIONS])").  So the panel
never loads while connected, through no fault of the panel.

The server-side fix is naming, not routing: OpenVPN pushes this
resolver (the tunnel gateway, 10.8.0.1 / 10.9.0.1) as the client's
DNS server, and this program answers the script's own domain with
the gateway address.  The browser then connects to the gateway
inside the tunnel -- a different IP from the public server address,
so no recursive-routing permission is needed -- and the panel,
which listens on every interface, answers there with the same
certificate (the name in the URL never changed).  Every other name
is forwarded to public upstreams exactly as the old pushed
1.1.1.1 / 8.8.8.8 did, including subdomains of the script domain
(the DNSTT delegation lives under one).

Safety shape
------------
* Sockets bind only the two tunnel gateway addresses, never a
  public or wildcard address, and queries are answered only from
  inside the matching tunnel subnet.  This is not an open resolver
  and cannot be reached from the internet.
* The public UDP 53 multiplexer (DNSTT/Hysteria2) is untouched:
  different addresses, different process.
* Pending forwarded queries are bounded and expire; replies are
  matched by rewritten transaction ID and question before delivery.
* Only the Python 3.7+ standard library is used.

Configuration (JSON, path from argv[1]):
    {
      "domain": "example.com",
      "listeners": [
        {"address": "10.8.0.1", "network": "10.8.0.0/24"},
        {"address": "10.9.0.1", "network": "10.9.0.0/24"}
      ],
      "upstreams": ["1.1.1.1", "8.8.8.8"],
      "port": 53
    }
"""

import argparse
import ipaddress
import json
import selectors
import signal
import socket
import struct
import sys
import threading
import time
from collections import OrderedDict

DEFAULT_CONFIG = "/etc/vps-autoscript/openvpn-dns.json"
DNS_HEADER = struct.Struct("!HHHHHH")
TYPE_A = 1
TYPE_AAAA = 28
CLASS_IN = 1
TTL = 60
MAX_DATAGRAM = 65535
MAX_PENDING = 4096
PENDING_TIMEOUT = 4.0
MAX_PACKETS_PER_EVENT = 64
# Linux IP_FREEBIND: bind a gateway address before OpenVPN has
# created the tun interface that owns it (boot order, restarts).
IP_FREEBIND = 15


def log(message):
    print("openvpn_dns: %s" % message, file=sys.stderr, flush=True)


def normalise_domain(value):
    if not isinstance(value, str):
        raise ValueError("domain is required")
    domain = value.strip().rstrip(".").lower()
    labels = domain.split(".")
    if len(labels) < 2 or any(
            not 1 <= len(label) <= 63
            or not all(ch.isascii() and (ch.isalnum() or ch == "-")
                       for ch in label)
            for label in labels):
        raise ValueError("invalid domain: %r" % (value,))
    return domain


def load_config(path):
    with open(path, encoding="utf-8") as handle:
        raw = json.load(handle)
    if not isinstance(raw, dict):
        raise ValueError("config must be a JSON object")
    domain = normalise_domain(raw.get("domain"))
    listeners = []
    for entry in raw.get("listeners") or []:
        address = ipaddress.ip_address(entry["address"])
        network = ipaddress.ip_network(entry["network"])
        if address.version != 4 or network.version != 4:
            raise ValueError("tunnel gateways are IPv4")
        if address not in network:
            raise ValueError("gateway %s outside %s" % (address, network))
        listeners.append((str(address), network))
    if not listeners:
        raise ValueError("at least one listener is required")
    upstreams = []
    for value in raw.get("upstreams") or ["1.1.1.1", "8.8.8.8"]:
        upstreams.append(str(ipaddress.ip_address(value)))
    if not upstreams:
        raise ValueError("at least one upstream is required")
    port = int(raw.get("port", 53))
    if not 1 <= port <= 65535:
        raise ValueError("port out of range: %r" % (port,))
    return {"domain": domain, "listeners": listeners,
            "upstreams": upstreams, "port": port}


def parse_query(data):
    """(labels, qtype, qclass, question) for a plain query, else None."""
    if len(data) < DNS_HEADER.size:
        return None
    _qid, flags, qdcount, ancount, nscount, arcount = \
        DNS_HEADER.unpack_from(data)
    if flags & 0x8000 or qdcount != 1 or ancount or nscount or arcount > 1:
        return None
    offset = DNS_HEADER.size
    labels = []
    while True:
        if offset >= len(data):
            return None
        length = data[offset]
        offset += 1
        if length == 0:
            break
        if length > 63 or offset + length > len(data):
            return None
        labels.append(data[offset:offset + length].lower())
        offset += length
    if offset + 4 > len(data):
        return None
    qtype, qclass = struct.unpack_from("!HH", data, offset)
    return labels, qtype, qclass, data[DNS_HEADER.size:offset + 4]


def local_answer(data, query, domain_labels, gateway):
    """Answer bytes for the script domain itself, else None (forward)."""
    labels, qtype, qclass, question = query
    if labels != domain_labels or qclass != CLASS_IN:
        return None
    if qtype not in (TYPE_A, TYPE_AAAA):
        return None  # MX/TXT/... for the domain stay public truth
    _qid, flags, _qd, _an, _ns, _ar = DNS_HEADER.unpack_from(data)
    # QR=1, opcode copied, AA=0, RA=1, RD copied, rcode=0.  AAAA is
    # an empty (NODATA) answer: the tunnels are IPv4, and handing
    # back the public IPv6 would send the browser to the very
    # address the client core drops.
    response_flags = 0x8000 | (flags & 0x7900) | 0x0080
    answers = b""
    count = 0
    if qtype == TYPE_A:
        answers = (b"\xc0\x0c" + struct.pack("!HHIH", TYPE_A, CLASS_IN,
                                             TTL, 4)
                   + socket.inet_aton(gateway))
        count = 1
    header = DNS_HEADER.pack(struct.unpack_from("!H", data)[0],
                             response_flags, 1, count, 0, 0)
    return header + question + answers


class Resolver:
    def __init__(self, config):
        self.config = config
        self.domain_labels = [label.encode("ascii")
                              for label in config["domain"].split(".")]
        self.selector = selectors.DefaultSelector()
        self.running = True
        self.pending = OrderedDict()  # new id -> entry dict
        self.next_id = 0
        self.udp_listeners = []  # (sock, gateway, network)
        self.tcp_listeners = []
        for gateway, network in config["listeners"]:
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self._bind(udp, gateway)
            udp.setblocking(False)
            self.selector.register(udp, selectors.EVENT_READ,
                                   ("udp", gateway, network))
            self.udp_listeners.append(udp)
            tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self._bind(tcp, gateway)
            tcp.listen(64)
            tcp.setblocking(False)
            self.selector.register(tcp, selectors.EVENT_READ,
                                   ("tcp", gateway, network))
            self.tcp_listeners.append(tcp)
        # One connected upstream socket per upstream; replies are
        # matched through the pending table, as in udp53_mux.
        self.upstream_socks = []
        for upstream in config["upstreams"]:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.connect((upstream, 53))
            sock.setblocking(False)
            self.selector.register(sock, selectors.EVENT_READ,
                                   ("upstream", upstream))
            self.upstream_socks.append(sock)

    def _bind(self, sock, gateway):
        try:
            sock.setsockopt(socket.SOL_IP, IP_FREEBIND, 1)
        except OSError:
            pass  # tun already up, or no capability: bind decides
        sock.bind((gateway, self.config["port"]))

    def stop(self, signum, _frame):
        self.running = False

    # -- UDP -----------------------------------------------------------

    def handle_udp(self, sock, gateway, network):
        for _ in range(MAX_PACKETS_PER_EVENT):
            try:
                data, client = sock.recvfrom(MAX_DATAGRAM)
            except (BlockingIOError, InterruptedError):
                return
            except OSError:
                return
            if ipaddress.ip_address(client[0]) not in network:
                continue  # tunnel clients only, never the internet
            query = parse_query(data)
            if query is None:
                continue
            answer = local_answer(data, query, self.domain_labels, gateway)
            if answer is not None:
                try:
                    sock.sendto(answer, client)
                except OSError:
                    pass
                continue
            self.forward(data, query, sock, client)

    def forward(self, data, query, sock, client):
        if len(self.pending) >= MAX_PENDING:
            self.pending.popitem(last=False)
        qid = self.next_id
        while qid in self.pending:
            qid = (qid + 1) & 0xFFFF
        self.next_id = (qid + 1) & 0xFFFF
        self.pending[qid] = {
            "client": client, "sock": sock, "original": data[:2],
            "question": query[3].lower(), "packet": data,
            "upstream": 0, "expiry": time.monotonic() + PENDING_TIMEOUT,
        }
        self._send_upstream(qid)

    def _send_upstream(self, qid):
        entry = self.pending[qid]
        packet = struct.pack("!H", qid) + entry["packet"][2:]
        try:
            self.upstream_socks[entry["upstream"]].send(packet)
        except OSError:
            pass

    def handle_upstream(self):
        for _ in range(MAX_PACKETS_PER_EVENT):
            # Any upstream socket may hold the reply; drain each.
            got = False
            for sock in self.upstream_socks:
                try:
                    data = sock.recv(MAX_DATAGRAM)
                except (BlockingIOError, InterruptedError):
                    continue
                except OSError:
                    continue
                got = True
                if len(data) < DNS_HEADER.size:
                    continue
                qid = struct.unpack_from("!H", data)[0]
                entry = self.pending.get(qid)
                if entry is None:
                    continue
                question = entry["question"]
                if data[DNS_HEADER.size:
                        DNS_HEADER.size + len(question)].lower() != question:
                    continue
                del self.pending[qid]
                try:
                    entry["sock"].sendto(entry["original"] + data[2:],
                                         entry["client"])
                except OSError:
                    pass
            if not got:
                return

    def expire(self, now):
        # First upstream silent for half the window: try the next.
        for qid, entry in list(self.pending.items()):
            if entry["expiry"] <= now:
                del self.pending[qid]
            elif (entry["upstream"] + 1 < len(self.upstream_socks)
                    and entry["expiry"] - now <= PENDING_TIMEOUT / 2):
                entry["upstream"] += 1
                self._send_upstream(qid)

    # -- TCP (truncation retry path) ------------------------------------

    def handle_tcp_accept(self, sock, gateway, network):
        for _ in range(MAX_PACKETS_PER_EVENT):
            try:
                conn, client = sock.accept()
            except (BlockingIOError, InterruptedError):
                return
            except OSError:
                return
            if ipaddress.ip_address(client[0]) not in network:
                conn.close()
                continue
            thread = threading.Thread(
                target=self.serve_tcp, args=(conn, gateway), daemon=True)
            thread.start()

    def serve_tcp(self, conn, gateway):
        try:
            conn.settimeout(10)
            while True:
                header = self._recv_exact(conn, 2)
                if header is None:
                    return
                length = struct.unpack("!H", header)[0]
                data = self._recv_exact(conn, length)
                if data is None:
                    return
                query = parse_query(data)
                if query is None:
                    return
                answer = local_answer(data, query, self.domain_labels,
                                      gateway)
                if answer is None:
                    answer = self.forward_tcp(data)
                if answer is None:
                    return
                conn.sendall(struct.pack("!H", len(answer)) + answer)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    @staticmethod
    def _recv_exact(conn, count):
        chunks = []
        remaining = count
        while remaining:
            chunk = conn.recv(remaining)
            if not chunk:
                return None
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def forward_tcp(self, data):
        for upstream in self.config["upstreams"]:
            try:
                with socket.create_connection((upstream, 53),
                                              timeout=5) as sock:
                    sock.sendall(struct.pack("!H", len(data)) + data)
                    header = self._recv_exact(sock, 2)
                    if header is None:
                        continue
                    length = struct.unpack("!H", header)[0]
                    return self._recv_exact(sock, length)
            except OSError:
                continue
        return None

    # -- main loop -------------------------------------------------------

    def run(self):
        try:
            while self.running:
                try:
                    events = self.selector.select(timeout=1.0)
                except (InterruptedError, OSError):
                    events = []
                for key, _mask in events:
                    kind = key.data[0]
                    if kind == "udp":
                        self.handle_udp(key.fileobj, key.data[1],
                                        key.data[2])
                    elif kind == "tcp":
                        self.handle_tcp_accept(key.fileobj, key.data[1],
                                               key.data[2])
                    else:
                        self.handle_upstream()
                self.expire(time.monotonic())
        finally:
            self.selector.close()
            for sock in (self.udp_listeners + self.tcp_listeners
                         + self.upstream_socks):
                try:
                    sock.close()
                except OSError:
                    pass


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="DNS for OpenVPN clients on the tunnel gateways.")
    parser.add_argument("config", nargs="?", default=DEFAULT_CONFIG)
    args = parser.parse_args(argv)
    try:
        config = load_config(args.config)
        resolver = Resolver(config)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        log("cannot start: %s" % (exc,))
        return 1
    signal.signal(signal.SIGTERM, resolver.stop)
    signal.signal(signal.SIGINT, resolver.stop)
    log("listening on %s port %d; domain=%s upstreams=%s" % (
        ", ".join(gateway for gateway, _n in config["listeners"]),
        config["port"], config["domain"],
        ", ".join(config["upstreams"])))
    resolver.run()
    log("stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
