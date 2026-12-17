#!/usr/bin/env python3
"""Authenticated SOCKS5 server for vps-autoscript (port 1080).

Original code, standard library only. This exists because Debian 13
dropped dante-server: where the distro still packages Dante the
installer uses it, and where it does not, this serves the same port
with the same rules -- tunnel accounts only (system users in the
vps-tunnel group, password checked against /etc/shadow), CONNECT and
UDP ASSOCIATE, private destinations refused so a SOCKS login can
never be turned into a route to loopback backends, and a connect log
in the shape manage.py's session/IP-limit parser already reads.

Usage: socks5_proxy.py [port]   (default 1080, all interfaces)
Log:   $SOCKS_LOG or /var/log/vps-autoscript/danted.log
"""
import ctypes
import datetime
import grp
import hmac
import ipaddress
import os
import pwd
import socket
import struct
import sys
import threading

LOG_PATH = os.environ.get("SOCKS_LOG",
                          "/var/log/vps-autoscript/danted.log")
GROUP = "vps-tunnel"
_log_lock = threading.Lock()


def log(line):
    stamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with _log_lock:
        try:
            with open(LOG_PATH, "a", encoding="utf-8") as fh:
                fh.write("%s %s\n" % (stamp, line))
        except OSError:
            pass


def _crypt(password, setting):
    """crypt(3) via libcrypt, so yescrypt/sha512crypt hashes verify
    the same way PAM would. The crypt module is gone in Python 3.13,
    which is exactly where this server runs."""
    try:
        lib = ctypes.CDLL("libcrypt.so.1")
    except OSError:
        return None
    lib.crypt_r.restype = ctypes.c_char_p
    lib.crypt_r.argtypes = [ctypes.c_char_p, ctypes.c_char_p,
                            ctypes.c_void_p]
    # struct crypt_data is large and opaque; 128 KiB covers every
    # libxcrypt build (its real size is about 32 KiB).
    data = ctypes.create_string_buffer(131072)
    result = lib.crypt_r(password.encode("utf-8"),
                         setting.encode("utf-8"), data)
    return result.decode("utf-8") if result else None


def check_password(username, password):
    """True only for an unlocked, unexpired vps-tunnel account whose
    shadow password matches -- the same gate Dante's PAM stack
    (pam_succeed_if ingroup vps-tunnel + common-auth) applied."""
    if not username or "/" in username or ":" in username:
        return False
    try:
        entry = pwd.getpwnam(username)
        members = grp.getgrnam(GROUP).gr_mem
    except KeyError:
        return False
    if entry.pw_gid != grp.getgrnam(GROUP).gr_gid \
            and username not in members:
        return False
    try:
        with open("/etc/shadow", encoding="utf-8") as fh:
            for line in fh:
                fields = line.rstrip("\n").split(":")
                if fields[0] != username:
                    continue
                hashed = fields[1] if len(fields) > 1 else ""
                if not hashed or hashed[0] in "!*x":
                    return False
                # Shadow expiry is days since the epoch; empty = never.
                if len(fields) > 7 and fields[7].isdigit():
                    today = (datetime.date.today()
                             - datetime.date(1970, 1, 1)).days
                    if int(fields[7]) < today:
                        return False
                computed = _crypt(password, hashed)
                return bool(computed) and hmac.compare_digest(
                    computed, hashed)
    except OSError:
        return False
    return False


def read_exact(sock, count):
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise ConnectionError("client closed")
        data += chunk
    return data


# The same destination blocks the Dante config carries, so swapping
# implementations never changes what a SOCKS login can reach: the
# loopback Xray API and LAN addresses stay refused, everything else
# (including CGNAT space Dante allowed) stays reachable.
_BLOCKED = [ipaddress.ip_network(net) for net in (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "169.254.0.0/16", "::1/128", "fe80::/10", "fc00::/7", "::/128")]


def resolve_global(host, port, socktype):
    """First allowed address for host, or None when every answer is a
    blocked destination. The checked address is the one connected
    to, so a name cannot rebind between check and connect."""
    try:
        infos = socket.getaddrinfo(host, port, 0, socktype)
    except OSError:
        return None
    for family, _type, _proto, _name, sockaddr in infos:
        addr = ipaddress.ip_address(sockaddr[0])
        if addr.is_multicast or addr.is_unspecified:
            continue
        if any(addr.version == net.version and addr in net
               for net in _BLOCKED):
            continue
        return family, sockaddr
    return None


def parse_address(sock, atyp):
    if atyp == 1:
        return socket.inet_ntoa(read_exact(sock, 4))
    if atyp == 4:
        return socket.inet_ntop(socket.AF_INET6, read_exact(sock, 16))
    if atyp == 3:
        length = read_exact(sock, 1)[0]
        return read_exact(sock, length).decode("utf-8", "replace")
    raise ValueError("bad address type")


def reply(sock, code, addr="0.0.0.0", port=0):
    if ":" in addr:
        body = b"\x04" + socket.inet_pton(socket.AF_INET6, addr)
    else:
        body = b"\x01" + socket.inet_aton(addr)
    sock.sendall(b"\x05" + bytes([code]) + b"\x00" + body
                 + struct.pack("!H", port))


def pump(source, dest):
    try:
        while True:
            data = source.recv(65536)
            if not data:
                break
            dest.sendall(data)
    except OSError:
        pass
    finally:
        for sock in (source, dest):
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def handle_connect(client, src, username, host, port):
    resolved = resolve_global(host, port, socket.SOCK_STREAM)
    if resolved is None:
        log("block connect username=%s %s:%d -> %s:%d refused"
            % (username, src[0], src[1], host, port))
        reply(client, 2)          # connection not allowed by ruleset
        return
    family, sockaddr = resolved
    upstream = socket.socket(family, socket.SOCK_STREAM)
    upstream.settimeout(30)
    try:
        upstream.connect(sockaddr)
    except OSError:
        reply(client, 5)          # connection refused
        upstream.close()
        return
    upstream.settimeout(None)
    try:
        upstream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass
    bound = upstream.getsockname()
    reply(client, 0, bound[0], bound[1])
    log("connect pass username=%s %s:%d -> %s:%d"
        % (username, src[0], src[1], sockaddr[0], sockaddr[1]))
    thread = threading.Thread(target=pump, args=(client, upstream),
                              daemon=True)
    thread.start()
    pump(upstream, client)
    thread.join(timeout=5)
    upstream.close()


def handle_udp(client, src, username):
    relay = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    relay.bind(("0.0.0.0", 0))
    relay.settimeout(300)
    bound = relay.getsockname()
    # The client sends datagrams to the address we name; name the
    # interface address it reached us on, not the wildcard.
    local = client.getsockname()
    reply(client, 0, local[0], bound[1])
    log("udpassociate pass username=%s %s:%d -> %s:%d"
        % (username, src[0], src[1], local[0], bound[1]))
    client.settimeout(300)
    stop = threading.Event()

    def watch_client():
        # The association lives as long as the TCP control connection.
        try:
            while client.recv(4096):
                pass
        except OSError:
            pass
        stop.set()
        relay.close()

    threading.Thread(target=watch_client, daemon=True).start()
    peers = {}
    try:
        while not stop.is_set():
            try:
                data, sender = relay.recvfrom(65535)
            except (socket.timeout, TimeoutError):
                break
            except OSError:
                break
            if sender[0] == src[0] and len(data) > 10 \
                    and data[2] == 0:      # from client, no fragment
                atyp = data[3]
                try:
                    if atyp == 1:
                        host = socket.inet_ntoa(data[4:8])
                        offset = 8
                    elif atyp == 4:
                        host = socket.inet_ntop(socket.AF_INET6,
                                                data[4:20])
                        offset = 20
                    elif atyp == 3:
                        length = data[4]
                        host = data[5:5 + length].decode(
                            "utf-8", "replace")
                        offset = 5 + length
                    else:
                        continue
                    port = struct.unpack(
                        "!H", data[offset:offset + 2])[0]
                    payload = data[offset + 2:]
                except (struct.error, IndexError):
                    continue
                resolved = resolve_global(host, port,
                                          socket.SOCK_DGRAM)
                if resolved is None:
                    log("block udpassociate username=%s %s:%d -> %s:%d"
                        " refused" % (username, src[0], src[1],
                                      host, port))
                    continue
                family, sockaddr = resolved
                if family != socket.AF_INET:
                    continue
                peers[sockaddr] = sender
                try:
                    relay.sendto(payload, sockaddr)
                except OSError:
                    pass
            elif sender in peers:
                header = (b"\x00\x00\x00\x01"
                          + socket.inet_aton(sender[0])
                          + struct.pack("!H", sender[1]))
                try:
                    relay.sendto(header + data, peers[sender])
                except OSError:
                    pass
    finally:
        stop.set()
        relay.close()


def handle(client, src):
    try:
        client.settimeout(60)
        try:
            client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        version, count = read_exact(client, 2)
        if version != 5:
            return
        methods = read_exact(client, count)
        if 2 not in methods:      # username/password only, never open
            client.sendall(b"\x05\xff")
            return
        client.sendall(b"\x05\x02")
        auth_version, ulen = read_exact(client, 2)
        if auth_version != 1:
            return
        username = read_exact(client, ulen).decode("utf-8", "replace")
        plen = read_exact(client, 1)[0]
        password = read_exact(client, plen).decode("utf-8", "replace")
        if not check_password(username, password):
            log("block auth username=%s %s:%d refused"
                % (username, src[0], src[1]))
            client.sendall(b"\x01\x01")
            return
        client.sendall(b"\x01\x00")
        version, command, _reserved, atyp = read_exact(client, 4)
        if version != 5:
            return
        host = parse_address(client, atyp)
        port = struct.unpack("!H", read_exact(client, 2))[0]
        client.settimeout(None)
        if command == 1:
            handle_connect(client, src, username, host, port)
        elif command == 3:
            handle_udp(client, src, username)
        else:
            reply(client, 7)      # command not supported
    except (ConnectionError, OSError, ValueError, struct.error):
        pass
    finally:
        client.close()


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 1080
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", port))
    server.listen(256)
    print("socks5 listening on 0.0.0.0:%d" % port, flush=True)
    log("socks5 server started on port %d" % port)
    while True:
        client, src = server.accept()
        threading.Thread(target=handle, args=(client, src),
                         daemon=True).start()


if __name__ == "__main__":
    main()
