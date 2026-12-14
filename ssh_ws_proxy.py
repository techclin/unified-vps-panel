#!/usr/bin/env python3
"""WebSocket / HTTP-upgrade TCP proxy for vps-autoscript.

Original code, standard library only. Listens on localhost; HAProxy
terminates TLS (or plain HTTP) and routes a path here with
``send-proxy-v2``, so an optional PROXY protocol header may precede the
HTTP request. Both PROXY v1 (text) and v2 (binary) are parsed and
consumed when present; a connection without one still works, which
keeps direct local testing simple.

The same file serves every WebSocket-fronted TCP service, chosen by
environment (the SSH names are kept as a fallback for old units):

  WS_LISTEN_HOST / WS_LISTEN_PORT     where to listen
  WS_UPSTREAM_HOST / WS_UPSTREAM_PORT plain TCP service behind it

  ssh-ws:  127.0.0.1:10015 -> 127.0.0.1:143  (Dropbear)
  ovpn-ws: 127.0.0.1:10012 -> 127.0.0.1:1194 (OpenVPN TCP)

Two client styles are supported after the optional PROXY header:
  * real WebSocket (RFC 6455): request carries Sec-WebSocket-Key, we do
    the proper handshake and frame/unframe binary messages;
  * plain HTTP upgrade payloads used by many tunnel apps: we answer
    101 and then bridge raw TCP. Extra header blocks pipelined behind
    the first are absorbed too, so a multi-block payload that happens
    to start on /ssh-ws or /ovpn-ws still works; every other path goes
    to ssh_payload_proxy.py, which takes any payload at all.
"""
import base64
import hashlib
import os
import re
import socket
import struct
import threading


def _setting(new_name, old_name, default):
    return os.environ.get(new_name) or os.environ.get(old_name) or default


LISTEN = (_setting("WS_LISTEN_HOST", "SSH_WS_LISTEN", "127.0.0.1"),
          int(_setting("WS_LISTEN_PORT", "SSH_WS_PORT", "10015")))
UPSTREAM = (_setting("WS_UPSTREAM_HOST", "SSH_WS_UPSTREAM", "127.0.0.1"),
            int(_setting("WS_UPSTREAM_PORT", "SSH_WS_UPSTREAM_PORT", "143")))
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
# 12-byte signature that starts every PROXY protocol v2 header.
PROXY_V2_SIGNATURE = b"\r\n\r\n\x00\r\nQUIT\n"
MAX_WS_FRAME = 4 * 1024 * 1024


def recv_exact(sock, count, buffer=b""):
    while len(buffer) < count:
        chunk = sock.recv(max(65536, count - len(buffer)))
        if not chunk:
            raise ConnectionError("peer closed")
        buffer += chunk
    return buffer[:count], buffer[count:]


def consume_proxy_header(sock):
    """Consume a PROXY v1/v2 header if one is present.

    Returns (description_or_None, bytes_already_read_past_the_header).
    Anything that is not a PROXY header is handed back untouched, so
    the caller can parse it as the start of the HTTP request.
    """
    # 16 bytes covers the v2 signature plus its fixed fields, the v1
    # "PROXY " prefix, and the start of any real HTTP request line.
    head, buffer = recv_exact(sock, 16)
    data = head + buffer

    if data.startswith(PROXY_V2_SIGNATURE):
        version_command = data[12]
        if version_command >> 4 != 2:
            raise ValueError("PROXY header with unknown version")
        family_protocol = data[13]
        address_length = struct.unpack("!H", data[14:16])[0]
        body, rest = recv_exact(sock, address_length, data[16:])
        description = "proxy-v2"
        # 0x11 = IPv4 over TCP: src, dst, src port, dst port.
        if family_protocol == 0x11 and address_length >= 12:
            description = ("proxy-v2 %s:%d" % (
                socket.inet_ntoa(body[0:4]),
                struct.unpack("!H", body[8:10])[0]))
        elif family_protocol == 0x21 and address_length >= 36:
            description = ("proxy-v2 [%s]:%d" % (
                socket.inet_ntop(socket.AF_INET6, body[0:16]),
                struct.unpack("!H", body[32:34])[0]))
        return description, rest

    if data.startswith(b"PROXY "):
        # v1 is one CRLF-terminated line, at most 107 bytes by spec.
        while b"\r\n" not in data:
            if len(data) > 512:
                raise ValueError("PROXY v1 line too long")
            chunk = sock.recv(4096)
            if not chunk:
                raise ConnectionError("peer closed in PROXY v1 header")
            data += chunk
        line, rest = data.split(b"\r\n", 1)
        return "proxy-v1 " + line.decode("latin1"), rest

    return None, data


def _block_end(data):
    """(end of the first header block, start of what follows) or None."""
    crlf = data.find(b"\r\n\r\n")
    lf = data.find(b"\n\n")
    if crlf >= 0 and (lf < 0 or crlf <= lf):
        return crlf, crlf + 4
    if lf >= 0:
        return lf, lf + 2
    return None


def read_headers(sock, data=b""):
    while _block_end(data) is None:
        chunk = sock.recv(4096)
        if not chunk:
            raise ConnectionError("peer closed during handshake")
        data += chunk
        if len(data) > 65536:
            raise ValueError("handshake too large")
    head_end, rest = _block_end(data)
    head, leftover = data[:head_end], data[rest:]
    headers = {}
    for line in head.replace(b"\r\n", b"\n").split(b"\n")[1:]:
        if b":" in line:
            key, value = line.split(b":", 1)
            headers[key.strip().lower().decode("latin1")] = value.strip().decode("latin1")
    return headers, leftover


# A further request line behind the first block: any method token, a
# target, and usually a version. SSH banners and OpenVPN's binary
# length prefix do not match it, which is the whole point.
REQUEST_LINE_RE = re.compile(
    rb"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+ [^ \r\n]+"
    rb"(?: HTTP/[0-9.]+)?\r?\n")


# A request line still arriving: a method token, maybe a target, no
# newline yet. OpenVPN's binary length prefix and an SSH banner (checked
# first by the caller) are not this.
PARTIAL_REQUEST_RE = re.compile(
    rb"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+(?: [^ \r\n]+(?: HTTP/[0-9.]+)?)?\r?$")


def _request_like(data):
    return bool(REQUEST_LINE_RE.match(data)
                or PARTIAL_REQUEST_RE.match(data))


def absorb_extra_blocks(sock, data):
    """Drop header blocks pipelined behind the first, keep the rest.

    Keyless payloads only (a real WebSocket's leftover is frames). Waits
    briefly for blocks still in flight, then strips whole blocks that
    start with a request line; anything else -- an SSH banner, OpenVPN
    bytes -- is handed back untouched, and at once: the old code waited
    400 ms of quiet on every keyless connect, including the common one
    with nothing pipelined at all. Nothing behind the first block gets
    a 50 ms grace for a block in flight over loopback; only bytes that
    actually look like a further request line earn the long wait.
    """
    if not data:
        sock.settimeout(0.05)
        try:
            data = sock.recv(16384)
        except (socket.timeout, TimeoutError):
            return data
        if not data:
            return data
    if data.startswith(b"SSH-") or not _request_like(data):
        return data
    sock.settimeout(0.4)
    try:
        while len(data) <= 65536 and b"\nSSH-" not in data:
            chunk = sock.recv(16384)
            if not chunk:
                break
            data += chunk
            if b"\nSSH-" in data:
                break
    except (socket.timeout, TimeoutError):
        pass
    while REQUEST_LINE_RE.match(data):
        end = _block_end(data)
        if end is None:
            break
        data = data[end[1]:]
    return data


def nodelay(sock):
    """TCP_NODELAY, best effort: a tunnel must not sit on a small write
    waiting for an ACK (Nagle plus delayed ACK is the classic ~40 ms
    stall), and a socket that refuses the option is still usable."""
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass


def ws_unmask(payload, mask):
    """XOR a frame payload with its 4-byte mask, in one big-int step.

    The per-byte Python generator this replaces ran once per byte of
    every upload -- on a 1-vCPU box a prime speedtest CPU sink,
    and CPU spent there is latency everywhere else. Correct for every
    length, including ones that are not a multiple of four: the mask
    is repeated and cut to the payload, and the result is padded back
    to the payload's exact length.
    """
    if not payload:
        return payload
    key = (mask * ((len(payload) + 3) // 4))[:len(payload)]
    return (int.from_bytes(payload, "big")
            ^ int.from_bytes(key, "big")).to_bytes(len(payload), "big")


def ws_send(sock, payload, opcode=0x2):
    header = bytes([0x80 | opcode])
    length = len(payload)
    if length < 126:
        header += bytes([length])
    elif length <= 0xFFFF:
        header += b"\x7e" + struct.pack("!H", length)
    else:
        header += b"\x7f" + struct.pack("!Q", length)
    sock.sendall(header + payload)


def ws_recv(sock, buffer):
    """Return (opcode, payload, leftover buffer) for one frame."""
    head, buffer = recv_exact(sock, 2, buffer)
    opcode = head[0] & 0x0F
    masked = bool(head[1] & 0x80)
    length = head[1] & 0x7F
    if length == 126:
        raw, buffer = recv_exact(sock, 2, buffer)
        length = struct.unpack("!H", raw)[0]
    elif length == 127:
        raw, buffer = recv_exact(sock, 8, buffer)
        length = struct.unpack("!Q", raw)[0]
    if length > MAX_WS_FRAME:
        raise ValueError("WebSocket frame too large")
    mask = b""
    if masked:
        mask, buffer = recv_exact(sock, 4, buffer)
    payload, buffer = recv_exact(sock, length, buffer) if length else (b"", buffer)
    if masked:
        payload = ws_unmask(payload, mask)
    return opcode, payload, buffer


def close_quietly(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    sock.close()


def bridge_raw(client, upstream, first=b""):
    if first:
        upstream.sendall(first)

    def pump(src, dst):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            close_quietly(dst)

    thread = threading.Thread(target=pump, args=(upstream, client), daemon=True)
    thread.start()
    pump(client, upstream)
    thread.join(timeout=5)


def bridge_websocket(client, upstream, buffer=b""):
    send_lock = threading.Lock()

    def send_frame(payload, opcode=0x2):
        with send_lock:
            ws_send(client, payload, opcode=opcode)

    def upstream_to_client():
        try:
            while True:
                # 16 KiB frames: clients deliver nothing until a whole
                # frame arrives, so 64 KiB was ~50 ms of quantization
                # at phone rates -- a visible little freeze.
                data = upstream.recv(16384)
                if not data:
                    break
                send_frame(data)
        except OSError:
            pass
        finally:
            close_quietly(client)

    thread = threading.Thread(target=upstream_to_client, daemon=True)
    thread.start()
    try:
        while True:
            opcode, payload, buffer = ws_recv(client, buffer)
            if opcode == 0x8:            # close
                break
            if opcode == 0x9:            # ping -> pong
                send_frame(payload, opcode=0xA)
            elif opcode in (0x0, 0x1, 0x2):
                upstream.sendall(payload)
    except (ConnectionError, OSError, ValueError):
        pass
    finally:
        close_quietly(upstream)
    thread.join(timeout=5)


def handle(client):
    upstream = None
    try:
        nodelay(client)
        client.settimeout(30)
        # The PROXY header, when HAProxy sent one, only tells us the
        # real client address; authentication is the upstream's job
        # (SSH or OpenVPN login), so it is parsed and discarded here.
        # Upstream first, so Dropbear's child spawn and banner overlap
        # the handshake read instead of following it.
        upstream = socket.create_connection(UPSTREAM, timeout=10)
        nodelay(upstream)
        _proxy, initial = consume_proxy_header(client)
        headers, leftover = read_headers(client, initial)
        client.settimeout(None)
        key = headers.get("sec-websocket-key")
        if key:
            accept = base64.b64encode(
                hashlib.sha1((key + WS_GUID).encode()).digest()).decode()
            client.sendall((
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept}\r\n\r\n").encode())
            bridge_websocket(client, upstream, leftover)
        else:
            leftover = absorb_extra_blocks(client, leftover)
            client.settimeout(None)
            client.sendall(b"HTTP/1.1 101 Switching Protocols\r\n"
                           b"Upgrade: websocket\r\n"
                           b"Connection: Upgrade\r\n\r\n")
            bridge_raw(client, upstream, leftover)
    except (ConnectionError, OSError, ValueError):
        pass
    finally:
        close_quietly(client)
        if upstream is not None:
            close_quietly(upstream)


def main():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(LISTEN)
    server.listen(128)
    print(f"ws-proxy listening on {LISTEN[0]}:{LISTEN[1]} -> "
          f"{UPSTREAM[0]}:{UPSTREAM[1]}", flush=True)
    while True:
        client, _ = server.accept()
        threading.Thread(target=handle, args=(client,), daemon=True).start()


if __name__ == "__main__":
    main()
