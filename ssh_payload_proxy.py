#!/usr/bin/env python3
"""Payload-agnostic SSH injector proxy for vps-autoscript.

Original code, standard library only. HAProxy (TCP mode) terminates TLS
or takes plain HTTP on the public ports, routes the few reserved paths
it recognises from the first request line (/vmess /vless /trojan /ss
/ssh-ws /ovpn-ws, ACME, the tokenised client downloads), and sends
everything else here with PROXY protocol v2. So this program never has
to guess whether a payload is "valid" HTTP: whatever arrived that was
not a reserved path is, by definition, somebody trying to reach SSH.

What tunnel apps actually send (DarkTunnel, HTTP Injector, HTTP Custom,
Napsternet and friends) is not one tidy request. It can be any method
including invented ones, any path, any or missing Host, HTTP/1.0 or
1.1, with or without Upgrade / Connection / Sec-WebSocket-Key, one
header block or several pipelined back to back with different hosts in
each, a CONNECT line, a fake WebSocket upgrade that then speaks raw
TCP, or extra blocks that only turn up after the first answer (the
[split] family). An HTTP server answers each block in turn -- 200, then
405, then 400 -- and the tunnel never starts.

So the rule here is deliberately not HTTP parsing at all:

  * collect whatever the client sends first (bounded: 500 ms of quiet,
    5 s in total, 64 KiB), stopping early if the SSH banner shows up or
    a header block is already complete (a 20 ms grace then catches a
    pipelined block still in flight -- the common injector payload used
    to pay the full 500 ms on every single connect);
  * if anything preceded the banner, answer exactly one clean
    "101 Switching Protocols" (with a correct Sec-WebSocket-Accept
    when a key was in there), however many blocks there were;
  * connect to Dropbear on loopback and bridge raw bytes, except that
    the client-to-SSH direction keeps discarding whole lines until the
    client's "SSH-" banner, so a late split block can never reach Dropbear
    (which answers "Invalid SSH identification string" and hangs up).
    Bytes from the banner onward are forwarded untouched, including a
    banner that arrived in the same packet as the payload.

A client that sends the SSH banner straight away, or nothing at all
(waiting for the server banner, stunnel-style), is bridged raw with no
101 in front of it. There is no destination choice anywhere in here:
the upstream is fixed at startup, so this can never be an open proxy,
and authentication is Dropbear's job, with the same account as port 22.

Environment (defaults are what install.sh uses):
  PAYLOAD_LISTEN_HOST / PAYLOAD_LISTEN_PORT   127.0.0.1:10016
  PAYLOAD_UPSTREAM_HOST / PAYLOAD_UPSTREAM_PORT  127.0.0.1:143 (Dropbear)
"""
import base64
import hashlib
import os
import re
import socket
import struct
import threading
import time

LISTEN = (os.environ.get("PAYLOAD_LISTEN_HOST", "127.0.0.1"),
          int(os.environ.get("PAYLOAD_LISTEN_PORT", "10016")))
UPSTREAM = (os.environ.get("PAYLOAD_UPSTREAM_HOST", "127.0.0.1"),
            int(os.environ.get("PAYLOAD_UPSTREAM_PORT", "143")))
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
PROXY_V2_SIGNATURE = b"\r\n\r\n\x00\r\nQUIT\n"

IDLE_SECONDS = 0.5        # quiet that ends the opening payload
FIRST_BYTE_SECONDS = 0.5  # after HAProxy's inspect-delay, say hello
COLLECT_SECONDS = 5.0     # total spent collecting the opening payload
BANNER_SECONDS = 60.0     # total spent waiting for the SSH banner
MAX_PAYLOAD = 64 * 1024   # opening payload, and discarded lines after it
MAX_CONNECTIONS = 512
COMPLETE_GRACE_SECONDS = 0.02  # pipelined block still in flight, loopback
PROXIED_SILENT_SECONDS = 0.05  # HAProxy already held a silent client 5 s

# The client's SSH identification string, at the start of a line (or of
# the stream). Anchoring to a line start is what stops a header value
# that merely mentions SSH from being taken for the banner.
BANNER_RE = re.compile(rb"(?:^|(?<=\n))SSH-[^\r\n]{0,253}(?:\r\n|\n|$)")
KEY_RE = re.compile(rb"(?im)^[ \t]*sec-websocket-key[ \t]*:[ \t]*([^\r\n]+)")

_slots = threading.BoundedSemaphore(MAX_CONNECTIONS)


def recv_exact(sock, count, buffer=b""):
    while len(buffer) < count:
        chunk = sock.recv(max(4096, count - len(buffer)))
        if not chunk:
            raise ConnectionError("peer closed")
        buffer += chunk
    return buffer[:count], buffer[count:]


def consume_proxy_header(sock, first=b""):
    """Consume a PROXY v1/v2 header if one is present.

    Returns (client description or None, bytes read past the header).
    The address is only for the log line: nothing here trusts it, which
    matters because anything on loopback could write one of these.
    ``first`` is what the caller already read while finding out whether
    the client was going to speak at all.
    """
    data = first
    # 16 bytes covers the v2 signature and its fixed fields and the v1
    # "PROXY " prefix. A shorter opening (a bare "SSH-2.0-x\r\n" is 11)
    # must not hang here, so stop at whatever has arrived.
    sock.settimeout(IDLE_SECONDS)
    try:
        while len(data) < 16:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
    except (socket.timeout, TimeoutError):
        pass
    if data.startswith(PROXY_V2_SIGNATURE):
        if len(data) < 16:
            raise ValueError("truncated PROXY v2 header")
        if data[12] >> 4 != 2:
            raise ValueError("PROXY header with unknown version")
        family = data[13]
        length = struct.unpack("!H", data[14:16])[0]
        sock.settimeout(5)
        body, rest = recv_exact(sock, length, data[16:])
        description = "proxy-v2"
        if family == 0x11 and length >= 12:
            description = "%s:%d" % (socket.inet_ntoa(body[0:4]),
                                     struct.unpack("!H", body[8:10])[0])
        elif family == 0x21 and length >= 36:
            description = "[%s]:%d" % (
                socket.inet_ntop(socket.AF_INET6, body[0:16]),
                struct.unpack("!H", body[32:34])[0])
        return description, rest
    if data.startswith(b"PROXY "):
        sock.settimeout(5)
        while b"\r\n" not in data:
            if len(data) > 512:
                raise ValueError("PROXY v1 line too long")
            chunk = sock.recv(4096)
            if not chunk:
                raise ConnectionError("peer closed in PROXY v1 header")
            data += chunk
        line, rest = data.split(b"\r\n", 1)
        return line.decode("latin1"), rest
    return None, data


def split_at_banner(data):
    """(payload before the SSH banner, banner and everything after it).

    The second part is b"" when no complete banner line is in ``data``
    yet. A banner with no line ending yet is only accepted when it is
    the whole tail and long enough to be one, so a payload split across
    packets is not cut in half.
    """
    match = BANNER_RE.search(data)
    if not match:
        return data, b""
    start = match.start()
    if data[start:start + 1] == b"\n":     # pragma: no cover - lookbehind
        start += 1
    if not match.group(0).endswith(b"\n") and len(match.group(0)) < 8:
        return data, b""
    return data[:start], data[start:]


def collect_opening(sock, data, proxied=False):
    """Read the opening payload until quiet, the banner, or the limits.

    ``data`` may be empty (the client is waiting for the server banner);
    that case gets FIRST_BYTE_SECONDS, not the full collect window,
    because HAProxy has already held the connection for its
    inspect-delay by then and Dropbear's banner should go out. Behind
    HAProxy (``proxied``) an empty opening can only be that silent
    client -- a first line would have ended the inspection and arrived
    with the PROXY header -- so it gets 50 ms, not another 500.

    A complete header block is answered after a 20 ms grace instead of
    500 ms of quiet: blocks pipelined in one write are already in
    ``data`` (so the last Sec-WebSocket-Key still wins), a block still
    in flight over loopback lands inside the grace, and anything later
    is a split block, which the banner pump discards line by line
    exactly as before. Only a payload with no blank line at all --
    malformed, or a split whose rest has not come -- still waits the
    full quiet window.
    """
    deadline = time.monotonic() + COLLECT_SECONDS
    while True:
        _payload, banner = split_at_banner(data)
        if banner or len(data) > MAX_PAYLOAD:
            return data
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return data
        if b"\r\n\r\n" in data or b"\n\n" in data:
            wait = COMPLETE_GRACE_SECONDS
        elif data:
            wait = IDLE_SECONDS
        else:
            wait = PROXIED_SILENT_SECONDS if proxied else FIRST_BYTE_SECONDS
        sock.settimeout(min(wait, remaining))
        try:
            chunk = sock.recv(16384)
        except (socket.timeout, TimeoutError):
            return data
        if not chunk:
            raise ConnectionError("peer closed during payload")
        data += chunk


def switching_protocols(payload):
    """One 101, with Sec-WebSocket-Accept when the payload carried a key.

    The last key wins: in a pipelined payload the final block is the one
    the app means. Raw TCP follows either way -- these apps send a fake
    upgrade and then speak SSH, not WebSocket frames. A client that
    really wants RFC 6455 framing uses /ssh-ws, which HAProxy routes to
    the WebSocket proxy and never reaches here.
    """
    lines = [b"HTTP/1.1 101 Switching Protocols",
             b"Upgrade: websocket",
             b"Connection: Upgrade"]
    keys = KEY_RE.findall(payload)
    if keys:
        key = keys[-1].strip().decode("latin1")
        accept = base64.b64encode(
            hashlib.sha1((key + WS_GUID).encode()).digest()).decode()
        lines.append(f"Sec-WebSocket-Accept: {accept}".encode())
    return b"\r\n".join(lines) + b"\r\n\r\n"


def close_quietly(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    sock.close()


def pump_upstream_to_client(upstream, client):
    try:
        while True:
            data = upstream.recv(65536)
            if not data:
                break
            client.sendall(data)
    except OSError:
        pass
    finally:
        close_quietly(client)


def pump_client_to_upstream(client, upstream, pending=b""):
    """Forward the client, discarding lines until its SSH banner.

    ``pending`` is the banner and whatever followed it in the opening
    payload, if it was already there. Otherwise everything up to the
    banner -- late split blocks, stray blank lines, a second CONNECT --
    is dropped, bounded in bytes and in time so a client that never
    speaks SSH cannot hold a thread and a Dropbear child for ever. Once the
    banner has gone through this is a plain byte pump.
    """
    try:
        if not pending:
            buffer = b""
            discarded = 0
            deadline = time.monotonic() + BANNER_SECONDS
            while not pending:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or discarded + len(buffer) > MAX_PAYLOAD:
                    return
                client.settimeout(remaining)
                try:
                    chunk = client.recv(16384)
                except (socket.timeout, TimeoutError):
                    return
                if not chunk:
                    return
                buffer += chunk
                payload, pending = split_at_banner(buffer)
                if not pending:
                    # Keep only the last partial line: a banner cannot
                    # start inside a line already seen whole, and this
                    # keeps the buffer small however much is discarded.
                    cut = buffer.rfind(b"\n")
                    if cut >= 0:
                        discarded += cut + 1
                        buffer = buffer[cut + 1:]
                    elif len(buffer) > 4096:
                        discarded += len(buffer) - 512
                        buffer = buffer[-512:]
                else:
                    discarded += len(payload)
        client.settimeout(None)
        upstream.sendall(pending)
        while True:
            data = client.recv(65536)
            if not data:
                break
            upstream.sendall(data)
    except OSError:
        pass
    finally:
        close_quietly(upstream)


def handle(client, peer):
    upstream = None
    try:
        try:
            client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        # Find out whether the client speaks first before looking for a
        # PROXY header: HAProxy always sends one, but a direct local
        # test, and a client HAProxy held for its whole inspect-delay
        # because it said nothing, both have to work.
        client.settimeout(FIRST_BYTE_SECONDS)
        try:
            first = client.recv(16384)
            if not first:
                return          # EOF, not a silent client
        except (socket.timeout, TimeoutError):
            first = b""
        description, data = consume_proxy_header(client, first) \
            if first else (None, b"")
        # Dropbear is connected before the payload is collected, so its
        # child spawn and banner overlap the wait instead of following
        # the 101. The banner sits in the kernel until the pump starts.
        upstream = socket.create_connection(UPSTREAM, timeout=10)
        upstream.settimeout(None)
        data = collect_opening(client, data, proxied=description is not None) \
            if first else b""
        payload, banner = split_at_banner(data)
        if payload.strip():
            client.settimeout(10)
            client.sendall(switching_protocols(payload))
        for sock in (client, upstream):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        print("payload ssh: %s (%d payload bytes%s)" % (
            description or "%s:%d" % peer[:2], len(payload),
            ", banner in payload" if banner else ""), flush=True)
        thread = threading.Thread(target=pump_upstream_to_client,
                                  args=(upstream, client), daemon=True)
        thread.start()
        pump_client_to_upstream(client, upstream, banner)
        thread.join(timeout=5)
    except (ConnectionError, OSError, ValueError):
        pass
    finally:
        close_quietly(client)
        if upstream is not None:
            close_quietly(upstream)
        _slots.release()



def main():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(LISTEN)
    server.listen(128)
    print(f"ssh payload proxy listening on {LISTEN[0]}:{LISTEN[1]} -> "
          f"{UPSTREAM[0]}:{UPSTREAM[1]} (any payload, one 101)",
          flush=True)
    while True:
        client, peer = server.accept()
        if not _slots.acquire(blocking=False):
            close_quietly(client)
            continue
        threading.Thread(target=handle, args=(client, peer),
                         daemon=True).start()


if __name__ == "__main__":
    main()
