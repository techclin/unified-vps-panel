#!/usr/bin/env python3
"""Payload-agnostic SSH/OpenVPN injector proxy for vps-autoscript.

Original code, standard library only. HAProxy (TCP mode) terminates TLS
or takes plain HTTP on the public ports, routes the few reserved paths
it recognises from the first request line (/vmess /vless /trojan /ss
/ssh-ws /ovpn-ws, ACME, the tokenised client downloads), and sends
everything else here with PROXY protocol v2. So this program never has
to guess whether a payload is "valid" HTTP: whatever arrived that was
not a reserved path is, by definition, somebody trying to reach
SSH or OpenVPN with an injector payload.

What tunnel apps actually send (DarkTunnel, HTTP Injector, HTTP Custom,
Napsternet and friends) is not one tidy request. It can be any method
including invented ones, any path, any or missing Host, HTTP/1.0 or
1.1, with or without Upgrade / Connection / Sec-WebSocket-Key, one
header block or several pipelined back to back with different hosts in
each, a CONNECT line, a fake WebSocket upgrade that then speaks raw
TCP, or extra blocks that only turn up after the first answer (the
[split] family). An HTTP server answers each block in turn -- 200, then
405, then 400 -- and the tunnel never starts.

So the rule here is deliberately not HTTP parsing at all, and it
works both ways, because apps disagree about what happens next: some
send the payload and wait for an answer before starting SSH, others
pipeline the payload and their SSH banner together and expect no
answer at all (a 101 in front of Dropbear's banner is HTTP bytes
where they expect SSH, and the tunnel never starts). Both are
detected automatically, on every HAProxy port, with no reserved
path to configure in the app:

  * collect whatever the client sends first (bounded: 500 ms of quiet,
    5 s in total, 64 KiB), stopping early if the SSH banner shows up
    in a place that can only be the banner (see split_at_banner) or
    a header block is already complete (a 20 ms grace then catches a
    pipelined block still in flight -- the common injector payload used
    to pay the full 500 ms on every single connect);
  * if the app waited -- payload only, then quiet -- answer exactly
    one clean "101 Switching Protocols" (with a correct
    Sec-WebSocket-Accept when a key was in there), however many
    blocks there were;
  * if the app started SSH at once -- payload and client banner
    pipelined together -- send no response at all, not even a 101,
    and bridge raw SSH immediately;
  * peek at the first real protocol bytes, whenever they turn up --
    pipelined with the payload, or after the 101, behind any late
    split blocks (discarded whole, so they can never reach a backend):
    an "SSH-" banner routes to Dropbear, an OpenVPN TCP hard-reset
    packet (2-byte length + client hard-reset opcode) routes to the
    OpenVPN TCP server. Exactly one 101 is ever sent, and nothing
    HTTP is ever sent after it: the chosen backend's bytes are the
    next thing the app reads. (Sending Dropbear's banner to an
    OpenVPN app, or a second HTTP response, is read by OpenVPN as a
    packet length and kills the tunnel, so no backend byte is sent
    until the protocol is known.) But some SSH apps wait for the
    server banner before sending their own, so peeking for ever
    deadlocks them at the 101: the peek is bounded (500 ms, see
    CLASSIFY_SECONDS), and a client still silent then is assumed
    SSH and Dropbear is connected so its banner flows. An OpenVPN
    app sends its hard-reset packet as soon as it reads the 101,
    so it lands inside the window; one that stayed silent past it
    would get Dropbear's banner and reset, which is the bounded
    price of unblocking banner-first SSH apps.
  * bridge raw bytes from the banner/packet onward, untouched,
    including bytes that arrived in the same packet as the payload.

A client that sends the SSH banner or an OpenVPN packet straight
away, or nothing at all (waiting for the server banner,
stunnel-style), is bridged raw with no 101 in front of it. There is
no destination choice anywhere in here: the two upstreams are fixed
at startup, so this can never be an open proxy, and authentication
is Dropbear's / OpenVPN's job, with the same account as port 22.
True WebSocket framing stays on the reserved /ssh-ws and /ovpn-ws
paths, which HAProxy routes elsewhere and never reach here.

Environment (defaults are what install.sh uses):
  PAYLOAD_LISTEN_HOST / PAYLOAD_LISTEN_PORT   127.0.0.1:10016
  PAYLOAD_UPSTREAM_HOST / PAYLOAD_UPSTREAM_PORT  127.0.0.1:143 (Dropbear)
  PAYLOAD_OPENVPN_HOST / PAYLOAD_OPENVPN_PORT    127.0.0.1:1194 (OpenVPN TCP)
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
OPENVPN_UPSTREAM = (os.environ.get("PAYLOAD_OPENVPN_HOST", "127.0.0.1"),
                    int(os.environ.get("PAYLOAD_OPENVPN_PORT", "1194")))
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
PROXY_V2_SIGNATURE = b"\r\n\r\n\x00\r\nQUIT\n"

IDLE_SECONDS = 0.5        # quiet that ends the opening payload
FIRST_BYTE_SECONDS = 0.5  # after HAProxy's inspect-delay, say hello
COLLECT_SECONDS = 5.0     # total spent collecting the opening payload
BANNER_SECONDS = 60.0     # total spent waiting for the SSH banner
MAX_PAYLOAD = 64 * 1024   # opening payload, and discarded lines after it
MAX_CONNECTIONS = 512
COMPLETE_GRACE_SECONDS = 0.02  # pipelined block still in flight, loopback;
# also the quiet boundary that settles an ambiguous banner (below)
PROXIED_SILENT_SECONDS = 0.05  # HAProxy already held a silent client 5 s
CLASSIFY_SECONDS = 0.5    # after the 101, peek this long for the first
# protocol bytes before assuming a silent client is a banner-first
# SSH app and connecting Dropbear. 500 ms covers a mobile round trip
# for an OpenVPN app's hard-reset packet (sent at once on reading the
# 101) while bounding the extra connect delay a banner-first SSH app
# feels to half a second; apps that speak first never wait at all.
CLASSIFY_PARTIAL_SECONDS = 5.0  # a protocol packet/banner already
# partly arrived gets this long to finish instead of the assumption

# The client's SSH identification string, at the start of a line (or of
# the stream). Anchoring to a line start is what stops a header value
# that merely mentions SSH ("X-Note: SSH-2.0-fake") from being taken
# for the banner; split_at_banner does the rest of that job.
BANNER_RE = re.compile(rb"(?:^|(?<=\n))SSH-[^\r\n]{0,253}(?:\r\n|\n|$)")
# A header line ("Host: x") or a request line ("GET / HTTP/1.1"): what
# a header block continuing after a candidate banner would look like.
HEADER_LINE_RE = re.compile(rb"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+[ \t]*:")
REQUEST_LINE_RE = re.compile(
    rb"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+ [^ \r\n]+(?: HTTP/[0-9.]+)?\r?$")
# A following line still arriving that could grow into a header line:
# a bare token, or a token and colon with a partial value.
PARTIAL_HEADER_RE = re.compile(
    rb"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+[ \t]*(:[^\r\n]*)?\r?$")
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


def _header_like(line):
    return bool(HEADER_LINE_RE.match(line)
                or REQUEST_LINE_RE.match(line))


def _open_block_lines(preceding):
    """Lines of the header block still open at the end of ``preceding``.

    Everything after the last blank line. ``preceding`` ends with a
    newline (a candidate banner starts a line), so the split's last
    piece is empty and dropped.
    """
    lines = []
    for line in preceding.split(b"\n")[:-1]:
        line = line.rstrip(b"\r")
        if line.strip():
            lines.append(line)
        else:
            lines = []
    return lines


def _split_banner(data, final=False):
    """(payload, banner and rest, ambiguous, ambiguous candidate start).

    A line starting "SSH-" is only the client's banner -- the signal
    that the app pipelined payload + SSH and must get no 101 -- when
    it cannot be a line inside the payload's headers:

      * it is at the very start of the stream, or straight after a
        header block's blank line (the normal pipelined shape:
        payload blocks, blank line, banner), or
      * binary SSH packet bytes follow it (a header block does not
        continue in binary), or
      * nothing header-like precedes it in the still-open block, so
        there is no header block for it to be inside, or
      * ``final``: the quiet boundary has passed with no header
        continuation following it. A malformed payload with no blank
        line, then the banner, is exactly this; so, unavoidably, is
        an incomplete payload whose last header line starts "SSH-"
        and whose app is waiting for a 101. The pipelined reading
        wins -- that is the feature -- and such a payload only has
        to end with a blank line, as payloads normally do, to get
        its 101.

    A candidate followed by a blank line, or by header/request lines
    and then a blank line, is inside a header block and is skipped;
    a later candidate after that blank line is then the banner. A
    candidate whose following bytes have not settled it either way
    (it is the tail, or a possible header line is still arriving) is
    ambiguous: the caller waits one COMPLETE_GRACE for the
    continuation, which over loopback from HAProxy is the same
    assumption the complete-header path already makes, then calls
    again with ``final=True``. A banner arriving later than that
    grace after a complete payload gets the 101 first and is bridged
    by the banner pump exactly as before -- strictly better than the
    old always-101, never worse.

    A banner with no line ending yet is only accepted when it is the
    whole tail and long enough to be one, so a payload split across
    packets is not cut in half; a shorter tail is ambiguous, so the
    grace can catch the rest of it.
    """
    matches = list(BANNER_RE.finditer(data))
    for index, match in enumerate(matches):
        start = match.start()
        line = match.group(0)
        terminated = line.endswith(b"\n")
        if not terminated and len(line) < 8:
            return data, b"", True, start
        preceding = data[:start]
        following = data[match.end():] if terminated else b""
        if (start == 0 or not preceding.strip()
                or preceding.endswith((b"\n\n", b"\n\r\n"))):
            return preceding, data[start:], False, -1
        if (following and following[0] < 0x20
                and following[:1] not in (b"\r", b"\n", b"\t")):
            return preceding, data[start:], False, -1
        if (following.startswith((b"\n", b"\r\n"))
                or b"\n\n" in following or b"\n\r\n" in following):
            continue            # inside a block that terminates later
        if following:
            first_line = following.split(b"\n", 1)[0]
            if _header_like(first_line):
                if index + 1 < len(matches):
                    continue    # inside; a later candidate may be real
                # Header continuation with no blank line yet: not the
                # banner, but more of the block may still arrive.
                return data, b"", not final, start
            if b"\n" not in following and PARTIAL_HEADER_RE.match(
                    following):
                return data, b"", not final, start
            return preceding, data[start:], False, -1
        # The candidate is the tail. With no header-like line before
        # it in the open block there is nothing for it to be inside.
        if not any(_header_like(open_line)
                   for open_line in _open_block_lines(preceding)):
            return preceding, data[start:], False, -1
        if final:
            return preceding, data[start:], False, -1
        return data, b"", True, start
    return data, b"", False, -1


def split_at_banner(data, final=False):
    """(payload before the SSH banner, banner and everything after it).

    The second part is b"" when no banner that can only be the banner
    is in ``data`` yet; see _split_banner for the detection rules.
    ``final=True`` settles an ambiguous tail candidate at the quiet
    boundary.
    """
    payload, banner, _ambiguous, _start = _split_banner(data, final)
    return payload, banner


# OpenVPN over TCP frames each packet with a 2-byte big-endian length.
# The first client packet is a hard reset: opcode 1 (V1), 7 (V2) or
# 10 (V3) in the top 5 bits, key_id 0 in the low 3. With tls-crypt /
# tls-auth the opcode byte is still plain. A plausible first packet
# is 14..2048 bytes; an HTTP header line read as a length is far
# larger ("GE" is 18245), so payload text cannot false-positive.
OPENVPN_HARD_RESET = (0x08, 0x38, 0x50)   # opcode << 3, key_id 0


def _openvpn_at(data, pos):
    """True if a plausible OpenVPN hard-reset packet starts at pos."""
    if len(data) - pos < 3:
        return False
    length = struct.unpack_from("!H", data, pos)[0]
    return 14 <= length <= 2048 and data[pos + 2] in OPENVPN_HARD_RESET


def _find_openvpn(data):
    """Offset of an OpenVPN packet at a line start, or -1.

    Line starts are the stream start and just after each newline:
    straight after the payload's blank line in the pipelined shape,
    after a late split block in the waiting shape, or at offset 0
    for a raw OpenVPN client. Binary packet bytes contain newlines
    too, but the first candidate is the real start; a later one
    inside the packet is never reached because the caller takes the
    earliest protocol start.
    """
    pos = 0
    while pos < len(data):
        if _openvpn_at(data, pos):
            return pos
        newline = data.find(b"\n", pos)
        if newline < 0:
            return -1
        pos = newline + 1
    return -1


def _openvpn_partial_tail(data):
    """True if data ends with 1-2 bytes that could start a packet.

    Only after a blank line (or at the stream start): a lone 0x00
    there is the first length byte of a packet still arriving, and
    the collect grace should catch the rest before a 101 is sent in
    front of a pipelined OpenVPN client.
    """
    for marker in (b"\n\n", b"\n\r\n"):
        found = data.rfind(marker)
        if found >= 0:
            tail = data[found + len(marker):]
            return 0 < len(tail) < 3 and tail[:1] == b"\x00"
    return 0 < len(data) < 3 and data[:1] == b"\x00"


def split_opening(data, final=False):
    """(payload, kind, protocol bytes) for the collected opening.

    kind is "ssh", "openvpn" or None (nothing but payload yet: the
    app is waiting). Whichever protocol starts first wins; an SSH
    banner inside payload headers is not a start (see _split_banner)
    and OpenVPN bytes inside a header value cannot look like a
    packet (see _openvpn_at).
    """
    payload, banner, _ambiguous, start = _split_banner(data, final)
    banner_start = len(payload) if banner else -1
    ovpn = _find_openvpn(data)
    if ovpn >= 0 and (banner_start < 0 or ovpn < banner_start):
        return data[:ovpn], "openvpn", data[ovpn:]
    if banner:
        return payload, "ssh", banner
    return data, None, b""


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
    exactly as before. A banner that can only be the banner ends the
    collect at once, with no 101 to follow it. An ambiguous candidate
    (see _split_banner) gets the same 20 ms grace for a header
    continuation to arrive, then the quiet boundary settles it. Only
    a payload with no blank line and no candidate at all -- malformed,
    or a split whose rest has not come -- still waits the full quiet
    window before its 101, exactly as before.
    """
    deadline = time.monotonic() + COLLECT_SECONDS
    while True:
        _payload, banner, ambiguous, _start = _split_banner(data)
        if banner or _find_openvpn(data) >= 0 or len(data) > MAX_PAYLOAD:
            return data
        ambiguous = ambiguous or _openvpn_partial_tail(data)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return data
        if ambiguous or b"\n\n" in data or b"\n\r\n" in data:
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
    speaks SSH cannot hold a thread and a Dropbear child for ever. The
    same banner detection as the opening applies, so an "SSH-" line
    inside a late split block's headers is dropped with the block,
    not forwarded. Once the banner has gone through this is a plain
    byte pump.
    """
    try:
        if not pending:
            buffer = b""
            discarded = 0
            settled = b""       # ambiguous tail already given its grace
            deadline = time.monotonic() + BANNER_SECONDS
            while not pending:
                payload, pending, ambiguous, start = _split_banner(buffer)
                if pending:
                    discarded += len(payload)
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0 or discarded + len(buffer) > MAX_PAYLOAD:
                    return
                ambiguous = ambiguous and buffer != settled
                if ambiguous:
                    # Keep the still-open block before the candidate:
                    # trimming to the candidate alone would make it
                    # look like a stream-start banner on the next
                    # pass, whatever header lines then followed it.
                    keep = 0
                    for marker in (b"\n\n", b"\n\r\n"):
                        found = buffer.rfind(marker, 0, start)
                        if found >= 0:
                            keep = max(keep, found + len(marker))
                    discarded += keep
                    buffer = buffer[keep:]
                    wait = min(COMPLETE_GRACE_SECONDS, remaining)
                else:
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
                    wait = remaining
                client.settimeout(wait)
                try:
                    chunk = client.recv(16384)
                except (socket.timeout, TimeoutError):
                    if not ambiguous:
                        return
                    # Quiet boundary: settle the candidate. If it was
                    # inside headers, drop those whole lines and keep
                    # waiting for the real banner.
                    payload, pending, _a, _s = _split_banner(
                        buffer, final=True)
                    if pending:
                        discarded += len(payload)
                        break
                    cut = buffer.rfind(b"\n")
                    if cut >= 0:
                        discarded += cut + 1
                        buffer = buffer[cut + 1:]
                    settled = buffer
                    continue
                if not chunk:
                    return
                buffer += chunk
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


def _protocol_partial_tail(buffer):
    """True if a protocol banner/packet has started but not finished.

    An OpenVPN length prefix still arriving, or an unterminated
    "SSH-" line (or its prefix) at a line start. Such a client has
    already declared itself, so the silent-client assumption must
    not fire and throw its opening bytes away; it gets
    CLASSIFY_PARTIAL_SECONDS to finish instead.
    """
    if _openvpn_partial_tail(buffer):
        return True
    tail = buffer.rsplit(b"\n", 1)[-1].rstrip(b"\r")
    return bool(tail) and (b"SSH-".startswith(tail)
                           or tail.startswith(b"SSH-"))


def classify_stream(client, buffer=b""):
    """Wait for the first protocol bytes after the 101.

    Returns ("ssh", banner...), ("openvpn", packet...), ("ssh", b"")
    for a client silent past CLASSIFY_SECONDS -- assumed to be a
    banner-first SSH app, so the caller connects Dropbear and its
    banner flows, with the banner pump discarding anything up to
    the client's own banner -- or (None, b"") when the other bounds
    run out. Late split header blocks are discarded whole, exactly
    as the old banner pump discarded them, so neither backend ever
    sees HTTP. Bounded in bytes and time, like the banner wait
    always was.
    """
    discarded = 0
    settled = b""
    started = time.monotonic()
    deadline = started + BANNER_SECONDS
    classify_deadline = started + CLASSIFY_SECONDS
    partial_deadline = started + CLASSIFY_PARTIAL_SECONDS
    while True:
        _payload, kind, pending = split_opening(buffer)
        if kind:
            return kind, pending
        _p, _b, ambiguous, start = _split_banner(buffer)
        now = time.monotonic()
        remaining = deadline - now
        if remaining <= 0 or discarded + len(buffer) > MAX_PAYLOAD:
            return None, b""
        partial = _protocol_partial_tail(buffer)
        if not partial and now >= classify_deadline:
            return "ssh", b""
        if partial and now >= partial_deadline:
            return None, b""
        ambiguous = (ambiguous or _openvpn_partial_tail(buffer)) \
            and buffer != settled
        if ambiguous:
            keep = 0
            for marker in (b"\n\n", b"\n\r\n"):
                found = buffer.rfind(marker, 0, start if start >= 0
                                     else len(buffer))
                if found >= 0:
                    keep = max(keep, found + len(marker))
            discarded += keep
            buffer = buffer[keep:]
            wait = min(COMPLETE_GRACE_SECONDS, remaining)
        else:
            cut = buffer.rfind(b"\n")
            if cut >= 0:
                discarded += cut + 1
                buffer = buffer[cut + 1:]
            elif len(buffer) > 4096:
                discarded += len(buffer) - 512
                buffer = buffer[-512:]
            wait = remaining
        # Wake at whichever bound comes first so the assumption (or
        # the partial give-up) fires on time, not at the 60 s bound.
        bound = partial_deadline if partial else classify_deadline
        wait = min(wait, max(0.0, bound - time.monotonic()))
        client.settimeout(wait)
        try:
            chunk = client.recv(16384)
        except (socket.timeout, TimeoutError):
            if not _protocol_partial_tail(buffer) \
                    and time.monotonic() >= classify_deadline:
                # Still silent (any late split lines in the buffer
                # are discarded with it; the banner pump drops
                # whatever follows up to the client's banner).
                _payload, kind, pending = split_opening(
                    buffer, final=True)
                if kind:
                    return kind, pending
                return "ssh", b""
            if _protocol_partial_tail(buffer) \
                    and time.monotonic() >= partial_deadline:
                return None, b""
            if not ambiguous:
                return None, b""
            _payload, kind, pending = split_opening(buffer, final=True)
            if kind:
                return kind, pending
            cut = buffer.rfind(b"\n")
            if cut >= 0:
                discarded += cut + 1
                buffer = buffer[cut + 1:]
            settled = buffer
            continue
        if not chunk:
            return None, b""
        buffer += chunk


def bridge(client, upstream, pending):
    """Pump both ways; pending protocol bytes go upstream first."""
    for sock in (client, upstream):
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    thread = threading.Thread(target=pump_upstream_to_client,
                              args=(upstream, client), daemon=True)
    thread.start()
    try:
        client.settimeout(None)
        if pending:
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
    thread.join(timeout=5)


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
        if not first:
            # Silent client (stunnel-style): Dropbear's banner is
            # what it is waiting for, exactly as before.
            upstream = socket.create_connection(UPSTREAM, timeout=10)
            upstream.settimeout(None)
            print("payload ssh: %s (0 payload bytes, raw)" % (
                description or "%s:%d" % peer[:2]), flush=True)
            thread = threading.Thread(
                target=pump_upstream_to_client,
                args=(upstream, client), daemon=True)
            thread.start()
            pump_client_to_upstream(client, upstream, b"")
            thread.join(timeout=5)
            return
        data = collect_opening(client, data,
                               proxied=description is not None)
        # final=True: collect_opening has already given an ambiguous
        # candidate its grace, so this is the quiet boundary.
        payload, kind, pending = split_opening(data, final=True)
        if kind is None and payload.strip():
            # The app waited: exactly one 101, then peek at what it
            # starts -- SSH banner or OpenVPN packet -- before any
            # backend byte can reach it. No second HTTP response.
            mode = "101"
            client.settimeout(10)
            client.sendall(switching_protocols(payload))
            kind, pending = classify_stream(client)
            if kind is None:
                return
            # Empty pending is the silent-client assumption: SSH,
            # server banner first (the pump path below).
            mode = "101-" + kind + ("" if pending else "-banner-first")
        elif kind is not None:
            # Pipelined payload + protocol, or raw protocol: no
            # response at all, the backend speaks first.
            mode = ("no-response-" if payload.strip() else "raw-") + kind
        else:
            # Whitespace only: the old raw-SSH reading.
            kind, mode = "ssh", "raw"
        upstream = socket.create_connection(
            OPENVPN_UPSTREAM if kind == "openvpn" else UPSTREAM,
            timeout=10)
        upstream.settimeout(None)
        print("payload %s: %s (%d payload bytes, %s)" % (
            kind, description or "%s:%d" % peer[:2], len(payload), mode),
            flush=True)
        if pending or kind == "openvpn":
            bridge(client, upstream, pending)
        else:
            thread = threading.Thread(
                target=pump_upstream_to_client,
                args=(upstream, client), daemon=True)
            thread.start()
            pump_client_to_upstream(client, upstream, pending)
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
    print(f"payload proxy listening on {LISTEN[0]}:{LISTEN[1]} -> "
          f"ssh {UPSTREAM[0]}:{UPSTREAM[1]} / openvpn "
          f"{OPENVPN_UPSTREAM[0]}:{OPENVPN_UPSTREAM[1]} "
          f"(any payload, 101 or no-response)",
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
