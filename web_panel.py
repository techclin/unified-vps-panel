#!/usr/bin/env python3
"""Admin web panel for vps-autoscript, on HTTPS port 2083 by default.

Original code, Python standard library only: no framework, no CDN, no
external font or script, and no static directory to mis-serve. Every page
is rendered here; CSS/JS live in this file but are served once as
content-hashed, gzipped, immutable assets (a phone should not download
and parse them again on every tap), and every account or service action
goes through manage.py, imported from this file's own directory exactly as
telegram_bot.py does it. That is the whole design point: the terminal menu,
the Telegram panel and this panel cannot disagree about what an account is,
what a quota means, or which daemon has to be restarted when one changes.

There is deliberately no default login. An unconfigured panel serves only
a first-visit setup page guarded by a random one-time code (root-only file,
printed by the installer to the terminal and shown in menu 14); scanners
who find the port cannot claim it. Terminal ``set-password`` remains an
alternative. The credential file holds
only a scrypt hash, mode 0600. Sessions live server-side in memory, so a
restart logs everybody out; the cookie is HttpOnly, SameSite=Strict and
Secure whenever TLS is on. Every POST carries a per-session CSRF token,
login failures are rate-limited per source IP, and all state is reloaded
per request so a change made in the terminal shows up on the next page.

Environment:
  VPS_AUTOSCRIPT_PANEL_PORT    port, default 2083
  VPS_AUTOSCRIPT_PANEL_BIND    bind address, default 0.0.0.0
  VPS_AUTOSCRIPT_PANEL_AUTH    credential file, default
                               <manage.ETC_DIR>/web-panel.json
  VPS_AUTOSCRIPT_PANEL_NO_TLS  1 serves plain HTTP, loopback binds only;
                               for tests and local debugging, never a server
  VPS_AUTOSCRIPT_MANAGE        manage.py path override (as the bot allows)

TLS is the server's own certificate, manage.TLS_DIR/fullchain.pem plus
privkey.pem, so the panel is the same name and the same trust as every
tunnel on the box. A certificate renewal therefore wants a panel restart,
the same as HAProxy and nginx.

DNSTT and OpenVPN have no account list of their own: they are SSH accounts
shown through their own cards, and the pages say so rather than pretending.
"""
import argparse
import base64
import contextlib
import datetime
import getpass
import gzip
import hashlib
import hmac
import html
import http.cookies
import importlib.util
import inspect
import io
import json
import math
import os
import re
import secrets
import shutil
import socket
import ssl
import string
import sys
import tempfile
import threading
import time
import traceback
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def _manage_path():
    candidates = [os.environ.get("VPS_AUTOSCRIPT_MANAGE"),
                  os.path.join(os.path.dirname(os.path.abspath(__file__)),
                               "manage.py"),
                  "/usr/local/lib/vps-autoscript/manage.py"]
    for candidate in candidates:
        if candidate and os.path.isfile(candidate):
            return candidate
    return "/usr/local/lib/vps-autoscript/manage.py"


def _load_manage():
    spec = importlib.util.spec_from_file_location("vps_manage",
                                                  _manage_path())
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


manage = _load_manage()


def _env_port():
    try:
        port = int(os.environ.get("VPS_AUTOSCRIPT_PANEL_PORT", "2083"))
    except ValueError:
        return 2083
    return port if 0 < port < 65536 else 2083


PANEL_PORT = _env_port()
PANEL_BIND = os.environ.get("VPS_AUTOSCRIPT_PANEL_BIND", "0.0.0.0")
AUTH_PATH = os.environ.get("VPS_AUTOSCRIPT_PANEL_AUTH",
                           f"{manage.ETC_DIR}/web-panel.json")
SETUP_CODE_PATH = os.environ.get(
    "VPS_AUTOSCRIPT_PANEL_SETUP_CODE",
    os.path.join(os.path.dirname(AUTH_PATH) or ".",
                 "web-panel-setup-code.txt"))
NO_TLS = os.environ.get("VPS_AUTOSCRIPT_PANEL_NO_TLS") == "1"
COOKIE = "vps_panel_session"
SESSION_IDLE = 2 * 3600          # two quiet hours and you log in again
SESSION_ABSOLUTE = 12 * 3600     # and twelve hours however busy you are
BODY_LIMIT = 64 * 1024           # the biggest honest form is a 4 KiB banner
LOGIN_FAILURES = 8               # per source IP, per window below
LOGIN_WINDOW = 15 * 60
USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,31}$")
_SCRYPT = {"n": 2 ** 14, "r": 8, "p": 1, "dklen": 32}
_SETUP_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"  # no look-alikes
_SETUP_RE = re.compile(r"^[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$")
_SETUP_LOCK = threading.RLock()

# key -> (label, manage.py kind, one-line note, glyph). The same eight
# doors as the Telegram panel, in the same order.
PROTOCOLS = {
    "ssh": ("SSH", "ssh", "Dropbear · WS · any payload", "⌁"),
    "vmess": ("VMess", "vmess", "WS · gRPC", "◈"),
    "vless": ("VLESS", "vless", "WS · gRPC", "◆"),
    "trojan": ("Trojan", "trojan", "WS · gRPC", "▲"),
    "shadowsocks": ("Shadowsocks", "shadowsocks", "WS · 8388", "●"),
    "hysteria": ("Hysteria2", "hysteria", "UDP 53/443 · hopping", "»"),
    "dnstt": ("DNSTT", "ssh", "DNS tunnel · UDP 53", "≋"),
    "openvpn": ("OpenVPN", "ssh", "TCP/UDP 1194 · udpgw", "⬡"),
}
PASSWORD_PROTOS = ("ssh", "dnstt", "openvpn", "hysteria", "trojan",
                   "shadowsocks")
LIMIT_LABEL = {"ssh": "Session limit", "dnstt": "Session limit",
               "openvpn": "Session limit", "hysteria": "Device limit"}

# manage.py prints its cards. redirect_stdout is process-wide, so captured
# calls are serialised: two admins creating accounts in the same second get
# one at a time, which the state file wants anyway.
_CAPTURE_LOCK = threading.RLock()


def capture(fn, *args, **kwargs):
    """(return value, printed text) for a manage.py function."""
    buffer = io.StringIO()
    with _CAPTURE_LOCK, contextlib.redirect_stdout(buffer):
        result = fn(*args, **kwargs)
    return result, buffer.getvalue()


def quiet(fn, *args, **kwargs):
    return capture(fn, *args, **kwargs)[0]


def notices(text):
    """manage.py lines the operator must not miss: an account brought back
    by raising its quota, or why it is still disabled."""
    keep = ("re-enabled ", "still disabled", "warning:")
    return [("ok" if line.strip().startswith("re-enabled ") else "warn",
             line.strip())
            for line in (text or "").splitlines()
            if line.strip().startswith(keep)]


# --------------------------------------------------------------------------
# Credentials: one operator, scrypt, no default, 0600
# --------------------------------------------------------------------------

def _read_auth():
    try:
        with open(AUTH_PATH, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    if (data.get("algorithm") != "scrypt"
            or not USERNAME_RE.match(str(data.get("username", "")))):
        return None
    try:
        base64.b64decode(data["salt"], validate=True)
        base64.b64decode(data["hash"], validate=True)
        params = {k: int(data["params"][k]) for k in ("n", "r", "p", "dklen")}
    except (KeyError, TypeError, ValueError):
        return None
    # A hand-edited file must not be able to ask scrypt for a gigabyte.
    if not (2 ** 10 <= params["n"] <= 2 ** 20 and 1 <= params["r"] <= 32
            and 1 <= params["p"] <= 16 and 16 <= params["dklen"] <= 64):
        return None
    return data


def is_configured():
    """True only when a usable credential file exists."""
    return _read_auth() is not None


def _new_setup_code():
    raw = "".join(secrets.choice(_SETUP_ALPHABET) for _ in range(12))
    code = "-".join(raw[i:i + 4] for i in (0, 4, 8))
    # Plaintext on purpose, 0600 root-only: the terminal menu must be able
    # to show it to the owner. It is one-time and deleted on setup; anyone
    # who can read it is already root on the box.
    manage.atomic_write(SETUP_CODE_PATH, code + "\n", 0o600)
    return code


def ensure_setup_code():
    """The pending one-time code, creating it when unconfigured."""
    with _SETUP_LOCK:
        if is_configured():
            return None
        try:
            with open(SETUP_CODE_PATH, encoding="utf-8") as fh:
                code = fh.read().strip().upper()
            if _SETUP_RE.match(code):
                return code
        except OSError:
            pass
        return _new_setup_code()


def _normalise_code(value):
    return re.sub(r"[^A-Za-z0-9]", "", value or "").upper()


def check_setup_code(value):
    code = ensure_setup_code()
    return bool(code) and hmac.compare_digest(
        _normalise_code(value), _normalise_code(code))


def _auth_fingerprint():
    """Sessions are tied to the exact credential file they logged in
    against, so clearing or replacing it elsewhere logs this panel out."""
    try:
        with open(AUTH_PATH, "rb") as fh:
            return hashlib.sha256(fh.read()).hexdigest()
    except OSError:
        return None


def set_credentials(username, password):
    """Store the one panel login. Raises ValueError with a plain reason."""
    username = (username or "").strip()
    if not USERNAME_RE.match(username):
        raise ValueError("username must be 3-32 letters, digits, dot, "
                         "- or _, starting with a letter or digit")
    if not password or len(password) < 10:
        raise ValueError("password must be at least 10 characters")
    if "\n" in password or "\r" in password:
        raise ValueError("password must not contain a newline")
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, **_SCRYPT)
    payload = {
        "format": "vps-autoscript-web-panel", "version": 1,
        "username": username, "algorithm": "scrypt",
        "params": dict(_SCRYPT),
        "salt": base64.b64encode(salt).decode(),
        "hash": base64.b64encode(digest).decode(),
        "updated": datetime.datetime.now().isoformat(timespec="seconds"),
    }
    # manage.atomic_write chmods before the rename: 0600 from the first byte.
    manage.atomic_write(AUTH_PATH, json.dumps(payload, indent=2) + "\n", 0o600)
    with contextlib.suppress(OSError):
        os.unlink(SETUP_CODE_PATH)   # one-time: gone however setup happened
    return username


def clear_credentials():
    """Remove the panel login and mint a fresh one-time setup code.
    True when there was a login to remove."""
    with _SETUP_LOCK:
        try:
            os.unlink(AUTH_PATH)
            removed = True
        except FileNotFoundError:
            removed = False
        _new_setup_code()            # old code, if any, never works again
        return removed


def check_credentials(username, password):
    """Constant-time answer, and the same scrypt work whether the username
    was right or not, so timing does not give the username away."""
    data = _read_auth()
    if data is None:
        return False
    params = {k: int(data["params"][k]) for k in ("n", "r", "p", "dklen")}
    digest = hashlib.scrypt((password or "").encode("utf-8"),
                            salt=base64.b64decode(data["salt"]), **params)
    user_ok = hmac.compare_digest((username or "").strip().encode(),
                                  data["username"].encode())
    pass_ok = hmac.compare_digest(digest, base64.b64decode(data["hash"]))
    return bool(user_ok and pass_ok)


def panel_url(domain):
    host = (domain or "").strip()
    host = re.sub(r"^[A-Za-z][A-Za-z0-9+.-]*://", "", host).split("/")[0]
    return f"https://{host}:{PANEL_PORT}/"


class RateLimiter:
    """Login failures per source IP in a sliding window. Success clears
    the IP; a locked-out IP is told to wait, never whether a guess was
    close."""

    def __init__(self, limit=LOGIN_FAILURES, window=LOGIN_WINDOW):
        self.limit, self.window = limit, window
        self._failures = {}
        self._lock = threading.Lock()

    def _fresh(self, ip, now):
        kept = [t for t in self._failures.get(ip, ()) if now - t < self.window]
        if kept:
            self._failures[ip] = kept
        else:
            self._failures.pop(ip, None)
        return kept

    def blocked(self, ip, now=None):
        with self._lock:
            return len(self._fresh(ip, now or time.time())) >= self.limit

    def fail(self, ip, now=None):
        with self._lock:
            now = now or time.time()
            self._failures[ip] = self._fresh(ip, now) + [now]
            return len(self._failures[ip]) >= self.limit

    def succeed(self, ip):
        with self._lock:
            self._failures.pop(ip, None)


class Sessions:
    """Server-side sessions in memory. The cookie is only a random key;
    the username, CSRF token, flashes and any shown-once password never
    leave this process."""

    def __init__(self):
        self._data = {}
        self._lock = threading.Lock()

    def create(self, username=None):
        token = secrets.token_urlsafe(32)
        now = time.time()
        session = {"username": username, "csrf": secrets.token_urlsafe(32),
                   "created": now, "seen": now, "flash": [], "once": {},
                   "auth": _auth_fingerprint() if username else None}
        with self._lock:
            self._prune(now)
            self._data[token] = session
        return token, session

    def get(self, token):
        if not token:
            return None
        now = time.time()
        with self._lock:
            session = self._data.get(token)
            if session is None:
                return None
            if (now - session["seen"] > SESSION_IDLE
                    or now - session["created"] > SESSION_ABSOLUTE
                    or (session["username"]
                        and session["auth"] != _auth_fingerprint())):
                self._data.pop(token, None)
                return None
            session["seen"] = now
            return session

    def drop(self, token):
        with self._lock:
            self._data.pop(token, None)

    def drop_others(self, keep):
        with self._lock:
            self._data = {t: s for t, s in self._data.items() if t == keep}

    def _prune(self, now):
        self._data = {t: s for t, s in self._data.items()
                      if now - s["seen"] <= SESSION_IDLE
                      and now - s["created"] <= SESSION_ABSOLUTE}


SESSIONS = Sessions()
LIMITER = RateLimiter()
SETUP_LIMITER = RateLimiter()


# --------------------------------------------------------------------------
# Small rendering helpers. e() is applied to everything that came from
# state, the request, the filesystem or manage.py -- no exceptions, because
# an account name is validated today and a banner or domain may not be.
# --------------------------------------------------------------------------

def e(value):
    return html.escape("" if value is None else str(value), quote=True)


def q(value):
    return urllib.parse.quote(str(value), safe="")


def account_url(proto, name):
    return f"/accounts/{q(proto)}/{q(name)}"


def accounts_of(state, proto):
    kind = PROTOCOLS[proto][1]
    if kind == "ssh":
        return list(state["ssh"])
    if kind == "hysteria":
        return list(state.get("hysteria", []))
    return [a for a in state["xray"] if a["protocol"] == kind]


def csrf_field(session):
    return f'<input type="hidden" name="csrf" value="{e(session["csrf"])}">'


def bar_html(fraction, label=""):
    if fraction is None:
        return ('<div class="bar unlimited" role="img" '
                f'aria-label="{e(label or "unlimited")}"><span></span></div>')
    fraction = max(0.0, float(fraction))
    width = min(100.0, fraction * 100)
    if 0 < width < 1.5:
        width = 1.5          # real traffic is never drawn as nothing
    tone = "bad" if fraction >= 0.9 else "warn" if fraction >= 0.75 else "good"
    return (f'<div class="bar {tone}" role="progressbar" '
            f'aria-valuenow="{fraction * 100:.1f}" aria-valuemin="0" '
            f'aria-valuemax="100" aria-label="{e(label)}">'
            f'<span style="width:{width:.2f}%"></span></div>')


def quota_html(acct, compact=False):
    """manage.py's own quota wording, so GB, percent and remaining match
    the terminal and Telegram cards to the digit."""
    headline, fraction, detail = manage._quota_display(acct)
    return (f'<div class="quota{" compact" if compact else ""}">'
            f'<div class="quota-top"><strong>{e(headline)}</strong>'
            f'<span>{e(detail)}</span></div>'
            f'{bar_html(fraction, headline)}</div>')


def status_pill(acct):
    status = manage._status_text(acct)
    tone = "good" if status == "ACTIVE" else "bad"
    return f'<span class="pill {tone}">{e(status)}</span>'


def copy_block(label, value, ident, href=None):
    link = (f'<a class="mini" href="{e(href)}">Open</a>' if href else "")
    return (f'<div class="copy"><div class="copy-head"><span>{e(label)}</span>'
            f'<span class="copy-actions">{link}'
            f'<button type="button" class="mini" data-copy="{e(ident)}">'
            f'Copy</button></span></div>'
            f'<code id="{e(ident)}">{e(value)}</code></div>')


def kv_rows(pairs):
    rows = []
    for label, value in pairs:
        if value is None:
            continue
        rows.append(f'<div class="kv"><span>{e(label)}</span>'
                    f'<strong>{e(value)}</strong></div>')
    return "".join(rows)


def field(label, name, value="", kind="text", hint="", required=False,
          attrs=""):
    return (f'<label class="field"><span>{e(label)}</span>'
            f'<input type="{e(kind)}" name="{e(name)}" value="{e(value)}"'
            f'{" required" if required else ""} {attrs}>'
            + (f'<small>{e(hint)}</small>' if hint else "") + "</label>")


def number(form, name, label, integer=True, low=0, high=None, default=None):
    raw = (form.get(name) or "").strip()
    if raw == "" and default is not None:
        return default
    try:
        value = int(raw) if integer else float(raw)
    except ValueError:
        raise ValueError(f"{label} must be a number")
    if not math.isfinite(value) or value < low or (high is not None
                                                   and value > high):
        raise ValueError(f"{label} must be between {low} and {high}"
                         if high is not None else f"{label} must be {low} or more")
    return value


# --------------------------------------------------------------------------
# Ookla Speedtest. manage.run_speedtest(progress=None) -> dict, raising
# ManageError on a concurrent run, a timeout or a CLI failure, and calling
# progress with a live snapshot dict per event when given one (an older
# manage.py without the keyword is called plain); speedtest_history() ->
# up to 20 result dicts newest first. The test page itself is always blank
# until Start is clicked -- earlier tests live only in the history table,
# and a finished run is shown once, to the session that started it.
# The run takes ~30s, so a POST only starts
# a thread and the page polls /speedtest/status: ThreadingHTTPServer
# would survive a synchronous run, but the browser (and any proxy in
# front of it) would sit on a dead request with no way to say "still
# going", and a reload would lose the result.
# --------------------------------------------------------------------------

SPEEDTEST_TERMS = ("Ookla Speedtest® CLI — personal, non-commercial "
                   "use only under Ookla's terms. A test uses real "
                   "bandwidth and sends the result to Ookla.")
_SPEEDTEST_LOCK = threading.Lock()
_SPEEDTEST = {"running": False, "started": None, "error": None,
              "result": None, "live": None, "run_id": None}
_SPEEDTEST_KEYS = ("timestamp", "server_name", "server_location",
                   "server_country", "server_id", "isp", "ping_ms",
                   "jitter_ms", "download_mbps", "upload_mbps",
                   "packet_loss", "result_url", "download_bytes",
                   "upload_bytes")


def _st_number(value):
    """A finite float from manage.py's dict, or None. Ookla strings are
    escaped at render; numbers are never trusted to be numbers."""
    if isinstance(value, bool) or value is None:
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) else None


def _st_mbps(value):
    number = _st_number(value)
    if number is None:
        return "—"
    if abs(number) >= 10000:
        return f"{number:,.0f}"
    if abs(number) >= 1000:
        return f"{number:,.1f}"
    return f"{number:,.2f}"


def _st_ms(value):
    number = _st_number(value)
    return "—" if number is None else f"{number:.2f}"


def _st_time(value):
    """ISO string (Ookla's own, usually ...Z) or epoch, readably; any
    other string is shown as it came, escaped by the caller."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            moment = datetime.datetime.fromtimestamp(
                value, datetime.timezone.utc)
        except (OverflowError, OSError, ValueError):
            return str(value)
        return moment.strftime("%d %b %Y · %H:%M UTC")
    text = str(value or "").strip()
    if not text:
        return "—"
    try:
        moment = datetime.datetime.fromisoformat(
            text[:-1] + "+00:00" if text.endswith("Z") else text)
    except ValueError:
        return text
    if moment.tzinfo is not None:
        moment = moment.astimezone(datetime.timezone.utc)
        return moment.strftime("%d %b %Y · %H:%M UTC")
    return moment.strftime("%d %b %Y · %H:%M")


def _st_url(value):
    """The result link, only if it really is https on speedtest.net.
    It arrives from a network tool's JSON, so it is not linked blind:
    no other scheme or host, no credentials, no odd port."""
    text = str(value or "").strip()
    try:
        parts = urllib.parse.urlsplit(text)
        port = parts.port
    except ValueError:
        return None
    host = (parts.hostname or "").lower()
    if (parts.scheme != "https" or parts.username or parts.password
            or port not in (None, 443)
            or not (host == "speedtest.net"
                    or host.endswith(".speedtest.net"))):
        return None
    return text


def _st_error_text(message):
    if re.search(r"already|in progress|another speedtest|concurrent|"
                 r"is running", str(message), re.IGNORECASE):
        return ("A Speedtest is already running — terminal, Telegram "
                "and this panel share the same lock. Give it about 30 "
                "seconds; the result lands in History.")
    return str(message)


SPEEDTEST_PHASES = {
    "starting": ("🔎", "Finding server"),
    "ping": ("🏓", "Ping"),
    "download": ("⬇️", "Download"),
    "upload": ("⬆️", "Upload"),
    "result": ("🏁", "Finishing up"),
}
SPEEDTEST_SCALE = "Log scale · 10 · 100 · 1,000 · 10,000 Mbps"


def _st_accepts_progress(fn):
    """True if run_speedtest can be called as fn(progress=...).

    Decided from the signature, never by trying and catching TypeError:
    a failed-looking call may already have run a real, bandwidth-burning
    test, and retrying it plain would run a second one."""
    if fn is None:
        return False
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return False
    param = params.get("progress")
    if param is not None:
        return param.kind in (inspect.Parameter.POSITIONAL_OR_KEYWORD,
                              inspect.Parameter.KEYWORD_ONLY)
    return any(q.kind is inspect.Parameter.VAR_KEYWORD
               for q in params.values())


def _st_fraction(value):
    number = _st_number(value)
    return None if number is None else max(0.0, min(1.0, number))


def _st_nonnegative(value):
    number = _st_number(value)
    return number if number is not None and number >= 0 else None


def _speedtest_live_public(value):
    """One live-progress snapshot, sanitised for JSON and the page, or
    None. Known phases and keys only; fractions clamped, speeds finite
    and non-negative, strings trimmed and capped."""
    if not isinstance(value, dict):
        return None
    phase = str(value.get("phase") or "").strip().lower()
    if phase not in SPEEDTEST_PHASES:
        return None
    snap = {"phase": phase,
            "overall": _st_fraction(value.get("overall")),
            "progress": _st_fraction(value.get("progress")),
            "elapsed_s": _st_nonnegative(value.get("elapsed_s")) or 0.0}
    for key in ("server_name", "server_location", "server_country", "isp"):
        raw = value.get(key)
        snap[key] = ("" if raw is None else str(raw)).strip()[:200]
    for key in ("ping_ms", "jitter_ms", "download_mbps", "upload_mbps"):
        snap[key] = _st_nonnegative(value.get(key))
    return snap


def _st_gauge_percent(value):
    """Ring fill on a fixed log scale to 10,000 Mbps.

    Linear to 1 Gbps pinned this class of VPS (about 9,960 down / 994
    up) at full, and linear to 10 Gbps would draw ordinary speeds as
    nothing. Log puts 10 / 100 / 1,000 / 10,000 Mbps at about
    26 / 50 / 75 / 100 percent, the same ring live and final; the
    number in the middle is always the exact measurement. The page's
    JavaScript carries the identical formula."""
    number = _st_nonnegative(value)
    if not number:
        return 0.0
    percent = min(100.0, math.log10(1 + number) / math.log10(10001) * 100)
    return max(1.5, percent)   # a real speed is never drawn as nothing


def _speedtest_last():
    """(result-or-None, error-or-None). A missing API or an unreadable
    cache must never take the history table down with it."""
    fn = getattr(manage, "last_speedtest", None)
    if fn is None:
        return None, None
    try:
        result = fn()
    except Exception as exc:
        return None, str(exc) or exc.__class__.__name__
    return (result if isinstance(result, dict) and result else None), None


def _speedtest_public(result):
    """Known keys only, JSON-safe, result_url already validated."""
    if not isinstance(result, dict) or not result:
        return None
    out = {}
    for key in _SPEEDTEST_KEYS:
        value = result.get(key)
        if key == "result_url":
            out[key] = _st_url(value)
        elif value is None or isinstance(value, (str, int, float)) \
                and not isinstance(value, bool):
            out[key] = value if not isinstance(value, float) \
                or math.isfinite(value) else None
        else:
            out[key] = str(value)
    return out


def _speedtest_history():
    """(results newest first, error-or-None), at most 20, known keys
    only. manage.speedtest_history() when it exists; an older manage.py
    falls back to just the cached last result, if any."""
    fn = getattr(manage, "speedtest_history", None)
    if fn is None:
        last, error = _speedtest_last()
        rows = [last] if last else []
    else:
        try:
            rows, error = fn(), None
        except Exception as exc:
            return [], str(exc) or exc.__class__.__name__
        if not isinstance(rows, (list, tuple)):
            return [], None
    public = [_speedtest_public(r) for r in rows[:20]]
    return [r for r in public if r], error


def speedtest_status(session=None):
    """Poll state. Live numbers, the result and the error belong only
    to the session that started this run: another session (or a fresh
    page load) gets a blank test page, never somebody else's -- or its
    own earlier -- numbers pre-filled. No cache or history read here;
    this is polled every 500ms during a run."""
    with _SPEEDTEST_LOCK:
        running = _SPEEDTEST["running"]
        started = _SPEEDTEST["started"]
        error = _SPEEDTEST["error"]
        result = _SPEEDTEST["result"]
        live = _SPEEDTEST["live"]
        run_id = _SPEEDTEST["run_id"]
    own = bool(session and run_id
               and session.get("speedtest_run") == run_id)
    fn = getattr(manage, "run_speedtest", None)
    return {"running": running, "own_run": own,
            "elapsed_seconds": (round(time.time() - started, 1)
                                if running and started else None),
            "error": error if own and not running else None,
            "cache_error": None,
            "live": dict(live) if own and running and live else None,
            "live_available": _st_accepts_progress(fn),
            "result": _speedtest_public(result)
                      if own and not running else None,
            "available": fn is not None}


def _speedtest_progress_callback(run_id):
    """Store the newest sanitised snapshot for the poll. Never raises
    into manage.py: decoration must not abort a real test."""
    def progress(snapshot):
        try:
            snap = _speedtest_live_public(snapshot)
            if snap is None:
                return
            with _SPEEDTEST_LOCK:
                if _SPEEDTEST["running"] and _SPEEDTEST["run_id"] == run_id:
                    _SPEEDTEST["live"] = snap
        except Exception:
            pass
    return progress


def _speedtest_worker(run_id):
    try:
        # Direct, never capture()/quiet(): redirect_stdout is
        # process-wide and _CAPTURE_LOCK would stall every other panel
        # action for the whole 30-second run.
        fn = manage.run_speedtest
        result = (fn(progress=_speedtest_progress_callback(run_id))
                  if _st_accepts_progress(fn) else fn())
        if not isinstance(result, dict) or not result:
            raise RuntimeError("Speedtest finished but returned no result")
        error = None
    except Exception as exc:
        # ManageError (concurrent / timeout / CLI) and anything else
        # alike: kept as a sentence for the page, never a traceback.
        if not isinstance(exc, manage.ManageError):
            traceback.print_exc()
        result, error = None, _st_error_text(
            str(exc) or exc.__class__.__name__)
    with _SPEEDTEST_LOCK:
        if _SPEEDTEST["run_id"] == run_id:
            _SPEEDTEST.update(running=False, started=None, error=error,
                              result=result, live=None)


def start_speedtest():
    """The new run's id, or None if this panel already has one going.
    A run started in the terminal or Telegram is refused by manage.py's
    own lock, inside the thread, and lands as the error. The caller
    keeps the id in its session; that alone is what entitles a page to
    the live numbers and the one showing of the result."""
    if getattr(manage, "run_speedtest", None) is None:
        raise ValueError("manage.py on this server has no Ookla "
                         "Speedtest yet — update the script first")
    run_id = secrets.token_hex(8)
    with _SPEEDTEST_LOCK:
        if _SPEEDTEST["running"]:
            return None
        _SPEEDTEST.update(running=True, started=time.time(), error=None,
                          result=None, live=None, run_id=run_id)
    try:
        threading.Thread(target=_speedtest_worker, args=(run_id,),
                         name="ookla-speedtest", daemon=True).start()
    except Exception:
        with _SPEEDTEST_LOCK:
            _SPEEDTEST.update(running=False, started=None, live=None,
                              run_id=None)
        raise
    return run_id


CSS = """
*{box-sizing:border-box}html{color-scheme:dark;scroll-behavior:smooth}
:root{--bg:#05070d;--ink:#eef2ff;--mut:#98a5c2;--dim:#6d7a99;--line:rgba(159,178,230,.14);
--glass:linear-gradient(155deg,#1a2342,#0d1326 55%,#0a0e1d);
--cyan:#22d3ee;--violet:#8b5cf6;--mint:#2ee6a8;--rose:#fb5e7e;--amber:#fbbf24;
--r:20px;--shadow:0 6px 18px rgba(0,0,0,.32),inset 0 1px 0 rgba(255,255,255,.07)}
body{margin:0;font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Inter,Helvetica,Arial,sans-serif;background:var(--bg);color:var(--ink);-webkit-font-smoothing:antialiased;overflow-x:hidden}
body:before{content:"";position:fixed;inset:0;z-index:-1;pointer-events:none;background:
 radial-gradient(640px 420px at 10% -5%,rgba(0,199,255,.18),transparent 65%),
 radial-gradient(600px 420px at 95% 0%,rgba(124,58,237,.2),transparent 65%),
 radial-gradient(520px 380px at 75% 105%,rgba(0,201,167,.09),transparent 66%),
 linear-gradient(180deg,#080c18,#05070d 60%)}
@keyframes rise{from{opacity:0;transform:translateY(14px)}to{opacity:1;transform:none}}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.45}}
@keyframes spin{to{transform:rotate(360deg)}}
a{color:#67e8f9;text-decoration:none}a:hover{text-decoration:underline}
::selection{background:rgba(34,211,238,.35)}
:focus-visible{outline:2px solid var(--cyan);outline-offset:2px;border-radius:8px}
.ic{width:19px;height:19px;flex:none;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}
.shell{position:relative;display:grid;grid-template-columns:264px minmax(0,1fr);min-height:100vh}
/* ---- sidebar / drawer ---- */
.side{position:sticky;top:0;height:100vh;height:100dvh;padding:24px 16px 20px;overflow-y:auto;scrollbar-width:none;
 background:linear-gradient(180deg,#0d1224,#070a14);border-right:1px solid var(--line);z-index:40}
.side::-webkit-scrollbar{display:none}
.brand{display:flex;gap:12px;align-items:center;padding:2px 6px 22px}
.mark{position:relative;width:44px;height:44px;flex:none;border-radius:14px;display:grid;place-items:center;color:#fff;
 background:linear-gradient(135deg,#06b6d4,#6366f1 55%,#a855f7);box-shadow:0 12px 30px rgba(80,90,255,.45),inset 0 1px 0 rgba(255,255,255,.45)}
.mark .ic{width:24px;height:24px;stroke-width:2.1}
.brand b{display:block;letter-spacing:.09em;font-size:13px;background:linear-gradient(90deg,#fff,#a5f3fc);-webkit-background-clip:text;background-clip:text;color:transparent}
.brand small{display:block;color:var(--mut);font-size:11.5px;font-weight:800;letter-spacing:.1em}
.version-badge{display:inline-block;margin-top:5px;padding:2px 8px;border:1px solid rgba(103,232,249,.35);border-radius:99px;background:rgba(34,211,238,.12);color:#9cecff;font-size:11px;font-weight:900;letter-spacing:.05em;white-space:nowrap}
.topbar .version-badge{margin:0 6px 0 0;padding:0 6px}
.navlabel{margin:20px 10px 7px;color:#5b688a;font-size:10.5px;font-weight:850;letter-spacing:.2em;text-transform:uppercase}
.nav{display:grid;gap:3px}
.nav a{position:relative;display:flex;align-items:center;gap:11px;padding:10px 12px;border-radius:13px;color:#aebad6;font-weight:650;font-size:14.5px;transition:background .18s,color .18s,transform .18s}
.nav a .ic{color:#71809f;transition:color .18s}
.nav a:hover{background:rgba(130,160,235,.09);text-decoration:none;color:#fff;transform:translateX(2px)}
.nav a:hover .ic{color:var(--cyan)}
.nav a.on{color:#fff;background:linear-gradient(92deg,rgba(34,211,238,.18),rgba(139,92,246,.16));box-shadow:inset 0 0 0 1px rgba(103,232,249,.24),0 8px 22px rgba(20,60,140,.25)}
.nav a.on:before{content:"";position:absolute;left:-16px;top:22%;bottom:22%;width:3px;border-radius:3px;background:linear-gradient(180deg,var(--cyan),var(--violet));box-shadow:0 0 12px var(--cyan)}
.nav a.on .ic{color:#67e8f9}
.nav em{margin-left:auto;font-style:normal;font-size:11.5px;font-weight:800;color:#93a3c4;background:rgba(130,160,235,.13);border:1px solid rgba(159,178,230,.14);border-radius:99px;padding:1px 8px}
.sidefoot{margin:24px 6px 0;padding:14px;border-radius:16px;font-size:12px;color:var(--mut);
 background:linear-gradient(150deg,rgba(34,211,238,.1),rgba(139,92,246,.1));border:1px solid rgba(103,232,249,.16)}
.sidefoot b{color:#e0f7ff;display:flex;gap:8px;align-items:center;margin-bottom:3px}
.scrim{display:none}.topbar{display:none}.tabbar{display:none}
/* ---- layout / header ---- */
.main{min-width:0;padding:32px clamp(16px,3.4vw,44px) 60px;max-width:1360px;width:100%;margin:0 auto}
.main>*{animation:rise .32s ease-out both}
.main>*:nth-child(2){animation-delay:.05s}.main>*:nth-child(3){animation-delay:.1s}
.main>*:nth-child(4){animation-delay:.15s}.main>*:nth-child(n+5){animation-delay:.2s}
.top{display:flex;justify-content:space-between;gap:18px;align-items:flex-start;margin-bottom:24px}
.eyebrow{display:inline-flex;align-items:center;gap:8px;color:#67e8f9;font-size:10.5px;font-weight:900;letter-spacing:.22em;text-transform:uppercase}
.eyebrow:before{content:"";width:22px;height:2px;border-radius:2px;background:linear-gradient(90deg,var(--cyan),transparent)}
h1{font-size:clamp(28px,4.4vw,42px);line-height:1.05;margin:7px 0 7px;letter-spacing:-.038em;font-weight:850;
 background:linear-gradient(95deg,#fff 30%,#b9c8ee);-webkit-background-clip:text;background-clip:text;color:transparent}
h2{font-size:17.5px;margin:0 0 5px;letter-spacing:-.018em}h3{font-size:15px;margin:0}
.lede,.muted{color:var(--mut)}.lede{margin:0;max-width:780px}
.userbox{display:flex;gap:11px;align-items:center;white-space:nowrap;padding:7px 8px 7px 7px;border-radius:99px;
 background:#111831;border:1px solid var(--line);max-width:100%}
.avatar{width:36px;height:36px;flex:none;border-radius:50%;display:grid;place-items:center;font-weight:850;color:#fff;
 background:linear-gradient(135deg,#0ea5b7,#7c3aed);box-shadow:0 6px 16px rgba(80,90,255,.4),inset 0 1px 0 rgba(255,255,255,.4)}
.userbox .btn{border-radius:99px;padding:7px 13px}
.userbox>div{min-width:0}.userbox b{display:block;max-width:170px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.userbox form{flex:none}
.grid{display:grid;gap:16px}.cols2{grid-template-columns:repeat(2,minmax(0,1fr))}.cols3{grid-template-columns:repeat(3,minmax(0,1fr))}.cols4{grid-template-columns:repeat(4,minmax(0,1fr))}
.card{position:relative;background:var(--glass);border:1px solid var(--line);border-radius:var(--r);padding:20px;
 box-shadow:var(--shadow)}
.cardhead{display:flex;justify-content:space-between;gap:14px;align-items:flex-start;margin-bottom:15px;flex-wrap:wrap}
.stat{font-size:31px;font-weight:860;letter-spacing:-.042em;line-height:1.08;font-variant-numeric:tabular-nums}
.stat small{font-size:13px;color:var(--dim);letter-spacing:0;font-weight:650}
.label{color:var(--dim);font-size:10.5px;font-weight:880;letter-spacing:.17em;text-transform:uppercase;margin-bottom:9px}
.section{margin-top:16px}.split{display:grid;grid-template-columns:minmax(0,1.35fr) minmax(300px,.75fr);gap:16px;align-items:start}
.foot{color:#525f7e;font-size:12px;margin-top:30px;text-align:center}
.credit{text-align:center;color:var(--dim);font-size:12.5px;line-height:1.85;margin-top:10px;overflow-wrap:anywhere}
.credit a{color:#9cecff;font-weight:700}
/* ---- dashboard hero, rings, charts ---- */
.hero{overflow:hidden;padding:24px;background:
 radial-gradient(560px 240px at 8% -30%,rgba(34,211,238,.3),transparent 65%),
 radial-gradient(520px 260px at 96% 120%,rgba(168,85,247,.32),transparent 65%),
 linear-gradient(150deg,rgba(28,38,74,.82),rgba(11,15,32,.88))}
.hero-grid{display:flex;gap:20px;align-items:center;justify-content:space-between;flex-wrap:wrap}
.hero-id{display:flex;gap:16px;align-items:center;min-width:0}
.hero-id .mark{width:58px;height:58px;border-radius:18px}.hero-id .mark .ic{width:31px;height:31px}
.hero-domain{font-size:clamp(19px,3vw,26px);font-weight:850;letter-spacing:-.03em;overflow-wrap:anywhere;line-height:1.15}
.hero-sub{color:#a9b7d8;font-size:13px;margin-top:3px;overflow-wrap:anywhere}
.livedot{display:inline-block;width:9px;height:9px;border-radius:50%;background:var(--mint);animation:pulse 2s infinite;vertical-align:1px}
.hero-stats{display:flex;gap:10px;flex-wrap:wrap}
.hero-stat{min-width:118px;padding:13px 17px;border-radius:16px;background:rgba(6,9,20,.46);border:1px solid rgba(180,200,255,.15)}
.hero-stat b{display:block;font-size:25px;letter-spacing:-.035em;line-height:1.1;font-variant-numeric:tabular-nums;overflow-wrap:anywhere}
.hero-stat span{display:block;margin-top:3px;color:var(--mut);font-size:10.5px;font-weight:850;letter-spacing:.14em;text-transform:uppercase}
.hero-stat a{color:inherit}.hero-stat a:hover{text-decoration:none}
@property --p{syntax:"<number>";inherits:false;initial-value:0}
.rescard{overflow:hidden}
.res-top{display:flex;gap:16px;align-items:center}
.ring{--p:0;position:relative;width:112px;height:112px;flex:none;border-radius:50%;display:grid;place-items:center;
 background:conic-gradient(from -90deg,var(--c1),var(--c2) calc(var(--p)*1%),rgba(130,155,220,.13) calc(var(--p)*1%));
 box-shadow:0 12px 30px rgba(0,0,0,.35),inset 0 0 0 1px rgba(180,200,255,.1);transition:--p .7s cubic-bezier(.2,.8,.2,1)}
.ring:before{content:"";position:absolute;inset:9px;border-radius:50%;background:linear-gradient(180deg,#101831,#0a0f20);border:1px solid rgba(180,200,255,.09)}
.ring.cpu{--c1:#06b6d4;--c2:#67e8f9}.ring.ram{--c1:#7c3aed;--c2:#d8b4fe}.ring.disk{--c1:#059669;--c2:#6ee7b7}
.ring-in{position:relative;text-align:center}
.ring-in b{display:block;font-size:24px;font-weight:880;letter-spacing:-.04em;line-height:1;font-variant-numeric:tabular-nums}
.ring-in span{color:var(--dim);font-size:9.5px;font-weight:880;letter-spacing:.16em;text-transform:uppercase}
.res-meta{min-width:0}.res-meta .big{font-size:16px;font-weight:800;overflow-wrap:anywhere;line-height:1.35}
.res-meta .muted{font-size:12.5px;margin-top:4px;overflow-wrap:anywhere}
.spark{display:block;width:100%;height:48px;margin-top:14px}
.netchart{display:block;width:100%;height:150px;margin-top:8px}
.net-rates{display:flex;gap:22px;flex-wrap:wrap;align-items:baseline}
.net-rates b{font-size:24px;letter-spacing:-.035em;font-variant-numeric:tabular-nums}
.net-rates .down{color:#67e8f9}.net-rates .up{color:#d8b4fe}
.net-rates small{color:var(--dim);font-size:11px;font-weight:850;letter-spacing:.12em;text-transform:uppercase;display:block}
.legend{display:flex;gap:16px;color:var(--dim);font-size:12px}
.legend i{display:inline-block;width:16px;height:3px;border-radius:3px;vertical-align:middle;margin-right:6px}
/* ---- bars, pills, services, protocols ---- */
.bar{height:9px;border-radius:99px;background:rgba(130,155,220,.14);overflow:hidden;margin-top:11px;box-shadow:inset 0 1px 3px rgba(0,0,0,.4)}
.bar span{display:block;height:100%;border-radius:99px;background:linear-gradient(90deg,#00c9a7,#22d3ee);box-shadow:0 0 14px rgba(34,211,238,.5);transition:width .6s cubic-bezier(.2,.8,.2,1)}
.bar.warn span{background:linear-gradient(90deg,#f59e0b,#fde047);box-shadow:0 0 14px rgba(251,191,36,.45)}
.bar.bad span{background:linear-gradient(90deg,#f43f5e,#fb923c);box-shadow:0 0 14px rgba(244,63,94,.5)}
.bar.unlimited span{width:100%;background:repeating-linear-gradient(115deg,rgba(103,232,249,.45) 0 8px,rgba(139,92,246,.2) 8px 16px)}
.quota-top{display:flex;justify-content:space-between;gap:12px;align-items:baseline}.quota-top span{color:var(--mut);font-size:12.5px;text-align:right}
.quota .bar{margin-top:7px}.quota.compact strong{font-size:13.5px}.quota.compact .bar{height:7px}
.services{display:grid;grid-template-columns:repeat(auto-fit,minmax(148px,1fr));gap:9px}
.service{display:flex;gap:10px;align-items:center;padding:11px 13px;border-radius:99px;font-weight:680;font-size:13.5px;
 background:rgba(7,11,22,.52);border:1px solid rgba(159,178,230,.11);transition:border-color .18s,transform .18s}
.service:hover{border-color:rgba(103,232,249,.3);transform:translateY(-1px)}
.dot{width:9px;height:9px;border-radius:50%;background:#5c6882;flex:none}
.dot.green{background:var(--mint)}
.dot.amber{background:var(--amber);box-shadow:0 0 12px rgba(251,191,36,.6)}
.dot.red{background:#fb7185;box-shadow:0 0 12px rgba(251,113,133,.65)}
.proto{display:block;color:inherit;overflow:hidden;transition:transform .2s cubic-bezier(.2,.8,.2,1),border-color .2s,box-shadow .2s}
.proto:before{content:"";position:absolute;inset:0 0 auto;height:1px;background:linear-gradient(90deg,transparent,var(--ac,#22d3ee),transparent);opacity:.75}
.proto:after{content:"";position:absolute;width:170px;height:170px;right:-80px;top:-95px;border-radius:50%;background:radial-gradient(circle,var(--ac,#22d3ee),transparent 68%);opacity:.16;pointer-events:none}
.proto:hover{transform:translateY(-4px);text-decoration:none;border-color:rgba(180,200,255,.32);box-shadow:0 10px 24px rgba(0,0,0,.4)}
.proto .tile{position:relative;z-index:1;width:48px;height:48px;border-radius:15px;display:grid;place-items:center;color:#fff;margin-bottom:14px;
 background:linear-gradient(135deg,var(--ac,#0891b2),var(--ac2,#6366f1));box-shadow:0 12px 26px rgba(0,0,0,.38),inset 0 1px 0 rgba(255,255,255,.42)}
.proto .tile .ic{width:24px;height:24px}
.proto .glyph{font-size:22px;color:#67e8f9}.proto p{color:var(--mut);margin:4px 0 16px;font-size:13px;position:relative;z-index:1}
.proto .stat,.proto h2,.proto .sub{position:relative;z-index:1}
.pill{display:inline-flex;align-items:center;gap:6px;border-radius:99px;padding:3.5px 11px;font-size:11px;font-weight:900;letter-spacing:.05em;border:1px solid transparent}
.pill.good{background:rgba(46,230,168,.11);color:#6ee7b7;border-color:rgba(46,230,168,.28)}
.pill.bad{background:rgba(251,94,126,.12);color:#fda4af;border-color:rgba(251,94,126,.3)}
.pill.dim{background:rgba(130,155,220,.12);color:#a9b7d8;border-color:rgba(159,178,230,.16)}
.pill.info{background:rgba(34,211,238,.11);color:#67e8f9;border-color:rgba(34,211,238,.3)}
/* ---- controls ---- */
.btn,button.btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;min-height:42px;
 border:1px solid rgba(159,178,230,.22);background:linear-gradient(180deg,rgba(38,50,88,.85),rgba(20,28,54,.9));
 color:var(--ink);border-radius:13px;padding:9px 16px;font:inherit;font-weight:760;cursor:pointer;
 box-shadow:inset 0 1px 0 rgba(255,255,255,.09),0 8px 20px rgba(0,0,0,.22);transition:transform .15s,border-color .15s,box-shadow .15s,filter .15s}
.btn:hover{border-color:rgba(103,232,249,.55);text-decoration:none;transform:translateY(-1px)}
.btn:active{transform:translateY(0) scale(.985)}
.btn.primary{background:linear-gradient(135deg,#0891b2,#6366f1 58%,#9333ea);border:1px solid rgba(255,255,255,.18);color:#fff;box-shadow:0 12px 30px rgba(80,90,255,.42),inset 0 1px 0 rgba(255,255,255,.4)}
.btn.primary:hover{filter:brightness(1.12)}
.btn.danger{background:linear-gradient(180deg,rgba(244,63,94,.18),rgba(244,63,94,.09));border-color:rgba(251,113,133,.42);color:#fda4af}
.btn.ghost{background:transparent;box-shadow:none}
button.btn:disabled{opacity:.5;cursor:not-allowed;transform:none}
.mini{border:1px solid rgba(159,178,230,.2);background:rgba(24,33,62,.85);color:#c3cfe9;border-radius:9px;padding:4px 11px;font:inherit;font-size:12px;font-weight:780;cursor:pointer;transition:.15s}
.mini:hover{border-color:rgba(103,232,249,.5);color:#fff;text-decoration:none}
.actions{display:flex;flex-wrap:wrap;gap:9px;align-items:center}.actions form{display:inline}
.systemnav{display:grid;grid-template-columns:1fr 1fr;gap:9px;margin-top:16px}
.systemnav .btn{width:100%}
.pill.warn{background:rgba(251,191,36,.12);color:#fcd34d;border-color:rgba(251,191,36,.32)}
.field{display:grid;gap:6px;margin-bottom:14px}.field>span{font-size:12.5px;font-weight:800;color:#c3cfe9}.field small{color:var(--dim)}
input,textarea,select{width:100%;border:1px solid rgba(120,145,205,.24);background:rgba(5,8,17,.72);color:#f2f5ff;border-radius:13px;padding:12px 14px;font:inherit;outline:none;transition:border-color .16s,box-shadow .16s;box-shadow:inset 0 2px 6px rgba(0,0,0,.3)}
input:hover,textarea:hover,select:hover{border-color:rgba(140,170,230,.4)}
input:focus,textarea:focus,select:focus{border-color:var(--cyan);box-shadow:0 0 0 4px rgba(34,211,238,.14)}
textarea{min-height:300px;resize:vertical;font:13px/1.55 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
.formgrid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0 13px}
.check{display:flex;gap:9px;align-items:center;color:#c3cfe9;margin:4px 0 14px}.check input{width:18px;height:18px;accent-color:#0891b2}
.search{display:flex;gap:9px;min-width:min(360px,100%)}
/* ---- toasts / flashes / modal ---- */
.toasts{position:fixed;top:16px;right:16px;z-index:90;display:grid;gap:10px;width:min(390px,calc(100vw - 32px))}
.flash{display:flex;gap:11px;align-items:flex-start;border-radius:16px;padding:14px 15px;margin-bottom:14px;border:1px solid;box-shadow:0 8px 22px rgba(0,0,0,.4);overflow-wrap:anywhere}
.toasts .flash{margin:0;animation:rise .4s cubic-bezier(.2,.8,.2,1) both}
.flash .ic{margin-top:1px}.flash .grow{flex:1;min-width:0}
.flash button{border:0;background:transparent;color:inherit;opacity:.65;cursor:pointer;font-size:17px;line-height:1;padding:2px}
.flash.ok{background:rgba(6,40,32,.86);border-color:rgba(46,230,168,.4);color:#bbf7e2}
.flash.warn{background:rgba(46,34,4,.88);border-color:rgba(251,191,36,.42);color:#fde9b8}
.flash.error{background:rgba(50,10,22,.9);border-color:rgba(251,113,133,.46);color:#fecdd3}
.flash.gone{opacity:0;transform:translateY(-8px);transition:.3s}
.modalwrap{position:fixed;inset:0;z-index:100;display:grid;place-items:center;padding:18px;background:rgba(3,5,11,.68);animation:rise .2s both}
.modal{width:min(430px,100%);padding:26px;border-radius:24px;background:linear-gradient(160deg,rgba(34,45,82,.94),rgba(12,17,36,.97));
 border:1px solid rgba(180,200,255,.2);box-shadow:0 14px 36px rgba(0,0,0,.55),inset 0 1px 0 rgba(255,255,255,.1)}
.modal .tile{width:52px;height:52px;border-radius:16px;display:grid;place-items:center;color:#fda4af;margin-bottom:15px;
 background:rgba(244,63,94,.14);border:1px solid rgba(251,113,133,.35)}
.modal .tile .ic{width:26px;height:26px}
.modal p{color:var(--mut);margin:6px 0 20px;overflow-wrap:anywhere}
.modal .actions{display:grid;grid-template-columns:1fr 1fr}.modal .btn{width:100%}
/* ---- tables / rows / code ---- */
.tablewrap{overflow:auto;border:1px solid var(--line);border-radius:18px;background:rgba(8,12,25,.55)}
table{width:100%;border-collapse:collapse;min-width:760px}
th{text-align:left;color:var(--dim);font-size:10.5px;letter-spacing:.15em;text-transform:uppercase;padding:13px 15px;background:rgba(6,9,19,.75);border-bottom:1px solid var(--line)}
td{padding:14px 15px;border-top:1px solid rgba(159,178,230,.07);vertical-align:middle}
tbody tr{transition:background .15s}tbody tr:hover td{background:rgba(103,232,249,.04)}
td .quota{min-width:190px}.name{font-weight:850;color:#fff}.sub{color:var(--dim);font-size:12.5px}
.kv{display:grid;grid-template-columns:minmax(120px,.75fr) minmax(0,1.5fr);gap:16px;padding:10px 0;border-bottom:1px solid rgba(159,178,230,.08)}
.kv:last-child{border-bottom:0}.kv span{color:var(--dim)}.kv strong{overflow-wrap:anywhere;font-weight:720}
.copy{background:rgba(4,7,15,.78);border:1px solid rgba(159,178,230,.14);border-radius:15px;padding:12px 13px;margin-top:10px;box-shadow:inset 0 2px 8px rgba(0,0,0,.35)}
.copy-head{display:flex;justify-content:space-between;gap:10px;color:var(--mut);font-size:12px;font-weight:820;margin-bottom:8px;align-items:center}
.copy-actions{display:flex;gap:6px}
code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
.copy code{display:block;overflow-wrap:anywhere;color:#9cecff;font-size:12.5px;line-height:1.6}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:rgba(4,7,15,.78);border:1px solid rgba(159,178,230,.13);border-radius:15px;padding:15px;color:#c5d0e8;font-size:12.5px;line-height:1.65}
.empty{padding:38px 20px;text-align:center;color:var(--mut)}
.once{border-color:rgba(251,191,36,.45);background:linear-gradient(160deg,rgba(66,50,8,.72),rgba(24,20,10,.9))}
/* ---- auto reboot ---- */
.reboot-hero{overflow:hidden;background:
 radial-gradient(520px 240px at 0% -20%,rgba(34,211,238,.26),transparent 65%),
 radial-gradient(480px 260px at 102% 120%,rgba(168,85,247,.3),transparent 65%),
 linear-gradient(150deg,rgba(28,38,74,.84),rgba(11,15,32,.9))}
.countdown{font-size:clamp(34px,7vw,56px);font-weight:890;letter-spacing:-.05em;line-height:1.02;font-variant-numeric:tabular-nums;
 background:linear-gradient(92deg,#fff,#67e8f9 55%,#c4b5fd);-webkit-background-clip:text;background-clip:text;color:transparent}
.choicegrid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px}
.choice{position:relative;display:block;cursor:pointer}
.choice input{position:absolute;opacity:0;inset:0;width:100%;height:100%;cursor:pointer;margin:0}
.choice .face{display:grid;gap:4px;height:100%;padding:19px 16px;border-radius:18px;text-align:center;justify-items:center;
 background:rgba(8,12,26,.6);border:1px solid rgba(159,178,230,.16);transition:.18s}
.choice .face .ic{width:24px;height:24px;color:#71809f;margin-bottom:5px}
.choice b{font-size:23px;letter-spacing:-.035em}.choice span{color:var(--mut);font-size:12.5px}
.choice:hover .face{border-color:rgba(103,232,249,.42);transform:translateY(-2px)}
.choice input:checked+.face{border-color:rgba(103,232,249,.75);
 background:linear-gradient(155deg,rgba(8,145,178,.28),rgba(124,58,237,.24));
 box-shadow:0 16px 38px rgba(40,70,200,.35),inset 0 1px 0 rgba(255,255,255,.16)}
.choice input:checked+.face .ic{color:#67e8f9}
.choice input:focus-visible+.face{outline:2px solid var(--cyan);outline-offset:3px}
.choice .now{font-size:10px;font-weight:900;letter-spacing:.14em;text-transform:uppercase;color:#6ee7b7}
/* ---- login / setup hero ---- */
.login{position:relative;min-height:100vh;min-height:100dvh;display:grid;place-items:center;padding:26px 18px}
.loginbox{width:min(452px,100%);animation:rise .6s cubic-bezier(.2,.8,.2,1) both}
.loginbox .card{padding:0;overflow:hidden;border-radius:28px}
.login-hero{position:relative;padding:34px 30px 24px;text-align:center;overflow:hidden;background:
 radial-gradient(360px 190px at 50% -30%,rgba(34,211,238,.42),transparent 68%),
 radial-gradient(320px 190px at 100% 130%,rgba(168,85,247,.38),transparent 68%),
 linear-gradient(160deg,rgba(30,40,82,.9),rgba(12,16,34,.92));border-bottom:1px solid var(--line)}
.login-hero .mark{width:72px;height:72px;border-radius:22px;margin:0 auto 17px}
.login-hero .mark .ic{width:39px;height:39px}
.login-hero .word{letter-spacing:.24em;font-size:11px;font-weight:900;color:#9cecff;text-transform:uppercase}
.login-hero .edition{margin-top:9px;color:#fff;font-weight:900;letter-spacing:.14em}
.login-hero .edition .version-badge{margin:0 0 0 6px;vertical-align:middle}
.login-hero h1{font-size:31px;margin:9px 0 6px}
.login-hero p{color:#a9b7d8;margin:0;font-size:13.5px}
.login-body{padding:26px 30px 30px}
.login-body .btn.primary{width:100%;padding:13px;min-height:50px;font-size:15.5px;border-radius:15px;margin-top:4px}
.login-feats{display:flex;gap:7px;justify-content:center;flex-wrap:wrap;margin-top:19px}
.login-feats span{font-size:11px;font-weight:800;color:#93a3c4;border:1px solid rgba(159,178,230,.16);background:rgba(10,15,30,.55);border-radius:99px;padding:4px 11px}
/* ---- speedtest ---- */
.gauges{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:18px;justify-items:center;padding:10px 0 2px}
.gauge-wrap{text-align:center}.gauge-wrap .label{margin:14px 0 0}
.gauge{--p:0;position:relative;width:204px;height:204px;max-width:72vw;aspect-ratio:1;border-radius:50%;display:grid;place-items:center;
 background:conic-gradient(from -90deg,var(--c1) 0,var(--c2) calc(var(--p)*1%),rgba(130,155,220,.13) calc(var(--p)*1%));
 box-shadow:0 8px 22px rgba(0,0,0,.4),inset 0 0 0 1px rgba(180,200,255,.12);transition:--p .45s ease}
.gauge:before{content:"";position:absolute;inset:14px;border-radius:50%;background:linear-gradient(180deg,#111a36,#090e1f);border:1px solid rgba(180,200,255,.1)}
.gauge.down{--c1:#00c9a7;--c2:#22d3ee}.gauge.up{--c1:#7c3aed;--c2:#d8b4fe}
.gauge-inner{position:relative;text-align:center;padding:0 12px}
.gauge-inner b{display:block;font-size:38px;font-weight:890;letter-spacing:-.05em;line-height:1.05;font-variant-numeric:tabular-nums}
.gauge-inner span{color:var(--dim);font-size:11px;font-weight:880;letter-spacing:.16em;text-transform:uppercase}
.speedrun{display:flex;gap:14px;align-items:center}
.spinner{width:21px;height:21px;flex:none;border-radius:50%;border:3px solid rgba(103,232,249,.18);border-top-color:#67e8f9;animation:spin .8s linear infinite}
.speedlive-head{display:flex;gap:14px;align-items:center}
.speedmeta{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px;margin:16px 0 4px}
.speedmeta>div{background:rgba(7,11,22,.55);border:1px solid rgba(159,178,230,.12);border-radius:15px;padding:12px 14px;min-width:0}
.speedmeta .label{margin-bottom:4px}.speedmeta b{font-size:18px;letter-spacing:-.02em}.speedmeta small{color:var(--mut)}
.speedprogress{margin-top:16px}.speedprogress-top{display:flex;justify-content:space-between;gap:12px;align-items:baseline;color:var(--mut)}
.speedprogress-top b{color:var(--ink);font-size:18px}.speedprogress .bar{height:12px;margin-top:7px}.speedprogress .bar span{transition:width .45s ease}
.gaugescale{text-align:center;color:#5b688a;font-size:12px;margin-top:10px}
.speedstrip{display:flex;flex-wrap:wrap;gap:14px;align-items:center;justify-content:space-between}
.speednums{display:flex;flex-wrap:wrap;gap:8px 26px;align-items:baseline}
.speednums b{font-size:23px;letter-spacing:-.035em}.speednums span{color:var(--mut);font-size:12.5px}
.terms{color:#525f7e;font-size:12px;margin-top:14px}
/* ---- responsive ---- */
@media(max-width:1120px){.cols4{grid-template-columns:repeat(2,1fr)}.cols3{grid-template-columns:repeat(2,1fr)}.split{grid-template-columns:1fr}.choicegrid{grid-template-columns:repeat(2,1fr)}}
@media(max-width:880px){
 .shell{display:block}
 .topbar{position:sticky;top:0;z-index:35;display:flex;align-items:center;gap:12px;padding:11px 16px;
  background:#0a0e1c;border-bottom:1px solid var(--line)}
 .topbar .mark{width:37px;height:37px;border-radius:12px}.topbar .mark .ic{width:20px;height:20px}
 .topbar b{letter-spacing:.09em;font-size:12.5px;display:block;line-height:1.2}
 .topbar small{color:var(--dim);font-size:11px;display:block;max-width:62vw;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
 .burger{margin-left:auto;width:42px;height:42px;display:grid;place-items:center;border-radius:13px;cursor:pointer;
  border:1px solid rgba(159,178,230,.22);background:rgba(20,28,54,.8);color:var(--ink)}
 .side{position:fixed;left:0;top:0;bottom:0;width:min(302px,86vw);transform:translateX(-105%);
  transition:transform .32s cubic-bezier(.2,.8,.2,1);box-shadow:12px 0 30px rgba(0,0,0,.5);background:#090c19;z-index:40}
 body.menu-open .side{transform:none}
 .scrim{display:block;position:fixed;inset:0;z-index:39;background:rgba(3,5,11,.62);
  opacity:0;pointer-events:none;transition:opacity .3s}
 body.menu-open .scrim{opacity:1;pointer-events:auto}
 body.menu-open{overflow:hidden}
 .tabbar{position:fixed;left:10px;right:10px;bottom:calc(10px + env(safe-area-inset-bottom));z-index:36;
  display:grid;grid-template-columns:repeat(5,1fr);gap:2px;padding:7px;border-radius:22px;
  background:#0d1224;border:1px solid rgba(180,200,255,.17);box-shadow:0 10px 26px rgba(0,0,0,.5)}
 .tabbar a,.tabbar button{display:grid;justify-items:center;gap:2px;padding:7px 2px 5px;border-radius:15px;border:0;background:transparent;
  color:#8b99bb;font:inherit;font-size:10px;font-weight:800;letter-spacing:.02em;cursor:pointer}
 .tabbar .ic{width:21px;height:21px}
 .tabbar a:hover{text-decoration:none}
 .tabbar a.on{color:#fff;background:linear-gradient(140deg,rgba(34,211,238,.24),rgba(139,92,246,.22));box-shadow:inset 0 0 0 1px rgba(103,232,249,.28)}
 .tabbar a.on .ic{color:#67e8f9}
 .main{padding:20px 14px calc(112px + env(safe-area-inset-bottom))}
 .top{display:block;margin-bottom:18px}.userbox{margin-top:15px;width:fit-content;max-width:100%}
 .toasts{top:calc(70px + env(safe-area-inset-top));right:12px;left:12px;width:auto}
}
@media(max-width:640px){
 .cols2,.cols3,.formgrid{grid-template-columns:1fr}
 .cols4{grid-template-columns:repeat(2,minmax(0,1fr));gap:11px}
 .grid{gap:12px}.card{padding:17px;border-radius:18px}
 .proto{padding:16px}.proto .tile{width:42px;height:42px;border-radius:13px;margin-bottom:11px}
 .proto h2{font-size:15.5px}.proto p{font-size:11.5px;margin-bottom:11px}.proto .stat{font-size:24px}
 .gauges{grid-template-columns:1fr}.speedmeta{grid-template-columns:repeat(2,minmax(0,1fr))}
 .search{min-width:0;width:100%}.hero{padding:19px}.hero-stats{width:100%}
 .hero-stat{flex:1;min-width:96px;padding:11px 13px}.hero-stat b{font-size:21px}
 .ring{width:102px;height:102px}.netchart{height:128px}
 .login-body{padding:22px}.login-hero{padding:28px 22px 20px}
 .kv{grid-template-columns:minmax(104px,.7fr) minmax(0,1.4fr);gap:12px}
 /* tables become cards: JS copies each heading onto its cells */
 .tablewrap{overflow:visible;border:0;background:transparent;border-radius:0}
 table{min-width:0}thead{display:none}table,tbody,tr,td{display:block;width:100%}
 tbody tr{margin-bottom:12px;padding:8px 15px;border-radius:18px;background:rgba(8,12,26,.66);
  border:1px solid var(--line);box-shadow:0 14px 34px rgba(0,0,0,.3)}
 td{padding:9px 0;border-top:1px solid rgba(159,178,230,.07)}
 td:first-child{border-top:0}
 td[data-label]:before{content:attr(data-label);display:block;color:var(--dim);font-size:9.5px;
  font-weight:900;letter-spacing:.16em;text-transform:uppercase;margin-bottom:4px}
 td .quota{min-width:0}
}
@media(prefers-reduced-motion:reduce){
 *,*:before,*:after{animation-duration:.001s!important;animation-iteration-count:1!important;transition-duration:.001s!important}
 html{scroll-behavior:auto}.dot.green,.livedot{animation:none}
}
/* ===== Liquid glass app shell (layout C, approved 2026-12-17) =====
   Dark glass over a dim static wallpaper (darkened 2026-12-17: near-black navy, very subtle glow): the colour fields, rings
   and grid show straight through every panel. Real backdrop-filter is
   capped to the frame surfaces only, never cards/rows/inputs:
     desktop dashboard 2 (.side, .hero); other desktop pages 1 (.side)
     mobile closed 3 (.topbar, .hero, .tabbar; drawer blur is applied
       only while body.menu-open, so a closed drawer costs nothing)
     mobile drawer open 4 (the 3 above + .side); login/setup 2
       (.apphead, .loginbox .card)
   Everything else fakes glass with a dark navy tint, a subtle
   refraction edge and specular inset highlights, painted once.
   Breakpoint is 980px, not the old 880px: the floating sidebar takes
   284px (252 + insets) before the 760px app column starts, so between
   881-980px the column would be squeezed to ~580px and the resource
   cards and tables would cramp; those widths get the drawer + tab
   bar and the full-width column instead. Logical properties
   (inset-inline, margin-inline, text-align:start/end) mirror the
   sidebar/drawer for Arabic/Urdu. */
:root{--bg:#02050d;--ink:#f4f7ff;--mut:#c7d2e8;--dim:#a9b8d0;
--line:rgba(170,205,255,.18);--r:22px;
--glass:linear-gradient(155deg,rgba(11,23,47,.62),rgba(6,15,34,.54) 48%,rgba(3,9,22,.60));
--edge:linear-gradient(160deg,rgba(210,235,255,.38),rgba(170,220,255,.16) 28%,rgba(255,255,255,0.0288) 55%,rgba(110,210,235,.24) 82%,rgba(110,200,235,.20));
--spec:inset 0 1px 0 rgba(220,240,255,0.144),inset 0 -1px 0 rgba(255,255,255,0.0384),inset 1px 0 0 rgba(255,255,255,0.0576),inset -1px 0 0 rgba(170,220,255,.09),inset 0 22px 34px -20px rgba(160,210,255,.14);
--shadow:0 24px 54px rgba(0,0,0,.55),0 4px 16px rgba(0,0,0,.42)}
body{background:var(--bg)}
/* vivid wallpaper: saturated colour fields + rings + grid, static,
   painted once; no filter:blur() on a huge element, no image */
body:before{background:
 repeating-linear-gradient(0deg,rgba(160,200,255,.022) 0 1px,transparent 1px 72px),
 repeating-linear-gradient(90deg,rgba(160,200,255,.022) 0 1px,transparent 1px 72px),
 radial-gradient(circle 340px at 88% 12%,transparent 58%,rgba(90,115,200,.10) 59%,rgba(90,115,200,.025) 63%,transparent 64%),
 radial-gradient(circle 460px at 6% 88%,transparent 60%,rgba(60,160,190,.11) 61%,rgba(60,180,200,.035) 65%,transparent 66%),
 radial-gradient(900px 620px at 2% -10%,rgba(0,90,140,.10),rgba(0,150,220,0) 62%),
 radial-gradient(860px 620px at 102% -6%,rgba(70,60,150,.08),rgba(110,90,220,0) 62%),
 radial-gradient(760px 580px at 88% 112%,rgba(12,75,120,.075),rgba(20,120,180,0) 64%),
 radial-gradient(720px 560px at 4% 108%,rgba(0,105,95,.08),rgba(0,180,160,0) 64%),
 radial-gradient(640px 520px at 52% 46%,rgba(25,55,130,.06),rgba(40,90,200,0) 68%),
 linear-gradient(160deg,#03101f,#020a18 46%,#020714 78%,#01040a)}
.card,.side,.topbar,.tabbar,.apphead,.greet,.statusline,.top,.foot,.credit,
.quick a,.rowitem,.label{text-shadow:0 1px 10px rgba(0,0,0,.65),0 1px 3px rgba(0,0,0,.55)}
a{color:#8fd3ea}
::selection{background:rgba(120,190,230,.28)}
/* brand / nav */
.mark{overflow:hidden;box-shadow:0 14px 32px rgba(10,0,60,.45),inset 0 1px 0 rgba(255,255,255,0.264),inset 0 -8px 14px rgba(30,20,90,.35)}
.mark:after{content:"";position:absolute;inset:0;background:linear-gradient(180deg,rgba(200,230,255,.14),rgba(255,255,255,0) 46%)}
.mark .ic{position:relative;z-index:1}
.brand b{background:none;-webkit-background-clip:initial;background-clip:initial;color:#fff}
.brand small{display:block;color:var(--mut);font-size:11.5px;font-weight:800;letter-spacing:.1em}
.version-badge{display:inline-block;margin-top:5px;padding:2px 9px;border-radius:99px;font-size:11px;font-weight:900;letter-spacing:.05em;white-space:nowrap;color:#fff;background:rgba(255,255,255,0.096);border:1px solid rgba(255,255,255,0.288);box-shadow:inset 0 1px 0 rgba(255,255,255,0.288)}
.topbar .version-badge{margin:0 6px 0 0;padding:0 6px}
.navlabel{color:#e0f2fe}
.nav a{border-radius:99px;color:#f2f6ff;padding:9px 12px}
.nav a .ic{color:#bae6fd}
.nav a:hover{background:rgba(255,255,255,0.0768);color:#fff}
[dir=rtl] .nav a:hover{transform:translateX(-2px)}
.nav a:hover .ic{color:#fff}
.nav a.on{color:#fff;background:linear-gradient(180deg,rgba(45,105,160,.34),rgba(20,55,100,.22));box-shadow:inset 0 1px 0 rgba(255,255,255,0.384),inset 0 0 0 1px rgba(255,255,255,0.168),0 8px 22px rgba(10,0,60,.35)}
.nav a.on:before{display:none}
.nav a.on .ic{color:#fff}
.nav em{margin-inline-start:auto;color:#fff;background:rgba(255,255,255,0.0864);border-color:rgba(255,255,255,0.168);box-shadow:inset 0 1px 0 rgba(255,255,255,0.192)}
.sidefoot{background:linear-gradient(150deg,rgba(10,22,46,.58),rgba(4,11,26,.52));border:1px solid rgba(255,255,255,0.192);border-radius:18px;color:#eef3ff;box-shadow:var(--spec)}
.sidefoot b{color:#fff}
.side{display:flex;flex-direction:column;overflow:hidden}
.sidescroll{flex:1;min-height:0;overflow-y:auto;scrollbar-width:none;margin:0 -4px;padding:0 4px}
.sidescroll::-webkit-scrollbar{display:none}
.sideuser{display:flex;align-items:center;gap:8px;margin-top:14px;padding:10px;border-radius:18px;flex:none;background:linear-gradient(180deg,rgba(16,34,66,.66),rgba(7,17,38,.58));border:1px solid rgba(255,255,255,0.216);box-shadow:var(--spec),0 14px 30px rgba(10,0,60,.35)}
.sideuser .avatar{width:34px;height:34px}
.sideuser b{display:block;font-size:14px;max-width:104px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.sideuser small{color:#dbeafe;display:block;font-size:11px}
.sideuser form{margin-inline-start:auto;flex:none}
.sideuser .btn{border-radius:99px;padding:7px 10px;min-height:36px;font-size:13px;white-space:nowrap}
.sideclose{display:none}
/* header / headings */
.eyebrow{color:#bdf3ff}
h1{background:none;-webkit-background-clip:initial;background-clip:initial;color:#fff}
.lede,.muted{color:#f0f4ff}
.lede{font-weight:600}
.userbox{background:linear-gradient(180deg,rgba(12,26,52,.66),rgba(5,13,30,.58));border:1px solid rgba(255,255,255,0.216);box-shadow:var(--spec)}
.avatar{box-shadow:0 8px 20px rgba(10,0,60,.4),inset 0 1px 0 rgba(255,255,255,0.312),inset 0 -6px 12px rgba(40,20,110,.35)}
.label{color:#fff}
.foot{color:rgba(255,255,255,0.422)}
.credit{color:rgba(255,255,255,0.422)}
.credit a{color:#8fd3ea}
/* cards: fake glass everywhere except .hero (real blur, capped) */
.card{border:1px solid transparent;background:var(--glass) padding-box,var(--edge) border-box;box-shadow:var(--shadow),var(--spec)}
.hero{background:linear-gradient(155deg,rgba(13,28,56,.60),rgba(7,17,38,.52) 52%,rgba(3,9,22,.58)) padding-box,var(--edge) border-box;
 -webkit-backdrop-filter:blur(18px) saturate(105%) brightness(.78);backdrop-filter:blur(18px) saturate(105%) brightness(.78)}
.hero:before{content:"";position:absolute;inset:0;pointer-events:none;background:linear-gradient(180deg,rgba(200,230,255,.10),rgba(255,255,255,0) 44%)}
.hero-grid{position:relative;flex-direction:column;align-items:stretch;gap:18px}
.hero-sub{color:#f0f4ff;font-weight:600}
.livedot{box-shadow:0 0 10px rgba(46,230,168,.8)}
.hero-stats{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px}
.hero-stat{min-width:0;padding:13px 15px;border-radius:18px;background:linear-gradient(180deg,rgba(12,26,52,.64),rgba(5,13,30,.56));border:1px solid rgba(255,255,255,0.23);box-shadow:var(--spec)}
.hero-stat span{color:#fff}
.stat small{color:var(--dim)}
/* dashboard quick tiles + protocol list (preview layout, real links) */
.quick{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin:18px 0 2px}
.quick a{display:flex;flex-direction:column;align-items:center;gap:8px;text-align:center;padding:16px 6px;border-radius:20px;color:#fff;font-weight:750;border:1px solid transparent;background:linear-gradient(160deg,rgba(10,22,46,.60),rgba(5,13,30,.54)) padding-box,var(--edge) border-box;box-shadow:var(--shadow),var(--spec);transition:transform .18s}
.quick a:hover{text-decoration:none;transform:translateY(-3px)}
.quick .tile,.rowitem .tile{position:relative;overflow:hidden;flex:none;display:grid;place-items:center;color:#fff;background:linear-gradient(135deg,var(--ac,#0891b2),var(--ac2,#6366f1));box-shadow:inset 0 1px 0 rgba(255,255,255,0.312),inset 0 -10px 16px rgba(20,16,70,.38),0 14px 28px rgba(10,0,60,.42),0 0 14px -6px var(--ac,rgba(80,180,210,.30))}
.quick .tile{width:46px;height:46px;border-radius:15px}
.quick .tile,.rowitem .tile,.proto .tile,.mark,.avatar{filter:saturate(.68) brightness(.74)}
.quick .tile:after,.rowitem .tile:after,.proto .tile:after{content:"";position:absolute;inset:0;background:linear-gradient(180deg,rgba(200,230,255,.16),rgba(255,255,255,0) 50%)}
.quick .tile .ic,.rowitem .tile .ic,.proto .tile .ic{position:relative;z-index:1}
#protocols{scroll-margin-top:96px}
.listcard{padding:8px;overflow:hidden;background:linear-gradient(160deg,rgba(10,22,46,.60),rgba(5,13,30,.54)) padding-box,var(--edge) border-box}
.rowitem{display:flex;align-items:center;gap:14px;padding:14px 12px;border-radius:16px;color:inherit;transition:background .18s}
.rowitem+.rowitem{border-top:1px solid rgba(255,255,255,0.134)}
.rowitem:hover{background:linear-gradient(90deg,rgba(35,85,140,.26),rgba(10,30,60,.10));text-decoration:none}
.rowitem .tile{width:44px;height:44px;border-radius:14px}
.rowitem b{display:block}
.rowitem small{color:#f4f8ff;font-weight:620}
.rowitem .end{margin-inline-start:auto;text-align:end;flex:none}
.rowitem .end b{font-size:20px;letter-spacing:-.03em}
.rowitem .end small{display:block}
/* resources / network */
.main:not(.wide) .res-top{flex-direction:column;text-align:center}
.main:not(.wide) .ring{width:98px;height:98px}
.ring{background:conic-gradient(from -90deg,var(--c1),var(--c2) calc(var(--p)*1%),rgba(255,255,255,0.134) calc(var(--p)*1%));box-shadow:0 14px 32px rgba(10,0,60,.42),inset 0 1px 0 rgba(255,255,255,0.192)}
.ring:before{background:linear-gradient(180deg,rgba(12,26,52,.64),rgba(5,13,30,.56));border:1px solid rgba(255,255,255,0.216);box-shadow:inset 0 1px 0 rgba(255,255,255,0.24)}
.ring-in span{color:#fff}
.legend{color:#f0f4ff}
.legend i{margin-inline-end:6px;margin-right:0}
.net-rates small{color:#fff}
.bar{background:rgba(20,0,70,.35);box-shadow:inset 0 2px 6px rgba(10,0,60,.55),inset 0 -1px 0 rgba(255,255,255,0.168)}
.bar span{background:linear-gradient(180deg,rgba(200,230,255,.14),rgba(255,255,255,0) 45%),linear-gradient(90deg,#047857,#0e7490)}
.quota-top span{text-align:end;color:#f0f4ff}
/* services / protocol tiles / pills */
.service{background:linear-gradient(180deg,rgba(10,22,46,.62),rgba(4,11,26,.55));border:1px solid rgba(255,255,255,0.202);box-shadow:var(--spec)}
.service:hover{border-color:rgba(255,255,255,0.36)}
.dot{background:rgba(255,255,255,0.264)}
.dot.green{background:var(--mint);box-shadow:0 0 10px rgba(46,230,168,.75)}
.proto:hover{border-color:transparent;box-shadow:0 26px 52px rgba(10,0,60,.5),var(--spec)}
.proto .tile{overflow:hidden;box-shadow:inset 0 1px 0 rgba(255,255,255,0.312),inset 0 -10px 16px rgba(20,16,70,.38),0 14px 28px rgba(10,0,60,.42)}
.proto p{color:#f0f4ff}
.pill{box-shadow:inset 0 1px 0 rgba(255,255,255,0.192)}
.pill.good{background:rgba(30,150,110,.22);color:#e2fff2;border-color:rgba(140,255,205,.65)}
.pill.bad{background:rgba(170,60,90,.24);color:#ffe4ea;border-color:rgba(255,170,190,.65)}
.pill.dim{background:rgba(255,255,255,0.0768);color:#fff;border-color:rgba(255,255,255,0.216)}
.pill.info{background:rgba(25,130,160,.24);color:#e6fbff;border-color:rgba(160,245,255,.65)}
.pill.warn{background:rgba(170,125,25,.24);color:#fff3d6;border-color:rgba(255,220,130,.65)}
/* controls: glossy glass buttons, clear inset inputs */
.btn,button.btn{border:1px solid rgba(255,255,255,0.264);color:#fff;border-radius:14px;background:linear-gradient(180deg,rgba(16,34,66,.68),rgba(8,19,42,.58) 52%,rgba(5,13,30,.55));box-shadow:var(--spec),0 10px 24px rgba(10,0,60,.35)}
.btn:hover{border-color:rgba(255,255,255,0.408);filter:brightness(1.08)}
.btn.primary{background:linear-gradient(180deg,rgba(200,230,255,.16),rgba(255,255,255,0) 48%),linear-gradient(135deg,#0a5a73,#1d3f8f 58%,#3a2f78);border:1px solid rgba(255,255,255,0.192);color:#fff;box-shadow:0 14px 34px rgba(30,50,140,.40),inset 0 1px 0 rgba(255,255,255,0.336),inset 0 -12px 20px rgba(40,24,110,.4),0 0 22px -8px rgba(100,80,200,.35)}
.btn.danger{background:linear-gradient(180deg,rgba(251,113,133,.34),rgba(244,63,94,.16));border-color:rgba(255,170,190,.65);color:#ffe4ea}
.btn.ghost{background:rgba(255,255,255,0.048)}
.mini{border:1px solid rgba(255,255,255,0.24);background:rgba(255,255,255,0.0768);color:#fff;box-shadow:inset 0 1px 0 rgba(255,255,255,0.24)}
.mini:hover{border-color:#fff;color:#fff}
.field>span{color:#fff}
.field small{color:#f0f4ff}
.check{color:#fff}
input,textarea,select{border:1px solid rgba(255,255,255,0.25);background:linear-gradient(180deg,rgba(8,18,40,.72),rgba(3,9,22,.66));color:#fff;border-radius:14px;box-shadow:inset 0 2px 9px rgba(16,0,70,.35),inset 0 -1px 0 rgba(255,255,255,0.168)}
input:hover,textarea:hover,select:hover{border-color:rgba(255,255,255,0.384)}
input:focus,textarea:focus,select:focus{border-color:#fff;box-shadow:0 0 0 4px rgba(103,232,249,.35),inset 0 2px 9px rgba(16,0,70,.35)}
input::placeholder,textarea::placeholder{color:rgba(255,255,255,0.36)}
select option{background:#0a1226;color:#fff}
/* toasts / modal: fake glass (blur cap), tinted so text stays clear */
.flash{box-shadow:var(--shadow),var(--spec)}
.flash.ok{background:linear-gradient(160deg,rgba(25,120,90,.34),rgba(4,55,42,.48));border-color:rgba(140,255,205,.65);color:#eafff5}
.flash.warn{background:linear-gradient(160deg,rgba(150,110,20,.34),rgba(80,55,4,.48));border-color:rgba(255,220,130,.65);color:#fff8e6}
.flash.error{background:linear-gradient(160deg,rgba(160,55,85,.36),rgba(80,8,28,.50));border-color:rgba(255,170,190,.65);color:#fff0f3}
.modalwrap{background:rgba(1,3,10,.62)}
.modal{border:1px solid transparent;background:linear-gradient(160deg,rgba(14,30,60,.72),rgba(6,15,34,.66)) padding-box,var(--edge) border-box;box-shadow:var(--shadow),var(--spec)}
.modal p{color:#f0f4ff}
.modal .tile{background:rgba(170,60,90,.24);border-color:rgba(255,170,190,.6);color:#ffe4ea}
/* tables / rows / code: clear wrap, darker inset for long links */
.tablewrap{overflow:auto;border:1px solid rgba(255,255,255,0.192);background:linear-gradient(180deg,rgba(9,20,42,.58),rgba(4,11,26,.52));box-shadow:var(--spec)}
th{text-align:start;color:#fff;background:rgba(24,4,80,.34);border-bottom:1px solid rgba(255,255,255,0.144)}
td{border-top:1px solid rgba(255,255,255,0.096)}
tbody tr:hover td{background:rgba(255,255,255,0.0576)}
.sub{color:#f4f8ff;font-weight:620}
.kv{border-bottom:1px solid rgba(255,255,255,0.106)}
.kv span{color:#f0f4ff}
.copy{background:rgba(16,0,70,.38);border:1px solid rgba(255,255,255,0.182);box-shadow:var(--spec)}
.copy-head{color:#fff}
.copy code{color:#bdf3ff}
pre{background:rgba(16,0,70,.38);border:1px solid rgba(255,255,255,0.182);color:#f2f6ff;box-shadow:var(--spec)}
.empty{color:#fff}
.once{border:1px solid rgba(255,220,130,.65);background:linear-gradient(160deg,rgba(150,110,20,.30),rgba(20,30,55,.40)) padding-box,var(--edge) border-box}
/* auto reboot / choices */
.reboot-hero{background:linear-gradient(155deg,rgba(13,28,56,.60),rgba(7,17,38,.52) 52%,rgba(3,9,22,.58)) padding-box,var(--edge) border-box}
.countdown{background:none;-webkit-background-clip:initial;background-clip:initial;color:#fff;text-shadow:0 2px 30px rgba(103,232,249,.35)}
.choice .face{background:linear-gradient(160deg,rgba(10,22,46,.60),rgba(5,13,30,.54));border:1px solid rgba(255,255,255,0.202);box-shadow:var(--spec)}
.choice .face .ic{color:#bae6fd}
.choice span{color:#f0f4ff}
.choice:hover .face{border-color:rgba(255,255,255,0.384)}
.choice input:checked+.face{border-color:#fff;background:linear-gradient(155deg,rgba(25,130,160,.24),rgba(124,108,220,.30));box-shadow:0 16px 38px rgba(10,0,60,.45),var(--spec)}
.choice input:checked+.face .ic{color:#fff}
.choice .now{color:#a7f3d0}
/* speedtest */
.gauge{background:conic-gradient(from -90deg,var(--c1) 0,var(--c2) calc(var(--p)*1%),rgba(255,255,255,0.134) calc(var(--p)*1%));box-shadow:0 14px 32px rgba(10,0,60,.42),inset 0 1px 0 rgba(255,255,255,0.192)}
.gauge:before{background:linear-gradient(180deg,rgba(12,26,52,.64),rgba(5,13,30,.56));border:1px solid rgba(255,255,255,0.216)}
.gauge-inner span{color:#fff}
.speedmeta>div{background:linear-gradient(180deg,rgba(10,22,46,.62),rgba(4,11,26,.55));border:1px solid rgba(255,255,255,0.202);box-shadow:var(--spec)}
.speedmeta small{color:#f0f4ff}
.gaugescale,.terms{color:rgba(255,255,255,0.422)}
/* login / setup: header pill + clear glass card (the 2 blur surfaces) */
.login{padding:26px 18px}
.loginbox{width:min(480px,100%)}
.apphead{display:flex;align-items:center;justify-content:center;gap:12px;padding:10px 14px;border-radius:99px;border:1px solid rgba(255,255,255,0.264);background:linear-gradient(180deg,rgba(12,26,52,.66),rgba(5,13,30,.58));box-shadow:var(--spec),0 16px 38px rgba(10,0,60,.42);
 -webkit-backdrop-filter:blur(16px) saturate(105%) brightness(.78);backdrop-filter:blur(16px) saturate(105%) brightness(.78)}
.apphead .mark{width:40px;height:40px;border-radius:13px}
.apphead b{letter-spacing:.09em;font-size:13px;display:block;line-height:1.2}
.apphead small{color:#f0f4ff;font-size:11.5px;font-weight:800;letter-spacing:.1em;display:block}
.apphead .version-badge{margin:0}
.greet{margin:30px 2px 4px;font-size:clamp(30px,6vw,42px);letter-spacing:-.03em;line-height:1.08;text-align:center;font-weight:850}
.statusline{color:#f0f4ff;font-weight:600;margin:0 2px 20px;text-align:center}
.loginbox .card{border-radius:28px;background:linear-gradient(160deg,rgba(12,26,52,.62),rgba(5,13,30,.56)) padding-box,var(--edge) border-box;
 -webkit-backdrop-filter:blur(16px) saturate(105%) brightness(.78);backdrop-filter:blur(16px) saturate(105%) brightness(.78)}
.login-body{padding:26px}
.login-feats span{background:rgba(255,255,255,0.0768);border:1px solid rgba(255,255,255,0.23);color:#fff;box-shadow:inset 0 1px 0 rgba(255,255,255,0.24)}
/* ---- desktop >980px: floating glass sidebar + centred app column.
   Dashboard column 760px; wide pages (tables/forms/system grids)
   1020px so a wide table scrolls inside its wrap, not the page. ---- */
@media(min-width:981px){
 .shell{display:block;padding-inline-start:284px;min-height:100vh}
 .side{position:fixed;inset-inline-start:16px;inset-inline-end:auto;top:16px;bottom:16px;width:252px;height:auto;z-index:50;
  padding:22px 16px 18px;border-radius:28px;border:1px solid rgba(255,255,255,0.216);
  background:linear-gradient(165deg,rgba(10,22,46,.66),rgba(5,13,30,.58) 45%,rgba(20,80,110,.30));
  box-shadow:0 24px 60px rgba(10,0,60,.45),inset 0 1px 0 rgba(255,255,255,0.36),inset 0 -1px 0 rgba(255,255,255,0.0864);
  -webkit-backdrop-filter:blur(18px) saturate(105%) brightness(.78);backdrop-filter:blur(18px) saturate(105%) brightness(.78)}
 .side .brand{padding-bottom:16px}
 .main{max-width:760px;padding:30px 16px 64px}
 .main.wide{max-width:1020px}
 .top{margin-bottom:20px}
 .userbox{display:none}
 .topbar,.tabbar,.scrim{display:none}
}
/* ---- mobile <=980px: header pill, drawer sidebar, floating tab bar.
   Same aside markup as desktop (single nav source); the drawer blur
   exists only under body.menu-open. ---- */
@media(max-width:980px){
 .shell{display:block}
 .topbar{position:sticky;top:12px;z-index:50;display:flex;align-items:center;gap:11px;
  margin:12px 12px 0;padding:9px 10px 9px 14px;border-radius:99px;
  border:1px solid rgba(255,255,255,0.264);
  background:linear-gradient(180deg,rgba(12,26,52,.66),rgba(5,13,30,.58));
  box-shadow:var(--spec),0 16px 38px rgba(10,0,60,.42);
  -webkit-backdrop-filter:blur(16px) saturate(105%) brightness(.78);backdrop-filter:blur(16px) saturate(105%) brightness(.78)}
 .topbar .mark{width:38px;height:38px;border-radius:12px}
 .topbar>div{min-width:0}
 .topbar b{letter-spacing:.08em;font-size:12.5px;display:block;line-height:1.2;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
 .topbar small{color:#f0f4ff;font-size:11px;display:block;max-width:56vw;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
 .burger{margin-inline-start:auto;margin-left:auto;width:42px;height:42px;flex:none;display:grid;place-items:center;border-radius:50%;cursor:pointer;
  border:1px solid rgba(255,255,255,0.24);color:#fff;
  background:linear-gradient(180deg,rgba(18,38,72,.70),rgba(8,19,42,.60));
  box-shadow:inset 0 1px 0 rgba(255,255,255,0.384),0 8px 20px rgba(10,0,60,.35)}
 [dir=rtl] .burger{margin-left:0;margin-right:auto}
 .side{position:fixed;inset-inline-start:12px;inset-inline-end:auto;top:12px;bottom:12px;width:min(290px,84vw);height:auto;z-index:70;
  padding:22px 16px 18px;border-radius:28px;border:1px solid rgba(255,255,255,0.24);
  background:linear-gradient(165deg,rgba(11,24,50,.72),rgba(5,13,30,.64) 45%,rgba(20,80,110,.32));
  box-shadow:0 24px 60px rgba(10,0,60,.5),inset 0 1px 0 rgba(255,255,255,0.384),inset 0 -1px 0 rgba(255,255,255,0.096);
  transform:translateX(-112%);visibility:hidden;
  transition:transform .32s cubic-bezier(.2,.8,.2,1),visibility 0s linear .32s}
 [dir=rtl] .side{transform:translateX(112%)}
 body.menu-open .side{transform:none;visibility:visible;transition:transform .32s cubic-bezier(.2,.8,.2,1);
  -webkit-backdrop-filter:blur(18px) saturate(105%) brightness(.78);backdrop-filter:blur(18px) saturate(105%) brightness(.78)}
 .side .brand{padding-bottom:16px;padding-inline-end:46px}
 .sideclose{display:grid;place-items:center;position:absolute;top:14px;inset-inline-end:14px;width:38px;height:38px;
  border-radius:50%;cursor:pointer;border:1px solid rgba(255,255,255,0.24);color:#fff;
  background:linear-gradient(180deg,rgba(18,38,72,.70),rgba(8,19,42,.60));
  box-shadow:inset 0 1px 0 rgba(255,255,255,0.384)}
 .sideclose .ic{width:17px;height:17px}
 .scrim{display:block;position:fixed;inset:0;z-index:60;background:rgba(1,3,10,.60);
  opacity:0;pointer-events:none;transition:opacity .3s}
 body.menu-open .scrim{opacity:1;pointer-events:auto}
 body.menu-open{overflow:hidden}
 .tabbar{position:fixed;inset-inline:12px;left:12px;right:12px;bottom:calc(12px + env(safe-area-inset-bottom));z-index:50;
  display:grid;grid-template-columns:repeat(5,1fr);gap:2px;padding:7px;border-radius:99px;
  border:1px solid rgba(255,255,255,0.278);
  background:linear-gradient(180deg,rgba(12,26,52,.70),rgba(5,13,30,.62));
  box-shadow:var(--spec),0 22px 48px rgba(10,0,60,.55),0 0 20px -10px rgba(70,160,200,.25);
  -webkit-backdrop-filter:blur(18px) saturate(105%) brightness(.78);backdrop-filter:blur(18px) saturate(105%) brightness(.78)}
 .tabbar a,.tabbar button{display:grid;justify-items:center;gap:2px;padding:7px 2px 5px;border-radius:99px;border:0;background:transparent;
  color:#f2f6ff;font:inherit;font-size:10px;font-weight:800;letter-spacing:.02em;cursor:pointer}
 .tabbar .ic{width:21px;height:21px}
 .tabbar a:hover{text-decoration:none}
 .tabbar a.on{color:#fff;background:linear-gradient(180deg,rgba(45,105,160,.36),rgba(20,55,100,.24));
  box-shadow:inset 0 1px 0 rgba(255,255,255,0.408),inset 0 0 0 1px rgba(255,255,255,0.216),0 12px 28px rgba(20,0,90,.35)}
 .tabbar a.on .ic{color:#fff}
 .main{max-width:760px;padding:22px 16px calc(112px + env(safe-area-inset-bottom))}
 .main.wide{max-width:1020px}
 .top{display:block;margin-bottom:18px}
 .userbox{margin-top:15px;width:fit-content;max-width:100%}
 .toasts{top:calc(82px + env(safe-area-inset-top));inset-inline:12px;left:12px;right:12px;width:auto}
}
@media(max-width:640px){
 .quick{grid-template-columns:repeat(2,minmax(0,1fr))}
 .hero-stats{gap:8px}
 .hero-stat{padding:11px 10px}
 .hero-stat b{font-size:20px}
 .card{border-radius:20px}
 .listcard{border-radius:22px}
 .login-body{padding:22px}
 /* phone tables stay cards (JS copies headings onto cells), in glass */
 .tablewrap{overflow:visible;border:0;background:transparent;border-radius:0;box-shadow:none}
 tbody tr{background:linear-gradient(160deg,rgba(10,22,46,.60),rgba(5,13,30,.54));border:1px solid rgba(255,255,255,0.202);box-shadow:var(--shadow),var(--spec)}
 td{border-top:1px solid rgba(255,255,255,0.106)}
 td[data-label]:before{color:#fff}
}
/* fallbacks: no backdrop-filter, or reduced transparency asked for,
   means opaque navy surfaces on a plain dark background, no blur */
@supports not ((backdrop-filter:blur(1px)) or (-webkit-backdrop-filter:blur(1px))){
 body{background:#02050d}
 body:before{background:linear-gradient(180deg,#030a18,#01040a 62%)}
 .side,.topbar,.tabbar,.apphead,.hero,.loginbox .card,.card,.quick a,.listcard,
 .sidefoot,.sideuser,.userbox,.service,.modal,.choice .face,.speedmeta>div,
 .hero-stat,.ring:before,.gauge:before,.tablewrap{
  background:linear-gradient(180deg,#0b142c,#040a1a)}
 .card,.hero,.loginbox .card,.quick a,.listcard,.modal{border:1px solid rgba(190,215,255,.28)}
 input,textarea,select,.btn,.mini{background:linear-gradient(180deg,#0e1934,#060d20)}
 .copy,pre{background:#030712}
 tbody tr{background:#060d20}
}
@media(prefers-reduced-transparency:reduce){
 body{background:#02050d}
 body:before{background:linear-gradient(180deg,#030a18,#01040a 62%)}
 .side,.topbar,.tabbar,.apphead,.hero,.loginbox .card{
  -webkit-backdrop-filter:none!important;backdrop-filter:none!important}
 .side,.topbar,.tabbar,.apphead,.hero,.loginbox .card,.card,.quick a,.listcard,
 .sidefoot,.sideuser,.userbox,.service,.modal,.choice .face,.speedmeta>div,
 .hero-stat,.ring:before,.gauge:before,.tablewrap{
  background:linear-gradient(180deg,#0b142c,#040a1a)}
 .card,.hero,.loginbox .card,.quick a,.listcard,.modal{border:1px solid rgba(190,215,255,.28)}
 input,textarea,select,.btn,.mini{background:linear-gradient(180deg,#0e1934,#060d20)}
 .copy,pre{background:#030712}
 tbody tr{background:#060d20}
 .scrim{background:rgba(5,7,13,.7)}
 .card,.side,.topbar,.tabbar,.apphead,.greet,.statusline,.top,.foot,.credit,
 .quick a,.rowitem,.label{text-shadow:none}
}

"""

JS = """
(function(){
'use strict';
function $(s,r){return (r||document).querySelector(s)}
function $$(s,r){return Array.prototype.slice.call((r||document).querySelectorAll(s))}
/* drawer (phone) */
function menu(open){document.body.classList.toggle('menu-open',open);
 $$('[data-menu]').forEach(function(b){b.setAttribute('aria-expanded',open?'true':'false')})}
document.addEventListener('click',function(ev){
 if(ev.target.closest('[data-menu-close]')){menu(false);return}
 if(ev.target.closest('[data-menu]')){menu(!document.body.classList.contains('menu-open'));return}
 if(ev.target.closest('.scrim')||ev.target.closest('.side a'))menu(false);
 var x=ev.target.closest('[data-dismiss]');
 if(x){var f=x.closest('.flash');if(f){f.classList.add('gone');setTimeout(function(){f.remove()},320)}}
});
document.addEventListener('keydown',function(ev){
 if(ev.key==='Escape'){menu(false);var m=$('.modalwrap');if(m)m.remove()}});
/* toasts: good news leaves by itself, errors wait to be read */
$$('.toasts .flash').forEach(function(f,i){
 if(f.classList.contains('error'))return;
 setTimeout(function(){f.classList.add('gone');setTimeout(function(){f.remove()},340)},6500+i*700)});
function toast(text,kind){var box=$('.toasts');
 if(!box){box=document.createElement('div');box.className='toasts';document.body.appendChild(box)}
 var f=document.createElement('div');f.className='flash '+(kind||'ok');f.setAttribute('role','status');
 var g=document.createElement('div');g.className='grow';g.textContent=text;f.appendChild(g);
 box.appendChild(f);setTimeout(function(){f.classList.add('gone');
  setTimeout(function(){f.remove()},340)},2600)}
/* copy buttons */
document.addEventListener('click',function(ev){
 var b=ev.target.closest('[data-copy]');if(!b)return;
 var el=document.getElementById(b.getAttribute('data-copy'));if(!el)return;
 var text=el.textContent;
 function done(){var old=b.textContent;b.textContent='Copied ✓';
  toast('Copied to clipboard');setTimeout(function(){b.textContent=old},1500)}
 function fallback(){var t=document.createElement('textarea');t.value=text;
  t.style.position='fixed';t.style.opacity='0';document.body.appendChild(t);t.select();
  try{document.execCommand('copy');done()}catch(e){toast('Copy failed — long-press the text','error')}
  t.remove()}
 if(navigator.clipboard&&window.isSecureContext)
  navigator.clipboard.writeText(text).then(done,fallback);else fallback()});
/* confirm modal instead of window.confirm; the form, its CSRF token and
   the button that was pressed are all submitted exactly as they were */
document.addEventListener('submit',function(ev){
 var form=ev.target,m=form.getAttribute&&form.getAttribute('data-confirm');
 if(!m||form.dataset.confirmed==='1')return;
 ev.preventDefault();
 var wrap=document.createElement('div');wrap.className='modalwrap';
 wrap.innerHTML='<div class="modal" role="alertdialog" aria-modal="true" aria-label="Confirm">'
  +'<div class="tile"><svg class="ic" viewBox="0 0 24 24" aria-hidden="true">'
  +'<path d="M12 3 2.5 20h19L12 3z"/><path d="M12 10v4.5"/><path d="M12 17.4h.01"/></svg></div>'
  +'<h2>Are you sure?</h2><p></p><div class="actions">'
  +'<button type="button" class="btn" data-no>Cancel</button>'
  +'<button type="button" class="btn primary" data-yes>Yes, do it</button></div></div>';
 wrap.querySelector('p').textContent=m;
 var submitter=ev.submitter||null;
 function close(){wrap.remove()}
 wrap.addEventListener('click',function(e2){
  if(e2.target===wrap||e2.target.closest('[data-no]'))close();
  else if(e2.target.closest('[data-yes]')){close();form.dataset.confirmed='1';
   if(form.requestSubmit){try{form.requestSubmit(submitter||undefined)}catch(e3){form.requestSubmit()}}
   else form.submit()}});
 document.body.appendChild(wrap);
 var no=wrap.querySelector('[data-no]');if(no)no.focus()});
/* live account search */
var s=$('[data-live-search]');
if(s)s.addEventListener('input',function(){var q=s.value.toLowerCase();
 $$('[data-search]').forEach(function(r){
  r.style.display=r.getAttribute('data-search').toLowerCase().indexOf(q)>=0?'':'none'})});
/* phone tables: each cell carries its own heading, so a row can be a card */
$$('table').forEach(function(t){
 var heads=$$('thead th',t).map(function(h){return h.textContent.trim()});
 if(!heads.length)return;
 $$('tbody tr',t).forEach(function(tr){$$('td',tr).forEach(function(td,i){
  if(heads[i]&&!td.hasAttribute('colspan'))td.setAttribute('data-label',heads[i])})})});
/* ---------- live dashboard: /api/stats every 4s, paused off-screen */
function bytes(n){if(n==null||!isFinite(n))return '—';var u=['B','KB','MB','GB','TB'],i=0;
 while(Math.abs(n)>=1024&&i<u.length-1){n/=1024;i++}
 return (i===0?Math.round(n):n.toFixed(n>=100?0:n>=10?1:2))+' '+u[i]}
function draw(cv,series,max){
 if(!cv)return;var dpr=Math.min(1.5,window.devicePixelRatio||1),
  w=cv.clientWidth,h=cv.clientHeight;if(!w||!h)return;
 if(cv.width!==Math.round(w*dpr)){cv.width=Math.round(w*dpr);cv.height=Math.round(h*dpr)}
 var c=cv.getContext('2d');c.setTransform(dpr,0,0,dpr,0,0);c.clearRect(0,0,w,h);
 c.strokeStyle='rgba(159,178,230,.1)';c.lineWidth=1;
 [0.25,0.5,0.75].forEach(function(f){c.beginPath();c.moveTo(0,h*f);c.lineTo(w,h*f);c.stroke()});
 series.forEach(function(sr){
  var pts=sr.data;if(pts.length<2)return;
  var top=max||Math.max.apply(null,pts.concat([1]))*1.18;
  function X(i){return (40-pts.length+i)/39*w}  /* 40-point window, newest at the right */
  function Y(v){return h-3-Math.max(0,Math.min(1,v/top))*(h-8)}
  var grad=c.createLinearGradient(0,0,0,h);
  grad.addColorStop(0,sr.fill);grad.addColorStop(1,'rgba(0,0,0,0)');
  c.beginPath();c.moveTo(X(0),Y(pts[0]));
  for(var i=1;i<pts.length;i++){var xc=(X(i-1)+X(i))/2;
   c.bezierCurveTo(xc,Y(pts[i-1]),xc,Y(pts[i]),X(i),Y(pts[i]))}
  c.save();c.lineTo(X(pts.length-1),h);c.lineTo(X(0),h);c.closePath();
  c.fillStyle=grad;c.fill();c.restore();
  c.beginPath();c.moveTo(X(0),Y(pts[0]));
  for(var j=1;j<pts.length;j++){var x2=(X(j-1)+X(j))/2;
   c.bezierCurveTo(x2,Y(pts[j-1]),x2,Y(pts[j]),X(j),Y(pts[j]))}
  c.strokeStyle=sr.color;c.lineWidth=2;c.lineJoin='round';
  c.stroke();
  var lx=X(pts.length-1),ly=Y(pts[pts.length-1]);
  c.beginPath();c.arc(Math.min(lx,w-3),ly,3,0,7);c.fillStyle=sr.color;c.fill()})}
var live=$('[data-live-stats]');
if(live){
 var hist={cpu:[],ram:[],rx:[],tx:[]},misses=0;
 function seed(key,attr){var v=parseFloat(live.getAttribute(attr));
  if(isFinite(v))hist[key].push(v)}
 seed('cpu','data-cpu');seed('ram','data-ram');
 function push(key,v){if(v==null||!isFinite(v))return;
  hist[key].push(v);if(hist[key].length>40)hist[key].shift()}
 function text(id,v){var n=document.getElementById(id);if(n&&v!=null)n.textContent=v}
 function ring(id,pct){var n=document.getElementById(id);
  if(n&&pct!=null&&isFinite(pct))n.style.setProperty('--p',Math.max(0,Math.min(100,pct)).toFixed(1))}
 function paint(){
  draw(document.getElementById('spark-cpu'),
   [{data:hist.cpu,color:'#22d3ee',fill:'rgba(34,211,238,.30)'}],100);
  draw(document.getElementById('spark-ram'),
   [{data:hist.ram,color:'#c4b5fd',fill:'rgba(167,139,250,.30)'}],100);
  var peak=Math.max.apply(null,hist.rx.concat(hist.tx,[1024]));
  draw(document.getElementById('net-chart'),[
   {data:hist.rx,color:'#22d3ee',fill:'rgba(34,211,238,.26)'},
   {data:hist.tx,color:'#c4b5fd',fill:'rgba(167,139,250,.18)'}],peak*1.18)}
 function apply(d){
  push('cpu',d.cpu);push('ram',d.ram_pct);push('rx',d.rx_bps);push('tx',d.tx_bps);
  if(d.cpu!=null){ring('ring-cpu',d.cpu);text('live-cpu',Math.round(d.cpu)+'%')}
  ring('ring-ram',d.ram_pct);ring('ring-disk',d.disk_pct);
  if(d.ram_pct!=null)text('live-ram-pct',Math.round(d.ram_pct)+'%');
  if(d.disk_pct!=null)text('live-disk-pct',Math.round(d.disk_pct)+'%');
  text('live-ram',bytes(d.ram_used)+' / '+bytes(d.ram_total));
  text('live-disk',bytes(d.disk_used)+' / '+bytes(d.disk_total));
  text('live-disk-free',bytes(d.disk_free)+' free');
  if(d.load)text('live-load','load '+d.load.map(function(n){return n.toFixed(2)}).join(' · '));
  if(d.rx_bps!=null)text('live-rx',bytes(d.rx_bps)+'/s');
  if(d.tx_bps!=null)text('live-tx',bytes(d.tx_bps)+'/s');
  paint()}
 function poll(){
  if(document.hidden){setTimeout(poll,4000);return}
  fetch('/api/stats',{headers:{'Accept':'application/json'},credentials:'same-origin'})
  .then(function(r){if(!r.ok||(r.headers.get('content-type')||'').indexOf('application/json')<0)throw new Error('stats');return r.json()})
  .then(function(d){misses=0;apply(d);setTimeout(poll,4000)})
  .catch(function(){misses++;setTimeout(poll,misses>3?12000:4000)})}
 paint();var rz;window.addEventListener('resize',function(){clearTimeout(rz);rz=setTimeout(paint,200)});setTimeout(poll,900)}
/* ---------- auto reboot: ticking countdown + server clock */
var cd=$('[data-countdown]'),clockEl=$('[data-server-clock]');
if(cd||clockEl){
 var left=cd?parseInt(cd.getAttribute('data-countdown'),10):NaN,t0=Date.now();
 var clock=clockEl,
  epoch=clock?parseInt(clock.getAttribute('data-server-clock'),10):NaN,
  tz=clock?clock.getAttribute('data-timezone'):'';
 function fmt(sec){sec=Math.max(0,sec);
  var d=Math.floor(sec/86400),h=Math.floor(sec%86400/3600),
      m=Math.floor(sec%3600/60),s2=sec%60;
  function p(n){return (n<10?'0':'')+n}
  return d?d+'d '+p(h)+'h '+p(m)+'m':h?p(h)+'h '+p(m)+'m '+p(s2)+'s':p(m)+'m '+p(s2)+'s'}
 function tick(){
  var gone=Math.round((Date.now()-t0)/1000);
  if(cd&&isFinite(left))cd.textContent=fmt(left-gone);
  if(clock&&isFinite(epoch)){try{
   clock.textContent=new Intl.DateTimeFormat('en-GB',{timeZone:tz||undefined,
    weekday:'short',day:'2-digit',month:'short',year:'numeric',
    hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false})
    .format(new Date(epoch*1000+(Date.now()-t0)))}catch(e){}}}
 tick();setInterval(tick,1000)}
})();
var sp=document.querySelector('[data-speedtest-running]');
if(sp){var misses=0;
 var phases={starting:'🔎 Finding server',ping:'🏓 Ping',download:'⬇️ Download',
  upload:'⬆️ Upload',result:'🏁 Finishing up'};
 function el(id){return document.getElementById(id)}
 function setText(id,text){var n=el(id);if(n)n.textContent=text}
 function num(v){return (typeof v==='number'&&isFinite(v)&&v>=0)?v:null}
 function frac(v){var n=num(v);return n==null?null:Math.min(1,n)}
 function mbps(v){var n=num(v);if(n==null)return '—';if(n===0)return '0';
  var d=n>=10000?0:(n>=1000?1:2);
  return n.toLocaleString('en-US',{minimumFractionDigits:d,maximumFractionDigits:d})}
 function ms(v){var n=num(v);return n==null?'—':n.toFixed(2)}
 function gaugePct(v){var n=num(v);if(!n)return 0;
  return Math.max(1.5,Math.min(100,Math.log10(1+n)/Math.log10(10001)*100))}
 function gauge(key,v,label){var g=el('speedtest-'+key+'-gauge');
  if(g){g.style.setProperty('--p',gaugePct(v).toFixed(2));
   g.setAttribute('aria-label',label+' '+mbps(v)+' Mbps')}
  setText('speedtest-'+key,mbps(v))}
 function showLive(d){var live=d.live;
  if(!live||typeof live!=='object'){
   if(d.elapsed_seconds!=null)setText('speedtest-elapsed',Math.round(d.elapsed_seconds)+'s');
   return}
  var phase=phases[live.phase]?live.phase:'starting';
  setText('speedtest-phase',phases[phase]);
  var place=[live.server_location,live.server_country]
   .filter(function(x){return typeof x==='string'&&x}).join(', ');
  var server=(typeof live.server_name==='string'&&live.server_name)?live.server_name:'';
  var line=(server||place)?'🖥 '+(server||'Speedtest server')+(place?' · '+place:'')
   :'Finding the nearest Ookla server…';
  if(typeof live.isp==='string'&&live.isp)line+=' · ISP '+live.isp;
  setText('speedtest-server',line);
  setText('speedtest-ping',ms(live.ping_ms));
  setText('speedtest-jitter',ms(live.jitter_ms));
  gauge('down',live.download_mbps,'↓ Download');
  gauge('up',live.upload_mbps,'↑ Upload');
  var overall=frac(live.overall),phasePct=frac(live.progress);
  var shown=overall!=null?overall:phasePct;
  setText('speedtest-progress-caption',overall!=null?'Overall progress'
   :(phasePct!=null?phases[phase]+' progress':'Progress'));
  setText('speedtest-percent',shown==null?'—':Math.round(shown*100)+'%');
  var bar=el('speedtest-progress-bar');
  if(bar)bar.style.width=((shown||0)*100).toFixed(1)+'%';
  var track=el('speedtest-progress');
  if(track)track.setAttribute('aria-valuenow',shown==null?'0':(shown*100).toFixed(1));
  var elapsed=num(live.elapsed_s);
  if(elapsed==null)elapsed=num(d.elapsed_seconds);
  if(elapsed!=null)setText('speedtest-elapsed',Math.round(elapsed)+'s')}
 function pollSpeedtest(){
  fetch('/speedtest/status',{headers:{'Accept':'application/json'},credentials:'same-origin'})
  .then(function(r){if(!r.ok||(r.headers.get('content-type')||'').indexOf('application/json')<0)throw new Error('status');return r.json()})
  .then(function(d){misses=0;
   if(!d.running){window.location.replace('/speedtest');return}
   showLive(d);
   setTimeout(pollSpeedtest,500)})
  .catch(function(){misses++;
   var n=document.getElementById('speedtest-note');
   if(n&&misses>=3)n.textContent='Lost contact with the panel — the test may still be running on the server. Retrying…';
   setTimeout(pollSpeedtest,3000)})}
 setTimeout(pollSpeedtest,500)}
var sj=document.querySelector('[data-system-job-running]');
if(sj){var jobMisses=0;
 function pollJob(){
  fetch(window.location.pathname+'/status',{headers:{'Accept':'application/json'},credentials:'same-origin'})
  .then(function(r){if(!r.ok||(r.headers.get('content-type')||'').indexOf('application/json')<0)throw new Error('status');return r.json()})
  .then(function(d){jobMisses=0;
   if(d.state!=='running'){window.location.reload();return}
   var log=document.getElementById('system-job-log');if(log)log.textContent=d.log_tail||'';
   var el=document.getElementById('system-job-elapsed');if(el)el.textContent=d.elapsed;
   setTimeout(pollJob,2000)})
  .catch(function(){jobMisses++;
   var n=document.getElementById('system-job-note');
   if(n&&jobMisses>=2)n.textContent='Lost contact with the panel — it may be restarting. The detached job keeps running on the server; log in again and open System & Tools for its result. Retrying…';
   setTimeout(pollJob,4000)})}
 setTimeout(pollJob,2000)}
"""


# CSS/JS as content-hashed assets, gzipped once at startup. They hold no
# secrets, so they are served before auth (the login page needs them) with
# an immutable cache; a code change changes the hash and the URL. Dynamic
# HTML is deliberately NOT gzipped: it carries CSRF tokens next to
# reflected input, which is exactly the BREACH shape.
def _asset(text, content_type):
    raw = text.encode("utf-8")
    return (hashlib.sha256(raw).hexdigest()[:12], raw,
            gzip.compress(raw, 9), content_type)


_ASSETS = {"/assets/panel.css": _asset(CSS, "text/css; charset=utf-8"),
           "/assets/panel.js": _asset(JS, "text/javascript; charset=utf-8")}


def _asset_url(path):
    return f"{path}?v={_ASSETS[path][0]}"


FOOTER_CREDIT = (
    '<div class="credit">© 2026 <a href="https://github.com/techclin" '
    'target="_blank" rel="noopener noreferrer">techclin</a><br>'
    'Telegram: <a href="https://t.me/+KfbiD7eYYME5Y2Y0" '
    'target="_blank" rel="noopener noreferrer">'
    'https://t.me/+KfbiD7eYYME5Y2Y0</a></div>')


# Inline SVG icons, drawn here: no icon font, no CDN, nothing to fetch.
# 24x24 stroke paths only, so one .ic rule styles every one of them.
_ICONS = {
    "logo": '<path d="M4 4l8 16L20 4"/><path d="M8.5 4 12 11.5 15.5 4"/>',
    "dashboard": '<rect x="3.5" y="3.5" width="7" height="9" rx="2"/>'
                 '<rect x="13.5" y="3.5" width="7" height="5.5" rx="2"/>'
                 '<rect x="13.5" y="11.5" width="7" height="9" rx="2"/>'
                 '<rect x="3.5" y="15.5" width="7" height="5" rx="2"/>',
    "online": '<path d="M3 12h4l2.5-6.5 4 13L16 12h5"/>',
    "expired": '<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3.2 2"/>',
    "reboot": '<path d="M20 12a8 8 0 1 1-2.3-5.6"/><path d="M20.5 3.5v4h-4"/>',
    "ssh": '<rect x="3" y="4.5" width="18" height="15" rx="3"/>'
           '<path d="m7 9 3.5 3L7 15"/><path d="M13 15.5h4"/>',
    "vmess": '<path d="m12 3 8.5 4.7L12 12.4 3.5 7.7 12 3z"/>'
             '<path d="m3.5 12.5 8.5 4.7 8.5-4.7"/><path d="m3.5 17 8.5 4.5L20.5 17"/>',
    "vless": '<path d="M13 2.5 4.5 13.5H11l-1 8 8.5-11H12l1-8z"/>',
    "trojan": '<path d="M12 3 5 5.6v5.6c0 4.6 3 7.8 7 9.8 4-2 7-5.2 7-9.8V5.6L12 3z"/>'
              '<path d="m9 12 2.2 2.2L15.5 10"/>',
    "shadowsocks": '<circle cx="12" cy="12" r="8.5"/>'
                   '<path d="M12 3.5a8.5 8.5 0 0 1 0 17z"/>',
    "hysteria": '<path d="M3 8.5h9.5a2.8 2.8 0 1 0-2.8-2.8"/>'
                '<path d="M3 12.5h13.5a2.8 2.8 0 1 1-2.8 2.8"/>'
                '<path d="M3 16.5h6"/>',
    "dnstt": '<circle cx="12" cy="12" r="8.5"/><path d="M3.5 12h17"/>'
             '<path d="M12 3.5c2.4 2.4 3.6 5.2 3.6 8.5s-1.2 6.1-3.6 8.5'
             'c-2.4-2.4-3.6-5.2-3.6-8.5s1.2-6.1 3.6-8.5z"/>',
    "openvpn": '<rect x="5" y="10.5" width="14" height="10" rx="2.5"/>'
               '<path d="M8 10.5V8a4 4 0 0 1 8 0v2.5"/><path d="M12 14.5v2.5"/>',
    "banner": '<rect x="4" y="3.5" width="16" height="17" rx="3"/>'
              '<path d="M8 8.5h8M8 12h8M8 15.5h5"/>',
    "system": '<circle cx="12" cy="12" r="3.2"/>'
              '<path d="M12 2.8v3M12 18.2v3M2.8 12h3M18.2 12h3M5.5 5.5l2.1 2.1'
              'M16.4 16.4l2.1 2.1M18.5 5.5l-2.1 2.1M7.6 16.4l-2.1 2.1"/>',
    "speedtest": '<path d="M4 15a8.5 8.5 0 1 1 16 0"/><path d="m12 15 4.5-5.5"/>'
                 '<path d="M3.5 19.5h17"/>',
    "backup": '<path d="M12 3v11"/><path d="m7.5 10 4.5 4.5L16.5 10"/>'
              '<path d="M4 17v1.5A2.5 2.5 0 0 0 6.5 21h11a2.5 2.5 0 0 0 2.5-2.5V17"/>',
    "settings": '<path d="M5 7h6M15.5 7H19M5 12h2.5M12 12h7M5 17h9M18.5 17H19"/>'
                '<circle cx="13.2" cy="7" r="2.2"/><circle cx="9.8" cy="12" r="2.2"/>'
                '<circle cx="16.2" cy="17" r="2.2"/>',
    "menu": '<path d="M4 7h16M4 12h16M4 17h10"/>',
    "close": '<path d="M6 6l12 12M18 6L6 18"/>',
    "check": '<circle cx="12" cy="12" r="8.5"/><path d="m8.5 12.2 2.5 2.5 4.5-5.2"/>',
    "warn": '<path d="M12 3 2.5 20h19L12 3z"/><path d="M12 10v4.5"/>'
            '<path d="M12 17.4h.01"/>',
    "server": '<rect x="3.5" y="4" width="17" height="7" rx="2.5"/>'
              '<rect x="3.5" y="13.5" width="17" height="7" rx="2.5"/>'
              '<path d="M7 7.5h.01M7 17h.01"/>',
    "users": '<circle cx="9.5" cy="8.5" r="3.5"/>'
             '<path d="M3.5 20c.6-3.4 3-5 6-5s5.4 1.6 6 5"/>'
             '<path d="M16 5.4a3.5 3.5 0 0 1 0 6.4M17.8 15.3c1.6.7 2.5 2.2 2.8 4.7"/>',
    "clock": '<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3.2 2"/>',
    "cert": '<path d="M12 3 5 5.6v5.6c0 4.6 3 7.8 7 9.8 4-2 7-5.2 7-9.8V5.6L12 3z"/>',
}

# Protocol tile gradients: one identity per tunnel, same in the sidebar
# order the Telegram panel uses.
_PROTO_COLOURS = {
    "ssh": ("#0891b2", "#2563eb"), "vmess": ("#7c3aed", "#db2777"),
    "vless": ("#d97706", "#f43f5e"), "trojan": ("#059669", "#0891b2"),
    "shadowsocks": ("#475569", "#7c3aed"), "hysteria": ("#db2777", "#9333ea"),
    "dnstt": ("#0284c7", "#059669"), "openvpn": ("#ea580c", "#d97706"),
}


def icon(name):
    return ('<svg class="ic" viewBox="0 0 24 24" aria-hidden="true">'
            + _ICONS.get(name, _ICONS["dashboard"]) + "</svg>")


def _version_badge(marker=None):
    return ('<span class="version-badge">'
            + e(manage.version_badge(marker)) + "</span>")


def _head(title):
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="robots" content="noindex,nofollow">
<meta name="theme-color" content="#080c18">
<title>{e(title)} · {e(manage.DISPLAY_NAME)}</title><link rel="stylesheet" href="{_asset_url('/assets/panel.css')}"></head>"""


def page(session, title, body, active="", state=None, eyebrow=None,
         lede="", heading=None):
    eyebrow = manage.DISPLAY_NAME if eyebrow is None else eyebrow
    flashes = session.pop("flash", []) if session else []
    toasts = "".join(
        f'<div class="flash {e(kind)}" role="{"alert" if kind == "error" else "status"}">'
        f'{icon("check" if kind == "ok" else "warn")}'
        f'<div class="grow">{e(text)}</div>'
        '<button type="button" data-dismiss aria-label="Dismiss">×</button></div>'
        for kind, text in flashes)
    counts = {}
    if state:
        try:
            raw = manage._account_counts(state)
            counts = {p: raw[PROTOCOLS[p][1]] for p in PROTOCOLS}
        except Exception:
            counts = {}

    def nav_link(href, name, label, key, count=None):
        current = ' aria-current="page"' if active == key else ""
        return (f'<a href="{e(href)}" class="{"on" if active == key else ""}"'
                f'{current}>{icon(name)}{e(label)}'
                + (f'<em>{e(count)}</em>' if count is not None else "") + "</a>")

    # Auto Reboot sits in the MAIN nav, not buried under System: it is the
    # one setting here that takes the whole box down on a schedule.
    nav = [nav_link("/", "dashboard", "Dashboard", "dashboard"),
           nav_link("/online", "online", "Online now", "online"),
           nav_link("/expired", "expired", "Expired", "expired"),
           nav_link("/auto-reboot", "reboot", "Auto Reboot", "auto-reboot")]
    protos = [nav_link(f"/protocols/{p}", p, spec[0], p, counts.get(p))
              for p, spec in PROTOCOLS.items()]
    tools = [nav_link("/dnstt", "dnstt", "DNSTT setup", "dnstt-setup"),
             nav_link("/banner", "banner", "Banner", "banner"),
             nav_link("/system", "system", "System & Tools", "system"),
             nav_link("/speedtest", "speedtest", "Speedtest (Ookla)", "speedtest"),
             nav_link("/backup", "backup", "Backup", "backup"),
             nav_link("/settings", "settings", "Settings", "settings")]
    tabs = [("/", "dashboard", "Home", "dashboard"),
            ("/online", "online", "Online", "online"),
            ("/auto-reboot", "reboot", "Reboot", "auto-reboot"),
            ("/speedtest", "speedtest", "Speed", "speedtest")]
    tabbar = "".join(
        f'<a href="{e(href)}" class="{"on" if active == key else ""}">'
        f'{icon(name)}{e(label)}</a>' for href, name, label, key in tabs)
    user = session.get("username") if session else ""
    domain = (state or {}).get("domain", "")
    version_badge_html = _version_badge()
    return f"""{_head(title)}
<body>
{f'<div class="toasts">{toasts}</div>' if toasts else ''}
<header class="topbar"><div class="mark">{icon('logo')}</div>
 <div><b>{e(manage.BRAND)} · {e(manage.DISPLAY_NAME)}</b><small>{version_badge_html}{e(domain)}</small></div>
 <button type="button" class="burger" data-menu aria-label="Menu"
  aria-expanded="false">{icon('menu')}</button></header>
<div class="scrim"></div>
<div class="shell">
<aside class="side">
 <button type="button" class="sideclose" data-menu-close
  aria-label="Close menu">{icon('close')}</button>
 <div class="brand"><div class="mark">{icon('logo')}</div>
 <div><b>{e(manage.BRAND)}</b><small>{e(manage.DISPLAY_NAME)}</small>{version_badge_html}</div></div>
 <div class="sidescroll">
 <div class="navlabel">Overview</div><nav class="nav">{''.join(nav)}</nav>
 <div class="navlabel">Protocols</div><nav class="nav">{''.join(protos)}</nav>
 <div class="navlabel">Server</div><nav class="nav">{''.join(tools)}</nav>
 <div class="sidefoot"><b><span class="livedot"></span>One source of truth</b>
 Terminal, Telegram and this panel all run manage.py — the same accounts,
 quotas and service logic, never three copies.</div>
 </div>
 <div class="sideuser"><div class="avatar">{e((user or '?')[:1].upper())}</div>
 <div><b>{e(user)}</b><small>administrator</small></div>
 <form method="post" action="/logout">{csrf_field(session)}
 <button class="btn ghost">Log out</button></form></div>
</aside>
<main class="main{' wide' if active != 'dashboard' else ''}">
 <div class="top"><div><div class="eyebrow">{e(eyebrow)}</div>
 <h1>{e(heading or title)}</h1>{f'<p class="lede">{e(lede)}</p>' if lede else ''}</div>
 <div class="userbox"><div class="avatar">{e((user or '?')[:1].upper())}</div>
 <div><b>{e(user)}</b><div class="sub">administrator</div></div>
 <form method="post" action="/logout">{csrf_field(session)}
 <button class="btn ghost">Log out</button></form></div></div>
 {body}
 <div class="foot">manage.py is the source of truth — terminal, Telegram and
 web all use the same accounts, quotas and service logic.</div>
 {FOOTER_CREDIT}
</main></div>
<nav class="tabbar" aria-label="Quick navigation">{tabbar}
 <button type="button" data-menu aria-label="All pages" aria-expanded="false">
 {icon('menu')}More</button></nav>
<script src="{_asset_url('/assets/panel.js')}" defer></script></body></html>"""


def _auth_shell(title, heading, sub, inner):
    """The login/setup hero: same glass and aurora as the panel behind it,
    and still not one external byte."""
    return f"""{_head(title)}
<body><div class="login"><div class="loginbox">
<div class="apphead"><div class="mark">{icon('logo')}</div>
<div><b>{e(manage.BRAND)}</b><small>{e(manage.DISPLAY_NAME)}</small></div>
{_version_badge()}</div>
<h1 class="greet">{e(heading)}</h1>
<p class="statusline">{e(sub)}</p>
<div class="card"><div class="login-body">{inner}
<div class="login-feats"><span>SSH · Xray · Hysteria2</span><span>DNSTT</span>
<span>OpenVPN</span><span>No default password</span></div>
</div></div>{FOOTER_CREDIT}</div></div></body></html>"""


def setup_page(session, error=""):
    inner = f"""<p class="muted" style="margin:0 0 19px">First visit — there is
no default password. Enter the one-time setup code shown at the end of the
install (or in <code>menu</code> → <b>14 Web Panel</b>), then choose your
own login. The code stops working the moment this succeeds.</p>
{f'<div class="flash error">{icon("warn")}<div class="grow">{e(error)}</div></div>' if error else ''}
<form method="post" action="/setup">{csrf_field(session)}
{field('One-time setup code', 'setup_code', required=True, hint='XXXX-XXXX-XXXX · menu 14 shows it', attrs='autocomplete="one-time-code" autofocus autocapitalize="characters" spellcheck="false"')}
{field('Username', 'username', required=True, attrs='autocomplete="username"')}
{field('Password', 'password', kind='password', required=True, hint='10+ characters — this panel manages every account', attrs='autocomplete="new-password"')}
{field('Confirm password', 'confirm_password', kind='password', required=True, attrs='autocomplete="new-password"')}
<button class="btn primary">Create admin account</button></form>
<p class="muted">Prefer the terminal? <code>menu web-panel setup</code>
does the same thing.</p>"""
    return _auth_shell("Create admin account", "Create admin account",
                       "Claim this panel with your one-time setup code.",
                       inner)


def login_page(session, error=""):
    if not is_configured():
        return setup_page(session, error)
    inner = f"""{f'<div class="flash error">{icon("warn")}<div class="grow">{e(error)}</div></div>' if error else ''}
<form method="post" action="/login">{csrf_field(session)}
{field('Username', 'username', required=True, attrs='autocomplete="username" autofocus')}
{field('Password', 'password', kind='password', required=True, attrs='autocomplete="current-password"')}
<button class="btn primary">Sign in</button></form>"""
    return _auth_shell("Sign in", "Welcome back",
                       "Accounts, quotas and tunnels — live, from anywhere.",
                       inner)


def _proc_stat():
    try:
        with open("/proc/stat", encoding="utf-8") as fh:
            values = [int(x) for x in fh.readline().split()[1:]]
        return sum(values), values[3] + (values[4] if len(values) > 4 else 0)
    except (OSError, ValueError, IndexError):
        return None


def cpu_percent():
    """A short real sample, not load average dressed up as a percentage."""
    first = _proc_stat()
    if not first:
        return None
    time.sleep(0.08)
    second = _proc_stat()
    if not second or second[0] <= first[0]:
        return 0.0
    total, idle = second[0] - first[0], second[1] - first[1]
    return max(0.0, min(1.0, 1 - idle / total))


def resources():
    mem = {}
    for key, value in manage._read_kv_file("/proc/meminfo").items():
        try:
            mem[key] = int(value.split()[0]) * 1024
        except (ValueError, IndexError):
            pass
    total = mem.get("MemTotal", 0)
    return total - mem.get("MemAvailable", 0), total, shutil.disk_usage("/")


def _boot_traffic():
    rx = tx = 0
    try:
        with open("/proc/net/dev", encoding="utf-8") as fh:
            rows = fh.read().splitlines()[2:]
    except OSError:
        return None
    for row in rows:
        name, _, rest = row.partition(":")
        fields = rest.split()
        if len(fields) >= 9 and name.strip() != "lo":
            rx += int(fields[0]); tx += int(fields[8])
    return rx, tx


# Live dashboard stats. One cheap read of /proc/stat, /proc/meminfo and
# /proc/net/dev per poll, differenced against the previous read: no
# subprocess, no state file, no service checks, so a phone polling every
# 4 seconds costs a 1 vCPU box effectively nothing. CPU and network
# rates need two reads, so the very first sample after a panel restart
# reports them as None rather than inventing a number.
_STATS_LOCK = threading.Lock()
_STATS_LAST = {}


def live_stats():
    now = time.monotonic()
    stat, net = _proc_stat(), _boot_traffic()
    ram_used, ram_total, disk = resources()
    cpu = rx_bps = tx_bps = None
    with _STATS_LOCK:
        last = dict(_STATS_LAST)
        if not last or now - last.get("at", 0) >= 0.05:
            _STATS_LAST.update(at=now, stat=stat, net=net)
    elapsed = now - last.get("at", now)
    if elapsed >= 0.05:
        before = last.get("stat")
        if stat and before and stat[0] > before[0]:
            total, idle = stat[0] - before[0], stat[1] - before[1]
            cpu = round(max(0.0, min(1.0, 1 - idle / total)) * 100, 1)
        was = last.get("net")
        if net and was:
            # max(0, ...): an interface reset must read as 0, not as a
            # negative spike or a fake gigabit.
            rx_bps = round(max(0, net[0] - was[0]) / elapsed)
            tx_bps = round(max(0, net[1] - was[1]) / elapsed)
    return {
        "cpu": cpu,
        "ram_used": ram_used, "ram_total": ram_total,
        "ram_pct": round(ram_used / ram_total * 100, 1) if ram_total else None,
        "disk_used": disk.used, "disk_total": disk.total,
        "disk_free": disk.free,
        "disk_pct": round(disk.used / disk.total * 100, 1) if disk.total else None,
        "load": [round(n, 2) for n in os.getloadavg()],
        "rx_bps": rx_bps, "tx_bps": tx_bps,
        "rx_total": net[0] if net else None,
        "tx_total": net[1] if net else None,
    }


def _ring(kind, ident, pct, label):
    shown = "—" if pct is None else f"{pct:.0f}%"
    return (f'<div class="ring {e(kind)}" id="ring-{e(ident)}" '
            f'style="--p:{0 if pct is None else max(0.0, min(100.0, pct)):.1f}" '
            f'role="img" aria-label="{e(label)} {e(shown)}">'
            f'<div class="ring-in"><b id="live-{e(ident)}-pct">{e(shown)}</b>'
            f'<span>{e(label)}</span></div></div>')


_ONLINE_CACHE = {}


def _online_cached(state):
    # ssh sessions + log tail + Hysteria loopback: ~80ms on 1 vCPU, and a
    # headcount does not need to be fresher than the service dots (5s).
    now = time.monotonic()
    if now - _ONLINE_CACHE.get("at", 0) >= 5:
        _ONLINE_CACHE.update(at=now, value=manage._online_count(state))
    return _ONLINE_CACHE["value"]


def dashboard_page(session, state):
    stats = live_stats()
    # None only on the first read after a restart: the ring shows a dash
    # for under a second until the poller lands, rather than every load
    # paying an 80ms sleep to sample CPU.
    cpu_pct = stats["cpu"]
    ram_used, ram_total = stats["ram_used"], stats["ram_total"]
    cert = manage._cert_days()
    traffic = manage._vnstat_totals()
    counts = manage._account_counts(state)
    online = _online_cached(state)
    states = manage._service_states(state)
    os_release = manage._read_kv_file("/etc/os-release", "=")
    green = sum(1 for v in states.values() if v == "green")
    if traffic:
        traffic_html = (f'<div class="stat">{e(manage.format_bytes(traffic[0] + traffic[1]))}</div>'
                        f'<div class="muted">today · ↓ {e(manage.format_bytes(traffic[0]))} '
                        f'↑ {e(manage.format_bytes(traffic[1]))}<br>this month · '
                        f'↓ {e(manage.format_bytes(traffic[2]))} '
                        f'↑ {e(manage.format_bytes(traffic[3]))}</div>')
    else:
        boot = _boot_traffic()
        traffic_html = (f'<div class="stat">{e(manage.format_bytes(sum(boot)) if boot else "—")}</div>'
                        f'<div class="muted">since boot'
                        + (f' · ↓ {e(manage.format_bytes(boot[0]))} '
                           f'↑ {e(manage.format_bytes(boot[1]))}' if boot else "")
                        + '<br>vnStat totals unavailable</div>')
    cert_text = ("—" if cert is None else "EXPIRED" if cert < 0
                 else f"{cert} days")
    load = " · ".join(f"{n:.2f}" for n in os.getloadavg())
    # The CPU ring keeps id live-cpu (not live-cpu-pct) for the poller.
    cpu_ring = _ring("cpu", "cpu", cpu_pct, "CPU").replace(
        'id="live-cpu-pct"', 'id="live-cpu"')
    hero = f"""
<div class="card hero" data-live-stats data-cpu="{'' if cpu_pct is None else cpu_pct}"
 data-ram="{'' if stats['ram_pct'] is None else stats['ram_pct']}">
 <div class="hero-grid">
  <div class="hero-id"><div class="mark">{icon('server')}</div><div>
   <div class="hero-domain">{e(state.get('domain') or 'this server')}</div>
   <div class="hero-sub"><span class="livedot"></span> Live ·
   {e(manage.server_ipv4() or 'IPv4 unknown')} ·
   {e(os_release.get('PRETTY_NAME', 'unknown OS'))}<br>
   up {e(manage._human_uptime())} · {e(datetime.datetime.now().strftime('%a %d %b %Y · %H:%M'))}</div>
  </div></div>
  <div class="hero-stats">
   <div class="hero-stat"><a href="/online"><b>{online}</b>
    <span>Online now</span></a></div>
   <div class="hero-stat"><b>{green}<small style="opacity:.75">/{len(states)}</small></b>
    <span>Services up</span></div>
   <div class="hero-stat"><b>{e(cert_text)}</b><span>Certificate</span></div>
  </div>
 </div>
</div>"""
    cards = f"""
<div class="grid cols3 section">
 <div class="card rescard"><div class="res-top">{cpu_ring}
  <div class="res-meta"><div class="label">Processor</div>
  <div class="big">{e(manage._cpu_model())} ×{os.cpu_count() or 1}</div>
  <div class="muted" id="live-load">load {e(load)}</div></div></div>
  <canvas class="spark" id="spark-cpu" aria-hidden="true"></canvas></div>
 <div class="card rescard"><div class="res-top">
  {_ring('ram', 'ram', stats['ram_pct'], 'RAM')}
  <div class="res-meta"><div class="label">Memory</div>
  <div class="big" id="live-ram">{e(manage._compact_bytes(ram_used))} / {e(manage._compact_bytes(ram_total))}</div>
  <div class="muted">live, every 2.5 seconds</div></div></div>
  <canvas class="spark" id="spark-ram" aria-hidden="true"></canvas></div>
 <div class="card rescard"><div class="res-top">
  {_ring('disk', 'disk', stats['disk_pct'], 'Disk')}
  <div class="res-meta"><div class="label">Storage</div>
  <div class="big" id="live-disk">{e(manage._compact_bytes(stats['disk_used']))} / {e(manage._compact_bytes(stats['disk_total']))}</div>
  <div class="muted" id="live-disk-free">{e(manage.format_bytes(stats['disk_free']))} free</div>
  </div></div>
  {bar_html((stats['disk_pct'] or 0) / 100, 'Disk usage')}</div>
</div>
<div class="split section">
 <div class="card"><div class="cardhead"><div><h2>Network</h2>
  <div class="muted">Real interface traffic, right now.</div></div>
  <div class="legend"><span><i style="background:#22d3ee"></i>down</span>
  <span><i style="background:#c4b5fd"></i>up</span></div></div>
  <div class="net-rates">
   <div><small>↓ Download</small><b class="down" id="live-rx">—</b></div>
   <div><small>↑ Upload</small><b class="up" id="live-tx">—</b></div>
  </div>
  <canvas class="netchart" id="net-chart" aria-hidden="true"></canvas></div>
 <div class="grid">
  <div class="card"><div class="label">Traffic</div>{traffic_html}</div>
  <div class="card"><div class="label">Online now</div>
   <div class="stat">{online}</div><p class="muted">SSH/OpenVPN sessions,
   recent Xray users and Hysteria devices.</p>
   <a class="btn" href="/online">{icon('online')}Check login</a></div>
 </div>
</div>"""
    services = "".join(
        f'<div class="service"><span class="dot {e(value or "")}"></span>'
        f'{e(label)}</div>' for label, value in states.items())
    # Quick tiles: only real destinations (the protocol list below,
    # Speedtest, System & Tools, Online now) -- no placeholder buttons.
    quick = "".join(
        f'<a href="{e(href)}" style="--ac:{first};--ac2:{second}">'
        f'<span class="tile">{icon(name)}</span>{e(label)}</a>'
        for href, name, label, first, second in (
            ("#protocols", "server", "Protocols", "#0891b2", "#6366f1"),
            ("/speedtest", "speedtest", "Speedtest", "#7c3aed", "#db2777"),
            ("/system", "system", "System & Tools", "#059669", "#0891b2"),
            ("/online", "online", "Online now", "#d97706", "#dc2626")))
    proto_rows = []
    for proto, (label, kind, note, _glyph) in PROTOCOLS.items():
        first, second = _PROTO_COLOURS[proto]
        shared = (' · shared SSH accounts'
                  if proto in ('dnstt', 'openvpn') else '')
        proto_rows.append(f"""<a class="rowitem" href="/protocols/{e(proto)}"
 style="--ac:{first};--ac2:{second}">
<span class="tile">{icon(proto)}</span>
<span><b>{e(label)}</b><small>{e(note)}{e(shared)}</small></span>
<span class="end"><b>{counts[kind]}</b><small>account(s)</small></span></a>""")
    body = hero + f'<div class="quick">{quick}</div>' + cards + f"""
{_speedtest_strip()}
<div class="card section"><div class="cardhead"><div><h2>Services</h2>
<div class="muted">Green means running and its key ports listening — not
just a systemd word.</div></div><span class="pill {'good' if green == len(states) else 'dim'}">
{green}/{len(states)} healthy</span></div>
<div class="services">{services}</div></div>
<div class="cardhead section" id="protocols"><div><h2>Protocols</h2>
<div class="muted">DNSTT and OpenVPN share the SSH accounts.</div></div></div>
<div class="card listcard">{''.join(proto_rows)}</div>
<div class="grid cols2 section">
 <div class="card"><div class="label">Server</div>{kv_rows([
    ('Domain', state.get('domain')), ('IPv4', manage.server_ipv4() or 'unknown'),
    ('OS', os_release.get('PRETTY_NAME', 'unknown')),
    ('Kernel', os.uname().release), ('Uptime', manage._human_uptime()),
    ('Time', datetime.datetime.now().strftime('%a %d %b %Y · %H:%M'))])}</div>
 <div class="card"><div class="label">Certificate</div>
  <div class="stat">{e(cert_text)}</div>
  <p class="muted">{'TLS certificate expiry could not be read.' if cert is None else 'left on the TLS certificate this panel and the tunnels share.'}</p>
  <div class="actions"><a class="btn" href="/system">{icon('system')}System status</a>
  <a class="btn" href="/auto-reboot">{icon('reboot')}Auto Reboot</a></div></div>
</div>"""
    greeting = ("Server is running well."
                if states and green == len(states)
                else "Server needs attention.")
    return page(session, "Dashboard", body, "dashboard", state,
                lede=f"{state.get('domain', '')} · everything the terminal "
                     "menu can do, in the browser.", heading=greeting)


def protocol_page(session, state, proto, query=""):
    label, kind, note, _glyph = PROTOCOLS[proto]
    all_accounts = accounts_of(state, proto)
    wanted = (query or "").strip().lower()
    shown = [a for a in all_accounts
             if not wanted or wanted in a["name"].lower()
             or wanted in manage._status_text(a).lower()]
    limit_name = LIMIT_LABEL.get(proto, "IP limit")
    password_field = ""
    if proto in PASSWORD_PROTOS:
        password_field = field(
            "Password of your choice", "password", kind="password",
            required=True,
            hint="Shown once on the new account card."
                 + (" No colon." if kind == "ssh" else ""),
            attrs='autocomplete="new-password"')
    else:
        password_field = ('<div class="field"><span>UUID</span>'
                          '<div class="muted">Generated securely by '
                          'manage.py.</div></div>')
    create = f"""<div class="card"><h2>Create account</h2>
<p class="muted">Chosen username{'' if proto not in PASSWORD_PROTOS else ' and password'}; 0 quota or limit means unlimited.</p>
<form method="post" action="/protocols/{e(proto)}/create">{csrf_field(session)}
<div class="formgrid">
{field('Username', 'name', required=True, hint='Lowercase letters, digits, - or _ (2–31 chars)', attrs='autocomplete="off" spellcheck="false"')}
{password_field}
{field('Days', 'days', '30', 'number', required=True, attrs='min="1" max="3650" step="1"')}
{field('Quota (GB)', 'quota', '0', 'number', '0 = unlimited', attrs='min="0" max="100000" step="any"')}
{field(limit_name, 'limit', '0', 'number', '0 = unlimited', attrs='min="0" max="1000" step="1"')}
</div><button class="btn primary">Create {e(label)} account</button></form></div>"""
    trial = f"""<div class="card"><h2>Trial account</h2>
<p class="muted">Automatic trial name{'' if proto not in PASSWORD_PROTOS else ' and password'}, shown on the card.</p>
<form method="post" action="/protocols/{e(proto)}/trial">{csrf_field(session)}
<div class="formgrid">
{field('Days', 'days', '1', 'number', required=True, attrs='min="1" max="3650" step="1"')}
{field('Quota (GB)', 'quota', '0', 'number', '0 = unlimited', attrs='min="0" max="100000" step="any"')}
{field(limit_name, 'limit', '0', 'number', '0 = unlimited', attrs='min="0" max="1000" step="1"')}
</div><button class="btn">Create trial</button></form>
<hr style="border:0;border-top:1px solid rgba(148,170,220,.12);margin:18px 0">
<div class="actions">
<a class="btn" href="/online?proto={e(proto)}">Check login</a>
<form method="post" action="/protocols/{e(proto)}/refresh">{csrf_field(session)}
<button class="btn">Refresh usage</button></form>
<a class="btn" href="/expired">Expired</a></div></div>"""
    extra = ""
    if proto == "ssh":
        extra = f"""<div class="card section"><div class="cardhead"><div>
<h2>{e(manage._db_t("Dropbear version"))}</h2><div class="muted">{e(manage.dropbear_choice())}</div></div>
<a class="btn" href="/dropbear">{e(manage._db_t("Dropbear version"))}</a></div></div>"""
    if proto == "dnstt":
        info = state.get("dnstt", {})
        extra = f"""<div class="flash {'ok' if info.get('enabled') else 'warn'}">
{'DNSTT is enabled for ' + e(info.get('domain')) + '.' if info.get('enabled') else 'DNSTT is not enabled yet. SSH accounts can be prepared now, but the DNS tunnel needs setup and its A/NS records.'}
 <a href="/dnstt">DNSTT status &amp; setup</a></div>"""
    if proto == "openvpn":
        url = manage.download_url(state)
        links = (copy_block("OpenVPN UDP profile", url + "client-udp.ovpn",
                            "ovpn-udp", url + "client-udp.ovpn")
                 + copy_block("OpenVPN TCP profile", url + "client-tcp.ovpn",
                              "ovpn-tcp", url + "client-tcp.ovpn")
                 + copy_block("OpenVPN 443 profile", url + "client-443.ovpn",
                              "ovpn-443", url + "client-443.ovpn")
                 + copy_block("OpenVPN 443 payload (TLS ON, SNI "
                              + state["domain"] + " or your bug host)",
                              manage.openvpn_payload(state["domain"], 443),
                              "ovpn-443-payload")
                 + copy_block("OpenVPN 80 profile", url + "client-80.ovpn",
                              "ovpn-80", url + "client-80.ovpn")
                 + copy_block("OpenVPN 80 payload (TLS OFF / plain)",
                              manage.openvpn_payload(state["domain"], 80),
                              "ovpn-80-payload")
                 if url else '<p class="muted">No download token yet.</p>')
        extra = f"""<div class="card section"><div class="cardhead"><div>
<h2>Client files</h2><div class="muted">Shared profiles; each customer
signs in with their own SSH username and password.</div></div>
<form method="post" action="/protocols/openvpn/files">{csrf_field(session)}
<button class="btn">Repair files</button></form></div>{links}</div>"""
    rows = []
    for acct in shown:
        rows.append(f"""<tr data-search="{e(acct['name'] + ' ' + manage._status_text(acct))}">
<td><a class="name" href="{e(account_url(proto, acct['name']))}">{e(acct['name'])}</a>
<div class="sub">{e(limit_name)}: {e(acct.get('ip_limit') or 'unlimited')}</div></td>
<td>{quota_html(acct, compact=True)}</td>
<td>{e(acct.get('expiry'))}<div class="sub">{e(manage._expiry_text(acct).split('  ', 1)[-1])}</div></td>
<td>{status_pill(acct)}</td>
<td><a class="btn" href="{e(account_url(proto, acct['name']))}">Open</a></td></tr>""")
    table = (f"""<div class="tablewrap"><table><thead><tr><th>Account</th>
<th>Quota</th><th>Expires</th><th>Status</th><th></th></tr></thead>
<tbody>{''.join(rows)}</tbody></table></div>""" if rows else
             '<div class="card empty">No accounts match.</div>')
    body = f"""{extra}<div class="grid cols2">{create}{trial}</div>
<div class="cardhead section"><div><h2>{e(label)} accounts · {len(all_accounts)}</h2>
<div class="muted">{'Shared SSH accounts, shown through the ' + e(label) + ' card.' if proto in ('dnstt', 'openvpn') else e(note)}</div></div>
<form class="search" method="get" action="/protocols/{e(proto)}">
<input name="q" value="{e(query)}" placeholder="Search accounts" data-live-search
 aria-label="Search accounts"><button class="btn">Search</button></form></div>
{table}"""
    return page(session, label, body, proto, state, eyebrow="Protocol",
                lede=note)


def _detail_pairs_and_links(state, proto, acct, once_password):
    domain = state.get("domain", "")
    pairs = [("Username", acct["name"])]
    links, notes = [], []
    if proto in ("ssh", "openvpn", "dnstt"):
        pairs.append(("Password", once_password
                      or "not stored — shown once at creation"))
    if proto == "dnstt":
        info = state.get("dnstt", {})
        pairs += [("Nameserver", info.get("domain") or "not set up yet"),
                  ("Public key", manage._dnstt_pubkey() or "not set up yet"),
                  ("Transport", "DNSTT · DNS TXT · UDP 53"),
                  ("DNS resolver", "carrier DNS, or a public resolver"),
                  ("Upstream", "OpenSSH 127.0.0.1:2223"),
                  ("Account", "SSH — same login works on SSH/OpenVPN")]
        if info.get("domain"):
            links = [("Nameserver (for the app)", info["domain"], None),
                     ("Public key", manage._dnstt_pubkey() or "", None)]
        notes.append("Put the nameserver in the app, not the tns. record name.")
        if not info.get("enabled"):
            notes.append("DNSTT is not enabled on this server yet; use "
                         "DNSTT setup. The SSH account itself already works.")
    elif proto in ("ssh", "openvpn"):
        pairs += [("Domain", domain),
                  ("IPv4", manage.server_ipv4() or "—"),
                  ("OpenSSH", "22 / 2222 / 2223"),
                  ("Dropbear", "109 / 143"),
                  ("SSH-SSL", "445 / 777 (stunnel)"),
                  ("SSH-WS TLS", "443 / 8443 / 2096 / 2087"),
                  ("SSH-WS plain", "80 / 8080 / 8880"),
                  ("WS path", "/ssh-ws (real WebSocket framing)"),
                  ("Any payload", "YES — any method/path/Host; 101 or no-response, both work"),
                  ("Host / SNI", f"{domain} (or any value, payload mode)"),
                  ("OpenVPN", "TCP + UDP 1194 · WS /ovpn-ws · any-payload 443/80"),
                  ("UDP gateway", "127.0.0.1:7100 / 7200 / 7300 (in tunnel)"),
                  ("SOCKS5", "1080 (same username/password)")]
        links = [("SSH-WS 443 payload (TLS ON, SNI " + domain
                  + " or your bug host)",
                  manage.ssh_ws_payload(domain), None),
                 ("SSH-WS 80 payload (TLS OFF / plain)",
                  manage.ssh_ws_payload(domain), None),
                 ("SSH any-payload (443 TLS / 80 plain)",
                  manage.ssh_any_payload(domain), None)]
        url = manage.download_url(state)
        if url:
            links += [("OpenVPN client files", url, url),
                     ("OpenVPN UDP profile", url + "client-udp.ovpn",
                      url + "client-udp.ovpn"),
                     ("OpenVPN TCP profile", url + "client-tcp.ovpn",
                      url + "client-tcp.ovpn"),
                     ("OpenVPN 443 profile", url + "client-443.ovpn",
                      url + "client-443.ovpn"),
                     ("OpenVPN 443 payload (TLS ON, SNI " + domain
                      + " or your bug host)",
                      manage.openvpn_payload(domain, 443), None),
                     ("OpenVPN 80 profile", url + "client-80.ovpn",
                      url + "client-80.ovpn"),
                     ("OpenVPN 80 payload (TLS OFF / plain)",
                      manage.openvpn_payload(domain, 80), None)]
        notes += [
                  "Reserved first paths: /vmess /vless /trojan /ss /ssh-ws /ovpn-ws. On 80/443, a first line exactly PRI * HTTP/2.0 goes to gRPC, not SSH.",
                  "Quota counts SSH traffic only; OpenVPN/SOCKS5 excluded.",
                  ]
    elif proto == "hysteria":
        pairs += [("Password", acct["secret"]),
                  ("Auth (apps)", f"{acct['name']}:{acct['secret']}"),
                  ("Domain", domain), ("IPv4", manage.server_ipv4() or "—"),
                  ("UDP 53", "DNS port, through the multiplexer"),
                  ("UDP 443", "direct"), ("Hopping", "443,20000-30000"),
                  ("SNI", f"{domain} (default; any value accepted)"),
                  ("Allow insecure", "ON (insecure=1)")]
        links = [(label, link, None)
                 for label, link in manage.links_for(state, acct)]
        notes += ["Apps with one Authentication Password field need "
                  "username:password, not the password alone.",
                  "Insecure means no certificate verification, so a man in "
                  "the middle could impersonate this server.",
                  "The limit counts devices, not IPs. Account changes "
                  "restart Hysteria briefly."]
    else:
        spec = manage.PROTOCOLS[proto]
        pairs += [("Domain", domain),
                  ("UUID" if proto in ("vmess", "vless") else "Password",
                   acct["secret"])]
        if proto == "vmess":
            pairs.append(("AlterId", "0"))
        if proto == "shadowsocks":
            pairs += [("Method", manage.SS_METHOD),
                      ("Direct", "8388 TCP + UDP")]
        pairs += [("Network", "WebSocket"
                   + (" + gRPC" if spec["grpc_service"] else "")),
                  ("WS path", spec["path"])]
        if spec["grpc_service"]:
            pairs.append(("gRPC", f"443 TLS / 80 / 2053 TLS · service {spec['grpc_service']}"))
        pairs += [("TLS ports", "443 / 8443 / 2096 / 2087"),
                  ("Plain ports", "80 / 8080 / 8880"),
                  ("Host / SNI", domain)]
        links = [(label, link, None)
                 for label, link in manage.links_for(state, acct)]
        notes.append("WS links also answer on the other TLS/plain ports "
                     "above — change only the port.")
        if spec["grpc_service"]:
            notes.append("gRPC links are port-specific (443/80/2053); port 80 has no TLS.")
        if proto == "shadowsocks":
            notes.append("WS links need a client that speaks Shadowsocks "
                         "over WebSocket; 8388 works everywhere.")
    return pairs, links, notes


def account_page(session, state, proto, acct):
    label, kind, _note, _glyph = PROTOCOLS[proto]
    name = acct["name"]
    # Shown once means once: popped from the in-memory session here, never
    # written to state, a cookie or a log.
    once = session.get("once", {}).pop(f"{proto}/{name}", None)
    once_password = once.get("password") if once else None
    pairs, links, notes = _detail_pairs_and_links(state, proto, acct,
                                                  once_password)
    limit_name = LIMIT_LABEL.get(proto, "IP limit")
    pairs += [(limit_name, acct.get("ip_limit") or "unlimited"),
              ("Expires", manage._expiry_text(acct)),
              ("Status", manage._status_text(acct))]
    created = ""
    if once:
        created = f"""<div class="card once" style="margin-bottom:16px">
<h2>{'Trial account' if once.get('trial') else 'Account'} created</h2>
<p class="muted">{'Copy the password now — SSH passwords are not stored and this is the only time the panel shows it.' if kind == 'ssh' else 'The full card and copyable links are below.'}</p>
{copy_block('Username', name, 'once-user')}
{copy_block('Password', once_password, 'once-password') if once_password else ''}
</div>"""
    copy_html = "".join(copy_block(text, value, f"link-{i}", href)
                        for i, (text, value, href) in enumerate(links) if value)
    base = account_url(proto, name)
    if acct.get("disabled"):
        lock_actions = f"""
<form method="post" action="{e(base)}/unlock">{csrf_field(session)}
<button class="btn primary">Unlock</button></form>
<form method="post" action="{e(base)}/unlock-reset">{csrf_field(session)}
<button class="btn">Unlock + reset usage</button></form>"""
    else:
        lock_actions = f"""
<form method="post" action="{e(base)}/lock" data-confirm="Lock this account? Live sessions drop now.">
{csrf_field(session)}<button class="btn">Lock</button></form>"""
    kick_note = ("Xray has no per-user kick, so this restarts Xray and drops "
                 "every Xray connection briefly."
                 if kind in manage.PROTOCOLS else
                 "Drops this account's live connections where the daemon "
                 "allows it.")
    body = f"""{created}<div class="split">
<div>
 <div class="card"><div class="cardhead"><div><div class="label">{e(label)} account</div>
 <h2>{e(name)}</h2></div>{status_pill(acct)}</div>
 {quota_html(acct)}<div style="margin-top:14px">{kv_rows(pairs)}</div>
 {''.join(f'<p class="muted">{e(n)}</p>' for n in notes)}</div>
 {f'<div class="card section"><h2>Copy links &amp; files</h2>{copy_html}</div>' if copy_html else ''}
</div>
<div class="grid">
 <div class="card"><h2>Usage &amp; sessions</h2>
 <p class="muted">Refresh samples the same locked accounting the timers
 use, so nothing counts twice.</p><div class="actions">
 <form method="post" action="{e(base)}/refresh">{csrf_field(session)}
 <button class="btn primary">Refresh usage</button></form>
 <a class="btn" href="{e(base)}/login">Check login</a></div></div>
 <div class="card"><h2>Renew</h2>
 <p class="muted">Renewing early keeps days already paid for.</p>
 <form method="post" action="{e(base)}/renew">{csrf_field(session)}
 {field('Add days', 'days', '30', 'number', required=True, attrs='min="1" max="3650" step="1"')}
 <label class="check"><input type="checkbox" name="reset_usage" value="1">
 Reset usage too</label><button class="btn primary">Renew</button></form></div>
 <div class="card"><h2>Quota &amp; limit</h2>
 <p class="muted">0 means unlimited. Raising a quota above usage brings a
 quota-disabled account back by itself.</p>
 <form method="post" action="{e(base)}/limits">{csrf_field(session)}
 {field('Quota (GB)', 'quota', manage._gb_total(acct.get('quota_bytes', 0)), 'number', attrs='min="0" max="100000" step="any"')}
 {field(limit_name, 'limit', acct.get('ip_limit', 0), 'number', attrs='min="0" max="1000" step="1"')}
 <button class="btn primary">Save limits</button></form></div>
 <div class="card"><h2>Account control</h2><p class="muted">{e(kick_note)}</p>
 <div class="actions">{lock_actions}
 <form method="post" action="{e(base)}/kick" data-confirm="Kick live connections now?">
 {csrf_field(session)}<button class="btn">Kick</button></form>
 <a class="btn danger" href="{e(base)}/delete">Delete</a></div></div>
 <a class="btn ghost" href="/protocols/{e(proto)}">← All {e(label)} accounts</a>
</div></div>"""
    return page(session, name, body, proto, state, eyebrow=label)


def account_login_page(session, state, proto, acct):
    label, kind, _n, _g = PROTOCOLS[proto]
    info = manage.account_login(
        state, "dnstt" if proto == "dnstt" else kind, acct)
    name = acct["name"]
    if info["online"] is None:
        headline = '<span class="pill info">UNKNOWN</span>'
    elif info["online"]:
        headline = '<span class="pill good">ONLINE</span>'
    else:
        headline = '<span class="pill dim">OFFLINE</span>'
    rows = []
    if info["ips"]:
        rows.append(f"<p><strong>{len(info['ips'])} IP(s), "
                    f"{len(info['networks'])} network(s)</strong> "
                    "with open connections</p>")
        for net, addrs in info["networks"].items():
            rows.append(f'<div class="service"><span><strong>{e(net)}'
                        f"</strong><br><code>{e(', '.join(addrs))}</code>"
                        "</span></div>")
    if info["sessions"]:
        routes = ", ".join(info["routes"])
        rows.append(f"<p><strong>{info['sessions']} SSH session(s)</strong>"
                    + (f" ({e(routes)})" if routes else "") + "</p>")
    for c in info["openvpn"]:
        rows.append(f"<p><strong>OpenVPN {e(str(c.get('proto','')).upper())}"
                    f"</strong> — <code>{e(c.get('real',''))}</code></p>")
    if info["devices"] is not None:
        rows.append(f"<p><strong>{info['devices']} device(s)</strong></p>")
    if not info["online"] and info["online"] is not None:
        rows.append('<p class="muted">No live login right now.</p>')
    if info["last_activity"]:
        rows.append(f"<p class=\"muted\">Last activity "
                    f"{e(info['last_activity'])}</p>")
    if info["note"]:
        rows.append(f"<p class=\"muted\">{e(info['note'])}.</p>")
    base = account_url(proto, name)
    body = f"""<div class="card" style="max-width:760px">
<div class="cardhead"><div><div class="label">{e(label)} · check login</div>
<h2>{e(name)}</h2></div>{headline}</div>
{''.join(rows)}
<div class="actions"><a class="btn primary" href="{e(base)}/login">Refresh</a>
<a class="btn" href="{e(base)}">← Back to account</a></div></div>"""
    return page(session, f"Check login · {name}", body, proto, state,
                eyebrow=label)


def delete_page(session, state, proto, acct):
    label, kind, _n, _g = PROTOCOLS[proto]
    shared = ("<p>This is an SSH account — SSH, DNSTT and OpenVPN all lose "
              "it.</p>" if kind == "ssh" else "")
    body = f"""<div class="card" style="max-width:620px">
<h2>Delete {e(label)} account {e(acct['name'])}?</h2>{shared}
<p class="muted">Expires {e(acct.get('expiry'))} · {e(manage._quota_compact(acct))}.
This cannot be undone.</p><div class="actions">
<form method="post" action="{e(account_url(proto, acct['name']))}/delete">
{csrf_field(session)}<button class="btn danger">Yes, delete</button></form>
<a class="btn" href="{e(account_url(proto, acct['name']))}">Cancel</a>
</div></div>"""
    return page(session, "Delete account", body, proto, state,
                eyebrow=label)


def online_page(session, state, proto=None):
    kind = ("dnstt" if proto == "dnstt"
            else PROTOCOLS[proto][1] if proto in PROTOCOLS else None)
    _result, text = capture(manage.online, state, kind)
    lines = [line for line in text.splitlines() if line.strip()]
    tabs = "".join(
        f'<a class="btn{" primary" if proto == key else ""}" '
        f'href="/online?proto={e(key)}">{e(spec[0])}</a>'
        for key, spec in PROTOCOLS.items())
    rows = "".join(f'<div class="service"><span class="dot green"></span>'
                   f'<span>{e(line)}</span></div>' for line in lines)
    note = (f'<p class="muted">{e(manage.DNSTT_SHARED_NOTE)}.</p>'
            if proto == "dnstt" else "")
    body = f"""<div class="actions" style="margin-bottom:16px">
<a class="btn{' primary' if not proto else ''}" href="/online">All</a>{tabs}</div>
<div class="card"><div class="cardhead"><div><h2>Connected now</h2>
<div class="muted">Xray IPs come from its stats/access log; Hysteria reports
devices, not IPs.</div></div><a class="btn" href="/online{'?proto=' + e(proto) if proto else ''}">Refresh</a></div>
{note}<div class="grid">{rows or '<div class="empty">Nobody online.</div>'}</div></div>"""
    return page(session, "Online now", body, "online", state)


def expired_page(session, state):
    today = datetime.date.today()
    pools = ([("ssh", a) for a in state["ssh"]]
             + [(a["protocol"], a) for a in state["xray"]]
             + [("hysteria", a) for a in state.get("hysteria", [])])
    rows = []
    for proto, acct in pools:
        try:
            days = (datetime.date.fromisoformat(acct["expiry"]) - today).days
        except (KeyError, ValueError):
            continue
        if days > 3:
            continue
        rows.append(f"""<tr><td><span class="pill {'bad' if days < 0 else 'dim'}">
{'EXPIRED' if days < 0 else 'SOON'}</span></td>
<td>{e(PROTOCOLS[proto][0])}</td>
<td><a class="name" href="{e(account_url(proto, acct['name']))}">{e(acct['name'])}</a></td>
<td>{e(acct['expiry'])}<div class="sub">{e(manage._expiry_text(acct).split('  ', 1)[-1])}</div></td>
<td>{quota_html(acct, compact=True)}</td></tr>""")
    table = (f"""<div class="tablewrap"><table><thead><tr><th></th>
<th>Protocol</th><th>Account</th><th>Expires</th><th>Quota</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table></div>""" if rows else
             '<div class="card empty">Nothing expired, nothing expiring '
             'within 3 days.</div>')
    body = f"""{table}<div class="card section"><h2>Remove expired accounts</h2>
<p class="muted">The same prune the timer runs: expired only, never accounts
merely expiring soon.</p>
<form method="post" action="/expired/prune"
 data-confirm="Remove every expired account now?">{csrf_field(session)}
<button class="btn danger">Prune expired</button></form></div>"""
    return page(session, "Expired & expiring", body, "expired", state)


def banner_page(session, state):
    enabled, text = manage.read_banner()
    body = f"""<div class="split"><div class="card">
<div class="cardhead"><div><h2>SSH banner message</h2>
<div class="muted">Shown by SSH apps when a user connects. HTML is the point:
&lt;br&gt;, &lt;font color&gt;, &lt;b&gt; and &lt;i&gt; — manage.py refuses
scripts, images and event handlers.</div></div>
<span class="pill {'good' if enabled else 'dim'}">{'ENABLED' if enabled else 'DISABLED'}</span></div>
<form method="post" action="/banner/set">{csrf_field(session)}
<label class="field"><span>Banner HTML (4096 bytes max)</span>
<textarea name="text" spellcheck="false">{e(text)}</textarea></label>
<button class="btn primary">Save banner</button></form></div>
<div class="grid"><div class="card"><h2>Plain preview</h2>
<p class="muted">Colours show in tunnel apps; OpenSSH gets this text.</p>
<pre>{e(manage.banner_plain(text).rstrip())}</pre></div>
<div class="card"><h2>Banner control</h2><div class="actions">
<form method="post" action="/banner/reset"
 data-confirm="Reset to the vps-autoscript default banner?">{csrf_field(session)}
<button class="btn">Reset to default</button></form>
<form method="post" action="/banner/{'disable' if enabled else 'enable'}">
{csrf_field(session)}<button class="btn">{'Disable' if enabled else 'Enable'}</button>
</form></div><p class="muted">Disabling keeps the text; enabling restores it.</p>
</div></div></div>"""
    return page(session, "Banner", body, "banner", state)



def dropbear_page(session, state, group=None):
    status = manage.dropbear_status()
    groups = dict(manage.dropbear_groups())
    heading = {"older": "Older versions",
               "newer": "Newer versions"}.get(group)
    def _option(value, label):
        return ('<label class="check"><input type="radio" name="choice" '
                f'value="{e(value)}" required'
                f'{" checked" if status["choice"] == value else ""}> '
                f'{e(label)}'
                f'{" · ● current" if status["choice"] == value else ""}'
                '</label>')
    def _version_option(version):
        return _option(
            version,
            f"{version} · {manage._db_t('default')}"
            if version == manage.DROPBEAR_DEFAULT_CHOICE else version)
    if heading:
        options = f"<h3>{e(manage._db_t(heading))}</h3>" + "".join(
            _version_option(v) for v in groups[heading])
        nav = (f'<p><a class="btn" href="/dropbear">'
               f'{e(manage._db_t("Back"))}</a></p>')
    else:
        options = (
            _option("latest", manage._db_t("Latest (system)"))
            + _version_option(manage.DROPBEAR_DEFAULT_CHOICE))
        nav = (
            '<div class="actions">'
            f'<a class="btn" href="/dropbear/older">'
            f'{e(manage._db_t("Older versions"))} ›</a>'
            f'<a class="btn" href="/dropbear/newer">'
            f'{e(manage._db_t("Newer versions"))} ›</a></div>'
            '<p><a class="btn" href="/protocols/ssh">SSH</a></p>')
    body = f"""<div class="card"><h2>{e(manage._db_t("Dropbear version"))}</h2>
<p class="muted">{e(manage._db_t(
    "Current: {p0} (running {p1}; system package {p2})",
    p0=status["choice"], p1=status["running"] or "?",
    p2=status["system"] or "?"))}</p>
{('<div class="flash warn">' + e(manage._db_t(
    "Dropbear fallback: {p0} failed, {p1} is running instead",
    p0=status["fallback_from"], p1=status["choice"])) + "</div>")
  if status.get("fallback_from") else ""}
<div class="flash warn">{e(manage._db_t(manage.DROPBEAR_OLD_WARNING))}</div>
<form method="post" action="/dropbear">{csrf_field(session)}
{options}
{field(manage._db_t("Type RUN to switch"), "confirm", required=True,
       hint="RUN", attrs='autocomplete="off" spellcheck="false"')}
<button class="btn primary">{e(manage._db_t("Switch Dropbear"))}</button>
</form>
<p class="muted">{e(manage._db_t(
    "Building an old version can take a minute; the switch runs in "
    "the background and reverts by itself if anything fails. Host "
    "keys are kept."))}</p>
{nav}</div>"""
    return page(session, manage._db_t("Dropbear version"), body,
                "ssh", state)


def dnstt_page(session, state):
    info = state.get("dnstt", {})
    enabled = bool(info.get("enabled"))
    domain = info.get("domain") or f"t.{state['domain']}"
    tns = info.get("tns") or f"tns.{state['domain']}"
    ip = manage._mux_ipv4()
    if not ip or ip == "0.0.0.0":
        ip = manage.server_ipv4() or "this server IPv4"
    _result, status = capture(manage.dnstt, state, "status")
    mtu = manage.dnstt_mtu(state)
    mtu_options = "".join(
        f'<label class="check"><input type="radio" name="mtu" '
        f'value="{value}" required'
        f'{" checked" if value == mtu else ""}> {e(label)}'
        f'{" · ● current" if value == mtu else ""}</label>'
        for value, label in manage.DNSTT_MTU_OPTIONS)
    controls = ""
    if enabled:
        controls = f"""<form method="post" action="/dnstt/restart">{csrf_field(session)}
<button class="btn">Restart DNSTT + UDP53</button></form>
<form method="post" action="/dnstt/disable"
 data-confirm="Disable DNSTT? Hysteria on UDP 53 keeps working and the key is kept.">
{csrf_field(session)}<button class="btn danger">Disable</button></form>"""
    body = f"""<div class="split"><div class="grid">
<div class="card"><div class="cardhead"><div><h2>DNSTT status</h2>
<div class="muted">DNS TXT tunnel behind the UDP 53 multiplexer, upstream
OpenSSH 127.0.0.1:2223.</div></div>
<span class="pill {'good' if enabled else 'dim'}">{'ENABLED' if enabled else 'NOT ENABLED'}</span></div>
{kv_rows([('Nameserver (for the app)', domain),
          ('Nameserver name', tns),
          ('Public key', manage._dnstt_pubkey() or 'not set up yet'),
          ('DNSTT MTU', str(mtu)),
          ('Accounts', 'ordinary SSH accounts')])}
{copy_block('Nameserver', domain, 'dnstt-ns')}
{copy_block('Public key', manage._dnstt_pubkey(), 'dnstt-key') if manage._dnstt_pubkey() else ''}
<div class="actions" style="margin-top:15px">{controls}
<a class="btn" href="/protocols/dnstt">DNSTT accounts</a></div></div>
<div class="card"><h2>manage.py status</h2><pre>{e(status.strip())}</pre></div>
</div><div class="grid">
<div class="card"><h2>{'Reconfigure' if enabled else 'Setup'} DNSTT</h2>
<p class="muted">An existing key is kept, so the public key clients hold does
not change.</p>
<form method="post" action="/dnstt/setup">{csrf_field(session)}
{field('Delegated domain', 'ns', domain, required=True, attrs='spellcheck="false"')}
{field('Nameserver name', 'tns', tns, required=True, attrs='spellcheck="false"')}
<button class="btn primary">{'Reconfigure' if enabled else 'Setup DNSTT'}</button>
</form></div>
<div class="card"><h2>DNSTT MTU</h2>
<p class="muted">{e(manage.DNSTT_MTU_NOTE)}</p>
<form method="post" action="/dnstt/mtu">{csrf_field(session)}
{mtu_options}
<button class="btn primary">Save MTU</button>
</form></div>
<div class="card"><h2>DNS records to add</h2>
{copy_block('A record', f'A  {tns}  ->  {ip}', 'dnstt-a')}
{copy_block('NS record', f'NS  {domain}  ->  {tns}', 'dnstt-nsrec')}
<p class="muted">Grey-cloud / DNS-only if your provider has a proxy toggle.
No AAAA for either name, and nothing else under {e(domain)}. It answers
nothing until these records exist and have propagated.</p></div>
</div></div>"""
    return page(session, "DNSTT setup", body, "dnstt-setup", state)


def _system_tool_url(tool_id):
    return "/speedtest" if tool_id == "speedtest" else f"/system/tools/{tool_id}"


def _system_group_url(group):
    return f"/system/groups/{manage.system_tool_group(group)[1]}"


def _system_nav_html(back):
    return (f'<div class="systemnav"><a class="btn" href="{e(back)}">'
            f'⬅ Back</a><a class="btn" href="/">⚡ Main menu</a></div>')


def system_page(session, state):
    """Four group cards, not 19: manage.SYSTEM_TOOL_GROUPS."""
    parts = []
    job = manage.latest_system_job()
    if job:
        parts.append(
            f'<div class="card"><div class="cardhead"><div>'
            f'<h2>{e(job["label"])}</h2><div class="muted">Latest system '
            f'job: <b>{e(job["state"])}</b>. Its record and log survive a '
            f'panel restart.</div></div>'
            f'<a class="btn" href="/system/jobs/{e(job["id"])}">'
            f'Job status / result</a></div></div>')
    cards = []
    for index, (_gid, label, icon, first, last) in enumerate(
            manage.SYSTEM_TOOL_GROUPS, 1):
        names = " · ".join(name for _n, _t, name, _h, _k
                           in manage.system_group_tools(index))
        cards.append(
            f'<a class="card proto" href="{e(_system_group_url(index))}">'
            f'<div class="label">Group {index}/4 · {first}–{last}</div>'
            f'<h2>{e(icon)} {index}. {e(label)}</h2><p>{e(names)}</p></a>')
    parts.append('<div class="grid cols2 section">' + "".join(cards)
                 + "</div>")
    return page(session, "System & Tools", "".join(parts), "system", state,
                lede="The terminal menu's 19 options in four groups, "
                     "running the same manage.py backends.")


def system_group_page(session, state, group):
    index, _gid, label, icon, first, last = manage.system_tool_group(group)
    cards = []
    for number, tid, name, hint, _kind in manage.system_group_tools(index):
        cards.append(
            f'<a class="card proto" href="{e(_system_tool_url(tid))}">'
            f'<div class="label">{number}</div>'
            f'<h2>{e(manage.SYSTEM_TOOL_ICONS.get(tid, "🛠"))} '
            f'{number}. {e(name)}</h2>'
            f'<p>{e(hint) if hint else "&nbsp;"}</p></a>')
    body = ('<div class="grid cols3">' + "".join(cards) + "</div>"
            f'<div class="systemnav">'
            f'<a class="btn" href="{e(_system_group_url((index - 2) % 4 + 1))}">'
            f'◀ Previous</a>'
            f'<a class="btn" href="{e(_system_group_url(index % 4 + 1))}">'
            f'Next ▶</a></div>'
            + _system_nav_html("/system"))
    return page(session, f"{icon} {label}", body, "system", state,
                lede=f"System & Tools · group {index}/4 · options "
                     f"{first}–{last}.")


def _system_heading(tool_id):
    number, _tid, label, hint, _kind = manage.system_tool(tool_id)
    return (f"{manage.SYSTEM_TOOL_ICONS.get(tool_id, '🛠')} "
            f"{number}. {label}", hint)


def _system_card(session, state, tool_id, body):
    title, hint = _system_heading(tool_id)
    return page(session, title,
                body + _system_nav_html(_system_group_url(
                    manage.system_group_for_tool(tool_id)[0])),
                "system", state, lede=hint)


def _badge(text, kind="dim"):
    return f'<span class="pill {e(kind)}">{e(text)}</span>'


def _service_html(state):
    try:
        d = manage.service_status_data(state)
    except Exception as exc:
        return (f'<div class="card"><h2>Could not read service status</h2>'
                f'<div class="flash warn">{e(exc)}</div></div>')
    c = d["counts"]
    body = ('<div class="card"><div class="actions">'
            + _badge(f"🟢 {c['active']} active", "good")
            + _badge(f"🟡 {c['amber']} partly up", "warn")
            + _badge(f"🔴 {c['red']} down", "bad")
            + (_badge(f"⚪ {c['unknown']} unknown")
               if c["unknown"] else "")
            + f'<span class="muted">of {d["total"]} · green means units '
              f'active and key ports listening; optional or switched-off '
              f'things are not failures.</span></div></div>')
    if d["attention"]:
        rows = "".join(
            f'<div class="service"><span class="dot {e(s["state"])}">'
            f'</span><b>{e(s["label"])}</b> '
            + _badge("partly up" if s["state"] == "amber" else "down",
                     "warn" if s["state"] == "amber" else "bad")
            + "</div>" for s in d["attention"])
        body += (f'<div class="card section"><h2>⚠️ Needs attention</h2>'
                 f'<div class="services">{rows}</div></div>')
    elif d["active"]:
        body += ('<div class="flash ok section">✅ All functional '
                 'services are active.</div>')
    for heading, mine in (("🟢 Active", d["active"]),
                          ("⚪ Unknown", d["unknown"])):
        if mine:
            dots = "".join(
                f'<div class="service"><span class="dot '
                f'{e(s["state"] or "")}"></span>{e(s["label"])}</div>'
                for s in mine)
            body += (f'<div class="card section"><h2>{e(heading)}</h2>'
                     f'<div class="services">{dots}</div></div>')
    return body


def _ports_table_html():
    try:
        rows = manage.ports_data()
    except Exception as exc:
        return (f'<div class="card"><h2>Could not read ports</h2>'
                f'<div class="flash warn">{e(exc)}</div></div>')
    counts = {n: sum(1 for r in rows if r["status"] == n)
              for n in ("up", "attention", "off", "unknown")}
    body = ('<div class="card"><div class="actions">'
            + _badge(f"🟢 {counts['up']} up", "good")
            + _badge(f"🔴 {counts['attention']} need attention", "bad")
            + _badge(f"⚪ {counts['off'] + counts['unknown']} off/unknown")
            + "</div></div>")

    def table(heading, mine):
        if not mine:
            return ""
        cells = ""
        for r in mine:
            kind = {"up": "good", "attention": "bad"}.get(r["status"], "dim")
            icon = {"up": "🟢", "attention": "🔴"}.get(r["status"], "⚪")
            cells += (f'<tr><td>{_badge(icon + " " + r["mark"], kind)}</td>'
                      f'<td><code>{e(r["proto"])}</code></td>'
                      f'<td><code>{e(r["ports"])}</code></td>'
                      f'<td>{e(r["what"])}</td></tr>')
        return (f'<div class="card section"><h2>{e(heading)}</h2>'
                f'<div class="tablewrap"><table><thead><tr><th>Status</th>'
                f'<th>Protocol</th><th>Ports</th><th>Service</th></tr>'
                f'</thead><tbody>{cells}</tbody></table></div></div>')

    body += table("⚠️ Needs attention",
                  [r for r in rows if r["status"] == "attention"])
    for heading, keep in (
            ("🌐 Public", lambda r: "127.0.0.1" not in r["ports"]
             and not r["proto"].startswith("udp")),
            ("🚀 UDP", lambda r: "127.0.0.1" not in r["ports"]
             and r["proto"].startswith("udp")),
            ("🔒 Loopback", lambda r: "127.0.0.1" in r["ports"])):
        body += table(heading,
                      [r for r in rows if r["status"] == "up" and keep(r)])
    body += table("⚪ Off or not checked",
                  [r for r in rows if r["status"] in ("off", "unknown")])
    return body


def _system_info_html(state):
    try:
        d = manage.system_info_data(state)
    except Exception as exc:
        return (f'<div class="card"><h2>Could not read system '
                f'information</h2><div class="flash warn">{e(exc)}</div>'
                f'</div>')
    marker, fb = d["marker"], manage.format_bytes
    ram_used = d["ram_total"] - d["ram_available"]
    server = [("Domain", d["domain"]),
              ("Script", f"{manage.BRAND} {manage.DISPLAY_NAME} "
                         f"{manage.version_badge(marker)}"),
              ("Installed", marker.get("installed_at")),
              ("OS", d["os"]), ("Kernel", d["kernel"]),
              ("Architecture", d["arch"])]
    warn = ("" if marker.get("known") else
            f'<div class="flash warn">{e(marker.get("error") or "")}</div>')
    cards = [
        ("🖥 Server", warn + kv_rows(server)),
        ("⚙️ Resources", kv_rows([
            ("CPU", f"{d['cpu']} ×{d['cpu_count']}"),
            ("RAM", f"{fb(ram_used)} used of {fb(d['ram_total'])} · "
                    f"{fb(d['ram_available'])} available"),
            ("Swap", fb(d["swap_total"]) if d["swap_total"] else None),
            ("Disk /", f"{fb(d['disk_used'])} used of {fb(d['disk_total'])} "
                       f"({fb(d['disk_free'])} free)"),
            ("Uptime", d["uptime"]),
            ("Load", " · ".join(f"{n:.2f}" for n in d["load"]))])),
        ("👥 Accounts", kv_rows([
            ("SSH", d["accounts"]["ssh"]), ("Xray", d["accounts"]["xray"]),
            ("Hysteria2", d["accounts"]["hysteria"]),
            ("Disabled", d["accounts"]["disabled"])])),
        ("🌐 Network",
         (f'<div class="flash error">🔴 TCP missing: '
          f'<code>{e(" ".join(str(p) for p in d["tcp_missing"]))}</code>'
          f'</div>' if d["tcp_missing"] else "")
         + kv_rows([
             ("TCP listening",
              " ".join(str(p) for p in d["tcp_listening"]) or "none"),
             ("UDP listening",
              " ".join(str(p) for p in d["udp_listening"]) or "none"),
             ("Hysteria2", f"{d['hysteria_unit']} · UDP 53 multiplexer "
                           f"{d['udp53_unit']}"),
             ("DNSTT", d["dnstt_unit"]
              + (f" · {d['dnstt_domain']}" if d["dnstt_domain"] else "")),
             ("Port hopping", "redirect present" if d["hopping"]
              else "not checked" if d["hopping"] is None
              else "redirect MISSING"),
             ("Certificate", "unknown" if d["cert_days"] is None
              else f"{d['cert_days']} day(s) left" if d["cert_days"] >= 0
              else "EXPIRED"),
             ("Web panel", d["web_panel"]["url"]),
             ("Panel state",
              f"{d['web_panel']['unit']} · TCP {d['web_panel']['port']} "
              + ("listening" if d["web_panel"]["listening"]
                 else "not listening")
              if d["web_panel"]["configured"]
              else "awaiting first-visit setup")]))]
    return ('<div class="grid cols2">'
            + "".join(f'<div class="card"><h2>{e(t)}</h2>{b}</div>'
                      for t, b in cards) + "</div>")


def _bandwidth_html():
    try:
        d = manage.bandwidth_data()
    except Exception as exc:
        return (f'<div class="card"><h2>Could not read bandwidth</h2>'
                f'<div class="flash warn">{e(exc)}</div></div>')
    fb = manage.format_bytes
    if d["totals"]:
        t = d["totals"]
        body = ('<div class="grid cols2">'
                + "".join(
                    f'<div class="card"><div class="label">{e(label)}</div>'
                    f'<div class="stat">⬇️ {e(fb(t[down]))}</div>'
                    f'<div class="muted">⬆️ {e(fb(t[up]))} up</div></div>'
                    for label, down, up in (
                        ("Today", "today_down", "today_up"),
                        ("This month", "month_down", "month_up")))
                + "</div>")
    else:
        body = ('<div class="flash warn">🟡 No vnstat totals yet — it '
                'needs a little time on a fresh server.</div>')
    if d["interfaces"]:
        body += ('<div class="card section"><h2>🔌 Interfaces since '
                 'boot</h2>' + kv_rows([
                     (i["name"], f"⬇️ {fb(i['received'])} · "
                                 f"⬆️ {fb(i['sent'])}")
                     for i in d["interfaces"]]) + "</div>")
    if d["detail"]:
        body += (f'<div class="card section"><h2>vnstat detail</h2>'
                 f'<p class="muted">Truncated.</p>'
                 f'<pre>{e(d["detail"][:3000])}</pre></div>')
    return body


def _system_form(session, tool_id, inner, confirm=""):
    data = f' data-confirm="{e(confirm)}"' if confirm else ""
    return (f'<form method="post" action="/system/tools/{e(tool_id)}"{data}>'
            f'{csrf_field(session)}{inner}</form>')


def _ports_html(session):
    """Status, the five options in terminal order, then the current
    ports table option 1 anchors to."""
    labels = {action: (number, label)
              for number, action, label in manage.PORTS_OPTIONS}
    try:
        settings = manage.ports_settings()
    except Exception as exc:
        body = (f'<div class="card"><h2>Could not read the ports '
                f'setting</h2><div class="flash warn">{e(exc)}</div></div>')
        return (body + f'<div class="section" id="current-ports">'
                f'<h2>{labels["view"][0]}. {e(labels["view"][1])}</h2>'
                + _ports_table_html() + "</div>")
    body = ('<div class="card">'
            + kv_rows(manage.ports_status_rows(settings))
            + f'<p class="muted">{e(manage.PORTS_NOTE)}</p></div>')

    def heading(action):
        number, label = labels[action]
        return f"<h2>{number}. {e(label)}</h2>"

    def whole(action, confirm=""):
        number, label = labels[action]
        return _system_form(
            session, "ports",
            f'<input type="hidden" name="action" value="{e(action)}">'
            f'<div class="actions"><button class="btn'
            f'{" danger" if action == "close-all" else " primary"}">'
            f'{number}. {e(label)}</button></div>', confirm=confirm)

    def specific(action):
        number, label = labels[action]
        return _system_form(
            session, "ports",
            f'<input type="hidden" name="action" value="{e(action)}">'
            + field("Port", "port", kind="number", required=True,
                    hint="1-65535, one port; incoming TCP + UDP together.",
                    attrs='min="1" max="65535" step="1"')
            + f'<button class="btn primary">{number}. {e(label)}</button>')

    body += ('<div class="card section">' + heading("view")
             + f'<p><a class="btn" href="#current-ports">'
               f'{labels["view"][0]}. {e(labels["view"][1])}</a></p>'
             + heading("open-all") + whole("open-all")
             + heading("close-all")
             + f'<p>{e(manage.PORTS_CLOSE_WARNING)}</p>'
             + whole("close-all", confirm=manage.PORTS_CLOSE_WARNING)
             + heading("open") + specific("open")
             + heading("close") + specific("close")
             + "</div>")
    body += (f'<div class="section" id="current-ports">'
             + heading("view") + _ports_table_html() + "</div>")
    return body


def _job_confirm_body(session, tool_id, extra="", logout=False,
                      button="Yes, start it"):
    return (f'<div class="card"><p>{e(manage.SYSTEM_TOOL_DETAILS[tool_id])}'
            f'</p>{extra}'
            + ('<p><b>This panel will restart and you will be logged '
               'out.</b> The job itself is detached, so that cannot stop '
               'it halfway; log in again and its result is in System '
               '&amp; Tools.</p>' if logout else
               '<p class="muted">This runs as a detached job on the '
               'server; the result stays in System &amp; Tools.</p>')
            + _system_form(session, tool_id,
                           '<input type="hidden" name="action" value="start">'
                           f'<div class="actions"><button class="btn danger">'
                           f'{e(button)}</button>'
                           f'<a class="btn" href="{e(_system_group_url(manage.system_group_for_tool(tool_id)[0]))}">Cancel</a></div>')
            + "</div>")


def system_tool_page(session, state, tool_id):
    manage.system_tool(tool_id)       # whitelist, from the registry
    if tool_id in ("service-status", "ports", "system-information",
                   "bandwidth"):
        body = {"service-status": lambda: _service_html(state),
                "ports": lambda: _ports_html(session),
                "system-information": lambda: _system_info_html(state),
                "bandwidth": _bandwidth_html}[tool_id]()
    elif tool_id == "speedtest-history":
        body = _speedtest_history_html()
    elif tool_id == "restart-services":
        body = _job_confirm_body(session, tool_id, logout=True,
                                 button="Restart services")
    elif tool_id in ("fix-tls-certificate", "renew-tls-certificate"):
        days = manage._cert_days()
        extra = kv_rows([("Domain", state["domain"]),
                         ("Certificate", "unknown" if days is None
                          else f"{days} day(s) left")])
        body = _job_confirm_body(session, tool_id, extra, logout=True)
    elif tool_id in ("clear-cache", "clear-logs"):
        body = _job_confirm_body(session, tool_id)
    elif tool_id == "change-domain":
        body = (f'<div class="card">'
                + kv_rows([("Current domain", state["domain"])])
                + f'<h2>⚠️ What happens</h2><p>{e(manage.SYSTEM_TOOL_DETAILS[tool_id])}</p>'
                + _system_form(
                    session, tool_id,
                    '<input type="hidden" name="action" value="check">'
                    + field("New domain", "domain", required=True,
                            hint="Its A record must already point at this "
                                 "server; that is checked before you "
                                 "confirm.",
                            attrs='autocomplete="off"')
                    + '<button class="btn primary">Check the new domain'
                      '</button>')
                + "</div>")
    elif tool_id == "cloudflare-dns":
        body = (f'<div class="card">'
                + kv_rows([("Record", state["domain"]), ("Type", "A"),
                           ("Proxy", "DNS only")])
                + f'<h2>⚠️ What happens</h2><p>{e(manage.SYSTEM_TOOL_DETAILS[tool_id])}</p>'
                + _system_form(
                    session, tool_id,
                    '<input type="hidden" name="action" value="start">'
                    + field("Cloudflare API token (Zone DNS edit)", "token",
                            kind="password", required=True,
                            hint="Used for this one run only; never stored, "
                                 "logged or shown again.",
                            attrs='autocomplete="off"')
                    + '<button class="btn primary">Point the A record here'
                      '</button>')
                + "</div>")
    elif tool_id == "speed-limit":
        d = manage.speed_limit_data(state)
        body = (f'<div class="card"><h2>⚠️ What happens</h2>'
                f'<p>{e(manage.SYSTEM_TOOL_DETAILS[tool_id])}</p>'
                + kv_rows([("Stored limit",
                            f"{d['stored_mbps']} Mbit/s each way"
                            if d["stored_mbps"] else "none"),
                           ("Interface", d["interface"] or "unknown")])
                + (f'<h2>Traffic control detail</h2><p class="muted">'
                   f'Truncated.</p><pre>{e(d["detail"][:2000])}</pre>'
                   if d["detail"] else "")
                + _system_form(
                    session, tool_id,
                    '<input type="hidden" name="action" value="set">'
                    + field("Mbit/s, each way", "mbps", kind="number",
                            required=True, hint="e.g. 50",
                            attrs='min="0" step="any"')
                    + '<button class="btn primary">Set the limit</button>')
                + _system_form(
                    session, tool_id,
                    '<input type="hidden" name="action" value="clear">'
                    '<div class="actions section"><button class="btn">'
                    'Clear the limit</button></div>',
                    confirm="Clear the whole-interface speed limit?")
                + "</div>")
    elif tool_id == "autokill-multi-login":
        d = manage.autokill_data()
        current = (f'<div class="flash warn">{e(d["error"])}</div>'
                   if d["error"] else kv_rows([
                       ("Timer", d["unit"]),
                       ("Enabled", d["enabled"] or "unknown"),
                       ("Active", d["active"] or "unknown")]))
        body = (f'<div class="card"><h2>⚠️ What this switches</h2>'
                f'<p>{e(manage.AUTOKILL_NOTE)}</p>{current}'
                f'<div class="actions">'
                + _system_form(session, tool_id,
                               '<input type="hidden" name="action" '
                               'value="enable"><button class="btn primary">'
                               '🟢 Enable</button>')
                + _system_form(session, tool_id,
                               '<input type="hidden" name="action" '
                               'value="disable"><button class="btn danger">'
                               '🔴 Disable</button>',
                               confirm="Disable the whole enforce timer, "
                                       "not only multi-login?")
                + "</div></div>")
    elif tool_id == "quic-block":
        on = bool(state.get("block_quic"))
        body = (f'<div class="card"><p>Current status: '
                f'<span class="pill {"good" if on else "dim"}">'
                f'{"🟢 ON" if on else "🔴 OFF"}</span> Xray UDP 443</p>'
                f'<p class="muted">{e(manage.QUIC_NOTE)}</p>'
                + _system_form(
                    session, tool_id,
                    '<div class="actions">'
                    f'<button class="btn primary" name="action" '
                    f'value="enable">🟢 ON{" ✅" if on else ""}</button>'
                    f'<button class="btn danger" name="action" '
                    f'value="disable">🔴 OFF{"" if on else " ✅"}</button>'
                    '</div>')
                + "</div>")
    elif tool_id == "slowdns":
        status = manage.slowdns_status(state)
        units = "".join(
            f'<div class="service"><span class="dot '
            f'{"green" if v == "active" else "red" if v == "failed" else ""}">'
            f'</span>{e(u)} {_badge(v)}</div>'
            for u, v in status["units"].items())
        body = ('<div class="card">'
                + kv_rows([("UDP 53", "listening" if status["udp53_listening"]
                            else "not listening"),
                           ("Setup script", "present"
                            if status["script_present"] else "absent"),
                           ("Path", status["script_path"])])
                + f'<div class="services">{units}</div>'
                + f'<p class="muted">{e(status["note"])}</p>')
        if status["setup_possible"]:
            body += ('<p>Legacy iodine setup. DNS delegation is yours to '
                     'create; this cannot create those records.</p>'
                     + _system_form(
                         session, tool_id,
                         '<input type="hidden" name="action" value="setup">'
                         + field("Delegated NS subdomain", "ns",
                                 required=True, attrs='autocomplete="off"')
                         + field("iodine password", "password",
                                 kind="password", required=True,
                                 hint="1-32 characters of A-Za-z0-9._-",
                                 attrs='autocomplete="off"')
                         + '<button class="btn primary">Set up SlowDNS'
                           '</button>'))
        else:
            body += (f'<div class="flash warn">{e(status["refusal"])}</div>'
                     '<p><a class="btn" href="/dnstt">DNSTT setup</a></p>')
        body += "</div>"
    elif tool_id == "update-script":
        marker = manage.installed_version()
        body = (f'<div class="card"><p>Installed: <b>{e(manage.DISPLAY_NAME)} '
                f'{e(manage.version_badge(marker))}</b>'
                + (f' · {e(marker["installed_at"])}'
                   if marker["installed_at"] else "")
                + "</p>"
                + ("" if marker["known"] else
                   f'<p class="muted">{e(marker["error"])}</p>')
                + f'<h2>⚠️ What happens</h2><p>{e(manage.SYSTEM_TOOL_DETAILS[tool_id])}</p>'
                + '<p class="muted">Checking is the only network call, '
                  'and only when you ask.</p>'
                + _update_nav_forms(session) + "</div>")
    elif tool_id == "uninstall":
        body = (f'<div class="card"><h2>⛔ What happens</h2>'
                f'<p>{e(manage.SYSTEM_TOOL_DETAILS[tool_id])}</p>'
                f'<p><b>This panel will stop. There will be no '
                f'completion page.</b> Log afterwards: '
                f'<code>{e(manage.UNINSTALL_LOG_PATH)}</code></p>'
                '<p><a class="btn" href="/backup">Backup first</a></p>'
                + _system_form(
                    session, tool_id,
                    '<input type="hidden" name="action" value="start">'
                    + field("Type DELETE to go ahead", "confirm",
                            required=True, attrs='autocomplete="off"')
                    + field("Current panel password", "current_password",
                            kind="password", required=True,
                            attrs='autocomplete="current-password"')
                    + '<button class="btn danger">Uninstall</button>')
                + "</div>")
    else:
        raise ValueError("no such page")
    return _system_card(session, state, tool_id, body)


def _change_domain_confirm_page(session, state, old, new):
    extra = (f'<p><b>{e(old)}</b> → <b>{e(new)}</b></p>'
             f'<p>New web panel: <a href="{e(panel_url(new))}">'
             f'{e(panel_url(new))}</a></p>'
             '<p><b>This panel will restart on the new domain and you will '
             'be logged out.</b> The job is detached, so that cannot stop '
             'it halfway.</p>')
    body = (f'<div class="card"><p>'
            f'{e(manage.SYSTEM_TOOL_DETAILS["change-domain"])}</p>{extra}'
            + _system_form(
                session, "change-domain",
                '<input type="hidden" name="action" value="start">'
                f'<input type="hidden" name="domain" value="{e(new)}">'
                '<div class="actions"><button class="btn danger">'
                'Yes, change the domain</button>'
                f'<a class="btn" href="{e(_system_group_url(manage.system_group_for_tool("change-domain")[0]))}">Cancel</a></div>')
            + "</div>")
    return _system_card(session, state, "change-domain", body)


def _release_form(session, entry, action, label):
    # A version and an action enum, nothing else: manage.py resolves
    # the commit, URL and hash from the manifest and checks the
    # action still means what it says for this server.
    return _system_form(
        session, "update-script",
        '<input type="hidden" name="action" value="download">'
        f'<input type="hidden" name="version" '
        f'value="{e(entry["version"])}">'
        f'<input type="hidden" name="release_action" value="{e(action)}">'
        f'<button class="btn primary">{e(label)}</button>')


def _update_nav_forms(session):
    return ('<div class="actions section">'
            + _system_form(
                session, "update-script",
                '<input type="hidden" name="action" value="check">'
                '<button class="btn">🔎 Check for update</button>')
            + _system_form(
                session, "update-script",
                '<input type="hidden" name="action" value="previous">'
                '<button class="btn">🕘 Previous versions / Rollback'
                '</button>')
            + "</div>")


def _update_check_page(session, state, status):
    body = f'<div class="card"><p>{e(status["message"])}</p>'
    for entry, action, label in (
            (status["update"], "update",
             f'Update to v{status["update"]["version"]}'
             if status["update"] else ""),
            (status["repair"], "repair",
             f'Repair / reinstall v{status["repair"]["version"]}'
             if status["repair"] else "")):
        if entry is None:
            continue
        body += (f'<div class="flash warn">{e(entry["refusal"])}</div>'
                 if entry["refusal"] else
                 '<div class="actions section">'
                 + _release_form(session, entry, action, label)
                 + "</div>")
    body += _update_nav_forms(session) + "</div>"
    return _system_card(session, state, "update-script", body)


def _update_previous_page(session, state, status):
    body = (f'<div class="card"><p>{e(status["message"])}</p>'
            f'<h2>Previous versions</h2>'
            f'<p>{e(manage.ROLLBACK_WARNING)}</p>')
    if not status["previous"]:
        body += "<p>No previous released versions to roll back to.</p>"
    for entry in status["previous"]:
        body += (f'<div class="flash warn">v{e(entry["version"])}: '
                 f'{e(entry["refusal"])}</div>' if entry["refusal"] else
                 '<div class="actions section">'
                 + _release_form(
                     session, entry, "rollback",
                     f'🕘 v{entry["version"]} · {entry["released"]}')
                 + "</div>")
    body += _update_nav_forms(session) + "</div>"
    return _system_card(session, state, "update-script", body)


def _update_download_page(session, state, info):
    body = (f'<div class="card"><p><b>{e(info["action"])}: '
            f'v{e(info["version"])}</b> — downloaded and verified, and '
            f'<b>nothing has run</b>.</p>'
            + kv_rows([("From", info["url"]),
                       ("Commit", info["commit"]),
                       ("Bytes", info["bytes"]),
                       ("SHA-256", info["sha256"])])
            + (f'<p>{e(manage.ROLLBACK_WARNING)}</p>'
               if info["action"] == "rollback" else "")
            + '<p>Installing takes an automatic backup first, reruns '
              'the installer for the current domain, keeps accounts '
              'and settings, and restarts most services. '
              '<b>This panel will be unavailable for a few minutes and '
              'you will be logged out;</b> the detached job\'s result '
              'is in System &amp; Tools afterwards.</p>'
            + _system_form(
                session, "update-script",
                '<input type="hidden" name="action" value="run">'
                f'<input type="hidden" name="sha256" '
                f'value="{e(info["sha256"])}">'
                + field(f"Type {info['confirm']} to install that exact "
                        f"file", "confirm",
                        required=True, attrs='autocomplete="off"')
                + '<div class="actions"><button class="btn danger">'
                  'Install it</button>'
                  f'<a class="btn" href="{e(_system_group_url(manage.system_group_for_tool("update-script")[0]))}">Cancel</a></div>')
            + "</div>")
    return _system_card(session, state, "update-script", body)


def system_job_page(session, state, job_id, secret=False):
    record = (manage.secret_tool_status(job_id) if secret
              else manage.system_job(job_id))
    running = record["state"] == "running"
    marker = ' data-system-job-running="1"' if running else ""
    body = (f'<div class="card"{marker}>'
            f'<h2>{e(record.get("label") or "Job status / result")}</h2>'
            f'<p><b>State</b> <span class="pill info" id="system-job-state">'
            f'{e(record["state"])}</span> · <b>Elapsed</b> '
            f'<span id="system-job-elapsed">{e(record["elapsed"])}</span>s</p>'
            '<p class="muted" id="system-job-note">'
            + ("This page updates itself. If the panel restarts, log in "
               "again — the job and its log are on the server, not in "
               "this session." if running and not secret else
               "Running in this panel; a panel restart forgets "
               "secret-bearing work on purpose." if running else "")
            + "</p>"
            + (f'<div class="flash error">{e(record["error"])}</div>'
               if record.get("error") else "")
            + '<h2>Log (tail, truncated)</h2>'
            + f'<pre id="system-job-log">{e((record.get("log_tail") or "")[-6000:])}'
              f'</pre>'
              f'<p><a class="btn" href="">Refresh</a></p></div>')
    return _system_card(session, state, record["tool"], body)


def _gauge_html(kind, label, value, live_key=None):
    number = _st_number(value)
    percent = _st_gauge_percent(number)
    text = "0" if number == 0 else _st_mbps(number)
    ring = f' id="speedtest-{live_key}-gauge"' if live_key else ""
    num = f' id="speedtest-{live_key}"' if live_key else ""
    return (f'<div class="gauge-wrap"><div class="gauge {e(kind)}"{ring} '
            f'style="--p:{percent:.2f}" role="img" '
            f'aria-label="{e(label)} {e(text)} Mbps">'
            f'<div class="gauge-inner"><b{num}>{e(text)}</b>'
            f'<span>Mbps</span></div></div>'
            f'<div class="label">{e(label)}</div></div>')


def _st_server_line(snap):
    place = ", ".join(snap[k] for k in ("server_location",
                                        "server_country") if snap[k])
    if snap["server_name"] or place:
        line = ("🖥 " + (snap["server_name"] or "Speedtest server")
                + (f" · {place}" if place else ""))
    else:
        line = "Finding the nearest Ookla server…"
    return line + (f" · ISP {snap['isp']}" if snap["isp"] else "")


def _speedtest_live_card(status):
    """Live gauges seeded from the newest snapshot, then updated in
    place by the 500ms poll (textContent only, never innerHTML)."""
    live = status["live"] or _speedtest_live_public({"phase": "starting"})
    icon, label = SPEEDTEST_PHASES[live["phase"]]
    fraction = (live["overall"] if live["overall"] is not None
                else live["progress"])
    caption = ("Overall progress" if live["overall"] is not None
               else f"{icon} {label} progress" if fraction is not None
               else "Progress")
    elapsed = (live["elapsed_s"] if status["live"]
               else status["elapsed_seconds"] or 0)
    width = (fraction or 0) * 100
    return f"""<div class="card" data-speedtest-running="1">
<div class="speedlive-head"><div class="spinner" aria-hidden="true"></div>
<div><h2>Running Ookla Speedtest…</h2>
<div class="muted" id="speedtest-server">{e(_st_server_line(live))}</div></div>
<a class="btn" href="/speedtest" style="margin-left:auto">Refresh</a></div>
<div class="speedmeta">
 <div><div class="label">Phase</div><b id="speedtest-phase" aria-live="polite">{e(icon)} {e(label)}</b></div>
 <div><div class="label">Ping</div><b id="speedtest-ping">{e(_st_ms(live['ping_ms']))}</b> <small>ms</small></div>
 <div><div class="label">Jitter</div><b id="speedtest-jitter">{e(_st_ms(live['jitter_ms']))}</b> <small>ms</small></div>
 <div><div class="label">Elapsed</div><b id="speedtest-elapsed">{elapsed:.0f}s</b></div>
</div>
<div class="gauges">{_gauge_html('down', '↓ Download', live['download_mbps'], 'down')}
{_gauge_html('up', '↑ Upload', live['upload_mbps'], 'up')}</div>
<div class="gaugescale">{e(SPEEDTEST_SCALE)}</div>
<div class="speedprogress"><div class="speedprogress-top">
<span id="speedtest-progress-caption">{e(caption)}</span>
<b id="speedtest-percent">{'—' if fraction is None else f'{fraction * 100:.0f}%'}</b></div>
<div class="bar" id="speedtest-progress" role="progressbar" aria-valuemin="0"
 aria-valuemax="100" aria-valuenow="{width:.1f}" aria-label="Speedtest progress">
<span id="speedtest-progress-bar" style="width:{width:.1f}%"></span></div></div>
<p class="muted" id="speedtest-note" style="margin-bottom:0">Live numbers from
the Ookla CLI — about 30 seconds, longer on the first run while it installs.
Leaving this page does not stop the test.</p></div>"""


def _speedtest_strip():
    """Dashboard door only, no numbers: the test page stays blank until
    Start is clicked, so the dashboard must not pre-fill a result
    either. Never starts anything."""
    return ('<div class="card section speedstrip"><div>'
            '<div class="label">Speedtest</div>'
            '<span class="muted">Official Ookla test, measured on this '
            'server — start a fresh one when you want numbers.</span>'
            '</div><a class="btn" href="/speedtest">Speedtest</a></div>')


def _speedtest_history_html():
    rows, error = _speedtest_history()
    if error:
        body = f'<p class="muted">The history could not be read: {e(error)}</p>'
    elif not rows:
        body = '<p class="muted">No tests yet on this server.</p>'
    else:
        cells = []
        for result in rows:
            place = ", ".join(str(result.get(k) or "").strip()
                              for k in ("server_location", "server_country")
                              if str(result.get(k) or "").strip())
            url = _st_url(result.get("result_url"))
            link = (f'<a href="{e(url)}" target="_blank" '
                    f'rel="noopener noreferrer">Ookla ↗</a>' if url else "—")
            cells.append(f"""<tr><td>{e(_st_time(result.get('timestamp')))}</td>
<td><span class="name">{e(str(result.get('server_name') or '').strip() or 'Speedtest server')}</span>
{f'<div class="sub">{e(place)}</div>' if place else ''}</td>
<td>{e(_st_ms(result.get('ping_ms')))} ms</td>
<td><b>↓ {e(_st_mbps(result.get('download_mbps')))}</b></td>
<td><b>↑ {e(_st_mbps(result.get('upload_mbps')))}</b></td>
<td>{link}</td></tr>""")
        body = ('<div class="tablewrap"><table><thead><tr><th>Date</th>'
                '<th>Server</th><th>Ping</th><th>Download Mbps</th>'
                '<th>Upload Mbps</th><th>Result</th></tr></thead>'
                f'<tbody>{"".join(cells)}</tbody></table></div>')
    return (f'<div class="card section"><div class="cardhead"><div>'
            f'<h2>7. Speedtest history</h2><div class="muted">Earlier tests, newest '
            f'first — up to 20, from every panel.</div></div></div>'
            f'{body}</div>')


def speedtest_page(session, state):
    """Blank until Start: gauges at 0 on every fresh load. The session
    that started a run sees it live and then its result exactly once
    (the poll's reload); the marker is dropped as that result renders,
    so the next load is blank again. History sits below, separate."""
    status = speedtest_status(session)
    running, own, result = (status["running"], status["own_run"],
                            status["result"])
    if own and not running:
        session.pop("speedtest_run", None)   # shown once, then blank
    available = status["available"]

    def run_form(label, disabled=False):
        return (f'<form method="post" action="/speedtest/run">'
                f'{csrf_field(session)}<button class="btn primary"'
                f'{" disabled" if disabled else ""}>{e(label)}</button>'
                f'</form>')

    parts = []
    if status["error"]:
        parts.append(f'<div class="flash error">'
                     f'Last attempt: {e(status["error"])}</div>')
    if not available:
        parts.append('<div class="flash warn">'
                     'manage.py on this server has no Ookla Speedtest yet '
                     '— update the script first.</div>')
    if running and own and status["live_available"]:
        parts.append(_speedtest_live_card(status))
    elif running and own:
        # Older manage.py, no progress callback: the old waiting card.
        elapsed = status["elapsed_seconds"]
        parts.append(f"""<div class="card speedrun" data-speedtest-running="1">
<div class="spinner" aria-hidden="true"></div>
<div><h2>Running Ookla Speedtest…</h2>
<div class="muted" id="speedtest-note">Ping, download, then upload — about
30 seconds, longer on the first run while the CLI installs · <span id="speedtest-elapsed">{e(f"{elapsed:.0f}s" if elapsed is not None else "")}</span>
<br>This page updates itself; leaving it does not stop the test.</div></div>
<a class="btn" href="/speedtest" style="margin-left:auto">Refresh</a></div>""")
    elif result:
        loss = _st_number(result.get("packet_loss"))
        parts.append(f"""<div class="card"><div class="cardhead">
<div><h2>Download &amp; upload</h2>
<div class="muted">just measured · {e(_st_time(result.get('timestamp')))}</div></div>
{run_form('🔄 Run again')}</div>
<div class="gauges">{_gauge_html('down', '↓ Download', result.get('download_mbps'))}
{_gauge_html('up', '↑ Upload', result.get('upload_mbps'))}</div>
<div class="gaugescale">{e(SPEEDTEST_SCALE)}</div></div>
<div class="grid cols3 section">
 <div class="card"><div class="label">Ping</div>
  <div class="stat">{e(_st_ms(result.get('ping_ms')))}<small> ms</small></div></div>
 <div class="card"><div class="label">Jitter</div>
  <div class="stat">{e(_st_ms(result.get('jitter_ms')))}<small> ms</small></div></div>
 <div class="card"><div class="label">Packet loss</div>
  <div class="stat">{'—' if loss is None else f'{loss:.2f}<small>%</small>'}</div>
  {'<div class="muted">not reported by this test</div>' if loss is None else ''}</div>
</div>""")
        place = ", ".join(str(result.get(k) or "").strip()
                          for k in ("server_location", "server_country")
                          if str(result.get(k) or "").strip())
        used = []
        for label, key in (("Data downloaded", "download_bytes"),
                           ("Data uploaded", "upload_bytes")):
            size = _st_number(result.get(key))
            if size is not None:
                used.append((label, manage.format_bytes(size)))
        url = _st_url(result.get("result_url"))
        link = (f'<p class="muted">The shareable Ookla page for this '
                f'exact test.</p><div class="actions">'
                f'<a class="btn" href="{e(url)}" target="_blank" '
                f'rel="noopener noreferrer">Ookla result ↗</a></div>'
                f'<p class="sub" style="overflow-wrap:anywhere;'
                f'margin-top:10px">{e(url)}</p>' if url else
                '<p class="muted">No valid speedtest.net result link '
                'came back with this test.</p>')
        parts.append(f"""<div class="grid cols2 section">
<div class="card"><h2>Server</h2>{kv_rows([
    ('Server', str(result.get('server_name') or '').strip() or None),
    ('Location', place or None),
    ('Server ID', result.get('server_id')),
    ('ISP', str(result.get('isp') or '').strip() or None),
    ('Measured', _st_time(result.get('timestamp')))] + used)}</div>
<div class="card"><h2>Result</h2>{link}</div></div>""")
    else:
        if running:
            parts.append('<div class="flash warn" data-speedtest-running="1">'
                         '<span id="speedtest-note">A Speedtest is already '
                         'running in another session — one at a time. This '
                         'page frees itself when it finishes; the result '
                         'lands in History below.</span> '
                         '<span id="speedtest-elapsed"></span></div>')
        parts.append(f"""<div class="card"><div class="cardhead">
<div><h2>Download &amp; upload</h2>
<div class="muted">Ready — nothing measured yet. Start runs a fresh test on
this server, about 30 seconds, with live numbers.</div></div>
{run_form('Running…' if running else '▶ Start Speedtest',
          disabled=running or not available)}</div>
<div class="gauges">{_gauge_html('down', '↓ Download', 0)}
{_gauge_html('up', '↑ Upload', 0)}</div>
<div class="gaugescale">{e(SPEEDTEST_SCALE)}</div></div>""")
    parts.append(_speedtest_history_html())
    parts.append(f'<p class="terms">{e(SPEEDTEST_TERMS)}</p>')
    parts.append(_system_nav_html(_system_group_url(
        manage.system_group_for_tool("speedtest")[0])))
    return page(session, "6. Speedtest (Ookla)", "".join(parts), "speedtest", state,
                lede="Official Ookla Speedtest, measured on this server.")


AUTO_REBOOT_VALUES = ("6h", "12h", "24h", "30d")
AUTO_REBOOT_NOTE = ("Counted from when the timer starts, then from each "
                    "boot — not a fixed clock time; a manual reboot "
                    "resets it.")


def auto_reboot_page(session, state):
    """manage.auto_reboot_status(), shown whole. A page load only ever
    READS it: auto_reboot_ensure() is the installer's, and calling it
    here could re-apply a timer (restarting its countdown) because
    somebody opened a page."""
    try:
        status = manage.auto_reboot_status()
    except manage.ManageError as exc:
        body = (f'<div class="flash error">{icon("warn")}'
                f'<div class="grow">{e(exc)}</div></div>'
                '<div class="card"><p class="muted">The auto-reboot timer '
                'could not be read, so nothing is offered here rather than '
                'guessing at it. Check it on the server with '
                '<code>menu</code> → Auto Reboot, or '
                '<code>systemctl list-timers</code>.</p></div>')
        return page(session, "Auto Reboot", body, "auto-reboot", state)
    enabled = bool(status.get("enabled"))
    interval = status.get("interval")
    remaining = status.get("seconds_remaining")
    warning = status.get("warning")
    try:
        epoch = int(datetime.datetime.fromisoformat(
            status["now"]).timestamp())
    except (KeyError, TypeError, ValueError):
        epoch = None
    clock = (f'<span data-server-clock="{epoch}" '
             f'data-timezone="{e(status.get("timezone") or "")}">'
             f'{e(status.get("now_display"))}</span>' if epoch
             else e(status.get("now_display")))
    if enabled and status.get("next_reboot_display"):
        headline = f"""
<div class="label">Next reboot in</div>
<div class="countdown" data-countdown="{'' if remaining is None else int(remaining)}">{e(status.get('countdown') or '—')}</div>
<p class="muted" style="margin:9px 0 0">{e(status['next_reboot_display'])}
· {e(status.get('timezone'))}</p>"""
    elif enabled:
        headline = """
<div class="label">Next reboot</div>
<div class="countdown">Not scheduled</div>
<p class="muted" style="margin:9px 0 0">An interval is stored, but systemd
has no run queued. Choose the interval again below to schedule it.</p>"""
    else:
        headline = """
<div class="label">Auto reboot</div>
<div class="countdown">Off</div>
<p class="muted" style="margin:9px 0 0">This server only reboots when you
tell it to. Pick an interval below to switch it on.</p>"""
    timer = status.get("timer_active")
    hero = f"""
<div class="card reboot-hero">
 <div class="cardhead"><span class="pill {'good' if enabled else 'dim'}">
  {icon('reboot')}{e(status.get('interval_label') or 'Off')}</span>
  <span class="pill {'info' if timer else 'dim'}">timer
  {'active' if timer else 'inactive' if timer is False else 'unknown'}</span></div>
 {headline}
 <p class="muted" style="margin:16px 0 0">{e(AUTO_REBOOT_NOTE)}</p>
</div>
{f'<div class="flash warn section">{icon("warn")}<div class="grow">{e(warning)}</div></div>' if warning else ''}
<div class="grid cols3 section">
 <div class="card"><div class="label">Server time</div>
  <div style="font-weight:800;font-size:16px">{clock}</div>
  <div class="muted">the VPS clock, ticking</div></div>
 <div class="card"><div class="label">Timezone</div>
  <div style="font-weight:800;font-size:16px">{e(status.get('timezone'))}</div>
  <div class="muted">the VPS default — every time here is in it</div></div>
 <div class="card"><div class="label">Interval</div>
  <div style="font-weight:800;font-size:16px">{e(status.get('interval_label') or 'Off')}</div>
  <div class="muted">off by default; an update never changes your choice</div></div>
</div>"""
    options = [o for o in (status.get("options") or [])
               if isinstance(o, dict) and o.get("value") in AUTO_REBOOT_VALUES]
    if not options:      # an older manage.py: the four values are the API
        options = [{"value": v, "label": v} for v in AUTO_REBOOT_VALUES]
    pretty = {"6h": ("6h", "every 6 hours"), "12h": ("12h", "every 12 hours"),
              "24h": ("24h", "once a day"), "30d": ("30d", "every 30 days")}
    cards = []
    for option in options:
        value = option["value"]
        big, small = pretty[value]
        cards.append(f"""<label class="choice">
<input type="radio" name="interval" value="{e(value)}" required
 {'checked' if value == interval else ''}>
<span class="face">{icon('clock')}<b>{e(big)}</b><span>{e(small)}</span>
{'<span class="now">● current</span>' if value == interval else ''}
</span></label>""")
    confirm = ("Switch auto reboot to the interval you picked? The timer "
               "restarts now, so the first reboot is one full interval "
               "from this moment — and a reboot drops every live tunnel "
               "for a minute or so.")
    body = hero + f"""
<div class="card section"><div class="cardhead"><div>
<h2>{'Change the interval' if enabled else 'Switch it on'}</h2>
<div class="muted">{e(AUTO_REBOOT_NOTE)} Switching it on, or changing it,
restarts the timer — the first reboot is one full interval from now.</div>
</div></div>
<form method="post" action="/auto-reboot" data-confirm="{e(confirm)}">
{csrf_field(session)}
<div class="choicegrid">{''.join(cards)}</div>
<div class="actions" style="margin-top:17px">
<button class="btn primary">{icon('reboot')}{'Save interval' if enabled else 'Enable auto reboot'}</button>
</div></form></div>"""
    if enabled:
        body += f"""
<div class="card section"><h2>Switch it off</h2>
<p class="muted">Stops and disables the timer and removes its units. The
server then only reboots when you say so.</p>
<form method="post" action="/auto-reboot"
 data-confirm="Disable auto reboot? The scheduled reboot is cancelled.">
{csrf_field(session)}<input type="hidden" name="interval" value="off">
<button class="btn danger">Disable auto reboot</button></form></div>"""
    return page(session, "Auto Reboot", body, "auto-reboot", state,
                lede="Reboot this server on a schedule — or not at all. "
                     "Off by default.")


def backup_page(session, state):
    directory = manage.backup_dir()
    try:
        files = sorted((n for n in os.listdir(directory)
                        if n.startswith("vps-autoscript-backup-")
                        and n.endswith(".json")), reverse=True)
    except OSError:
        files = []
    listing = "".join(f'<div class="kv"><span>{e(name)}</span><strong>'
                      f'{e(manage.format_bytes(os.path.getsize(os.path.join(directory, name))))}'
                      f'</strong></div>' for name in files[:10]
                      if os.path.isfile(os.path.join(directory, name)))
    body = f"""<div class="grid cols2">
<div class="card"><h2>Download a backup</h2>
<p class="muted">A fresh 0600 backup from manage.py, streamed to you and
deleted from its temporary path. It holds every account secret, SSH password
hashes, the download token and DNSTT keys — treat the file like the server
itself. It does not hold the TLS certificate, OpenVPN PKI or this panel's
login.</p>
<form method="post" action="/backup/download">{csrf_field(session)}
<button class="btn primary">Create &amp; download</button></form></div>
<div class="card"><h2>Backup on the server</h2>
<p class="muted">The dated, rotated backup the timer makes, in
{e(directory)} (newest 7 kept, rclone copy when configured).</p>
<form method="post" action="/backup/create">{csrf_field(session)}
<button class="btn">Back up now</button></form>
<div style="margin-top:14px">{listing or '<p class="muted">No server backups yet.</p>'}</div>
</div></div>"""
    return page(session, "Backup", body, "backup", state)


def settings_page(session, state):
    data = _read_auth() or {}
    body = f"""<div class="grid cols2">
<div class="card"><h2>Panel login</h2>
<p class="muted">Your current password is required. Leave the new password
blank to change only the username. Every other panel session is logged out.</p>
<form method="post" action="/settings">{csrf_field(session)}
{field('Username', 'username', data.get('username', ''), required=True, attrs='autocomplete="username"')}
{field('Current password', 'current_password', kind='password', required=True, attrs='autocomplete="current-password"')}
{field('New password', 'new_password', kind='password', hint='At least 10 characters; blank keeps the current one', attrs='autocomplete="new-password"')}
{field('Repeat new password', 'confirm_password', kind='password', attrs='autocomplete="new-password"')}
<button class="btn primary">Save login</button></form></div>
<div class="card"><h2>This panel</h2>{kv_rows([
    ('URL', panel_url(state.get('domain', ''))),
    ('Port', PANEL_PORT), ('Credential file', AUTH_PATH),
    ('Password storage', 'scrypt hash only, mode 0600'),
    ('Sessions', 'server-side; 2h idle, 12h maximum'),
    ('Login limit', f'{LOGIN_FAILURES} failures per IP / 15 minutes'),
    ('TLS', 'off (loopback test mode)' if NO_TLS else f"{manage.TLS_DIR}/fullchain.pem")])}
<p class="muted">There is no default password and no password recovery in
the browser. Locked out? Run <code>web_panel.py set-password</code> on the
server.</p></div>
<div class="card"><h2>16. QUIC block</h2>
<p class="muted">Xray streaming. This lives in System &amp; Tools now, in its terminal position — one toggle, not two.</p>
<a class="btn" href="/system/tools/quic-block">16. QUIC block</a></div></div>"""
    return page(session, "Settings", body, "settings", state)


# --------------------------------------------------------------------------
# Mutations. Every one reloads state and calls manage.py; nothing here edits
# state.json, a daemon config or a system user directly.
# --------------------------------------------------------------------------

def create_account(proto, name, days, quota, limit, password):
    state = manage.load_state()
    kind = PROTOCOLS[proto][1]
    if kind == "ssh":
        acct = quiet(manage.add_ssh, state, name, days, password, limit,
                     presentation="dnstt" if proto == "dnstt" else "ssh",
                     quota_gb=quota)
    elif kind == "hysteria":
        acct = quiet(manage.add_hysteria, state, name, days, quota, limit,
                     password=password)
    else:
        acct = quiet(manage.add_xray, state, kind, name, days, quota, limit,
                     password=password or None)
    return acct


def trial_account(proto, days, quota, limit):
    """The Telegram panel's trial, for the same reason: manage.trial prints
    a generated SSH password on a card and stores it nowhere, so a panel
    that needs to show it once must generate it and hand it to manage.py's
    own add function. Name shape and account logic are unchanged."""
    state = manage.load_state()
    existing = {a["name"] for a in accounts_of(state, proto)}
    for _ in range(50):
        name = "trial-" + secrets.token_hex(3)
        if name not in existing:
            break
    else:
        raise manage.ManageError("could not find a free trial name")
    password = None
    if proto in PASSWORD_PROTOS:
        alphabet = string.ascii_letters + string.digits
        password = "".join(secrets.choice(alphabet) for _ in range(12))
    return create_account(proto, name, days, quota, limit, password), password


class PanelHandler(BaseHTTPRequestHandler):
    server_version = "vps-autoscript"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = 30

    # -- plumbing ---------------------------------------------------------
    def log_message(self, fmt, *args):
        # Path only, never the query string: a search term is harmless
        # today, and logs should not have to care.
        # getattr: a connection that times out before its request line
        # has neither, and logging that must not itself crash.
        sys.stderr.write(
            f"{self.client_address[0]} {getattr(self, 'command', '-')} "
            f"{urllib.parse.urlsplit(getattr(self, 'path', '')).path}\n")

    @property
    def tls(self):
        return bool(getattr(self.server, "tls", False))

    def _headers(self, status, content_type="text/html; charset=utf-8",
                 length=0, extra=(), cache="no-store"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", cache)
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; style-src 'self' 'unsafe-inline'; "
                         "script-src 'self'; img-src data:; "
                         "connect-src 'self'; "
                         "base-uri 'none'; form-action 'self'; "
                         "frame-ancestors 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Permissions-Policy",
                         "camera=(), microphone=(), geolocation=(), payment=()")
        if self.tls:
            self.send_header("Strict-Transport-Security",
                             "max-age=31536000")
        for key, value in extra:
            self.send_header(key, value)
        self.end_headers()

    def send_html(self, text, status=200, extra=()):
        body = text.encode("utf-8")
        self._headers(status, length=len(body), extra=extra)
        self.wfile.write(body)

    def send_asset(self, path):
        _digest, raw, packed, content_type = _ASSETS[path]
        if "gzip" in self.headers.get("Accept-Encoding", ""):
            body, extra = packed, (("Content-Encoding", "gzip"),
                                   ("Vary", "Accept-Encoding"))
        else:
            body, extra = raw, ()
        self._headers(200, content_type, len(body), extra=extra,
                      cache="public, max-age=31536000, immutable")
        self.wfile.write(body)

    def send_json(self, data, status=200):
        body = json.dumps(data).encode("utf-8")
        self._headers(status, "application/json", len(body))
        self.wfile.write(body)

    def redirect(self, location, extra=()):
        self._headers(303, length=0,
                      extra=(("Location", location),) + tuple(extra))

    def cookie_header(self, token, clear=False):
        bits = [f"{COOKIE}={'' if clear else token}", "Path=/", "HttpOnly",
                "SameSite=Strict",
                "Max-Age=0" if clear else f"Max-Age={SESSION_ABSOLUTE}"]
        if self.tls:
            bits.append("Secure")
        return ("Set-Cookie", "; ".join(bits))

    def current_session(self):
        jar = http.cookies.SimpleCookie()
        try:
            jar.load(self.headers.get("Cookie", ""))
        except http.cookies.CookieError:
            return None, None
        token = jar[COOKIE].value if COOKIE in jar else None
        return token, SESSIONS.get(token)

    @staticmethod
    def flash(session, kind, text):
        session.setdefault("flash", []).append((kind, text))

    def read_form(self):
        length = self.headers.get("Content-Length")
        try:
            length = int(length)
        except (TypeError, ValueError):
            raise ValueError("missing request body")
        if length < 0 or length > BODY_LIMIT:
            raise ValueError("request body too large")
        kind = (self.headers.get("Content-Type") or "").split(";")[0].strip()
        if kind != "application/x-www-form-urlencoded":
            raise ValueError("forms only")
        raw = self.rfile.read(length)
        parsed = urllib.parse.parse_qs(raw.decode("utf-8", "replace"),
                                       keep_blank_values=True)
        return {key: values[0] for key, values in parsed.items()}

    def check_csrf(self, session, form):
        return bool(session and hmac.compare_digest(
            str(form.get("csrf", "")), str(session.get("csrf", ""))))

    def safe_back(self, default="/"):
        referer = self.headers.get("Referer", "")
        path = urllib.parse.urlsplit(referer).path
        if path.startswith("/") and not path.startswith("//"):
            query = urllib.parse.urlsplit(referer).query
            return path + (f"?{query}" if query else "")
        return default

    # -- GET ----------------------------------------------------------------
    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path.rstrip("/") or "/"
        query = {k: v[0] for k, v in
                 urllib.parse.parse_qs(parsed.query).items()}
        if path in _ASSETS:
            return self.send_asset(path)
        token, session = self.current_session()
        try:
            if not is_configured():
                ensure_setup_code()
                if path != "/setup":
                    return self.redirect("/setup")
                extra = ()
                if not session:
                    token, session = SESSIONS.create()
                    extra = (self.cookie_header(token),)
                return self.send_html(setup_page(session), extra=extra)
            if path == "/setup":
                return self.redirect("/" if session and session.get("username")
                                     else "/login")
            if path == "/login":
                if session and session.get("username"):
                    return self.redirect("/")
                extra = ()
                if not session:
                    token, session = SESSIONS.create()
                    extra = (self.cookie_header(token),)
                return self.send_html(login_page(session), extra=extra)
            if not session or not session.get("username"):
                return self.redirect("/login")
            if path == "/speedtest/status":
                # Auth above, and no load_state(): this is polled every
                # 500ms during a run and needs nothing from state. The
                # session decides whose live numbers these are.
                return self.send_json(speedtest_status(session))
            if path == "/api/stats":
                # Auth above, and no load_state(): polled every 4s by
                # the dashboard, and /proc is all it reads.
                return self.send_json(live_stats())
            state = manage.load_state()          # fresh, every request
            parts = [urllib.parse.unquote(p) for p in path.split("/") if p]
            if path == "/":
                return self.send_html(dashboard_page(session, state))
            if path == "/online":
                proto = query.get("proto") if query.get("proto") in PROTOCOLS else None
                return self.send_html(online_page(session, state, proto))
            if path == "/expired":
                return self.send_html(expired_page(session, state))
            if path == "/auto-reboot":
                return self.send_html(auto_reboot_page(session, state))
            if path == "/banner":
                return self.send_html(banner_page(session, state))
            if path == "/dropbear":
                return self.send_html(dropbear_page(session, state))
            if path in ("/dropbear/older", "/dropbear/newer"):
                return self.send_html(dropbear_page(
                    session, state, group=path.rsplit("/", 1)[1]))
            if path == "/dnstt":
                return self.send_html(dnstt_page(session, state))
            if path == "/system":
                return self.send_html(system_page(session, state))
            if len(parts) == 3 and parts[:2] == ["system", "groups"]:
                # Whitelist: only the four shared group slugs exist.
                if parts[2] in {g[0] for g in manage.SYSTEM_TOOL_GROUPS}:
                    return self.send_html(system_group_page(
                        session, state, parts[2]))
            if len(parts) == 3 and parts[:2] == ["system", "tools"]:
                if parts[2] == "speedtest":
                    return self.redirect("/speedtest")
                return self.send_html(system_tool_page(
                    session, state, parts[2]))
            if len(parts) in (3, 4) and parts[0] == "system" \
                    and parts[1] in ("jobs", "secret"):
                secret = parts[1] == "secret"
                if len(parts) == 4 and parts[3] == "status":
                    record = (manage.secret_tool_status(parts[2]) if secret
                              else manage.system_job(parts[2]))
                    return self.send_json({
                        k: record.get(k) for k in
                        ("id", "tool", "label", "state", "elapsed",
                         "error", "log_tail")})
                if len(parts) == 3:
                    return self.send_html(system_job_page(
                        session, state, parts[2], secret=secret))
            if path == "/speedtest":
                return self.send_html(speedtest_page(session, state))
            if path == "/backup":
                return self.send_html(backup_page(session, state))
            if path == "/settings":
                return self.send_html(settings_page(session, state))
            if len(parts) == 2 and parts[0] == "protocols" \
                    and parts[1] in PROTOCOLS:
                return self.send_html(protocol_page(
                    session, state, parts[1], query.get("q", "")))
            if len(parts) in (3, 4) and parts[0] == "accounts" \
                    and parts[1] in PROTOCOLS:
                proto, name = parts[1], parts[2]
                acct = manage.find_account(state, PROTOCOLS[proto][1], name)
                if len(parts) == 3:
                    return self.send_html(account_page(session, state, proto,
                                                       acct))
                if parts[3] == "login":
                    return self.send_html(account_login_page(
                        session, state, proto, acct))
                if parts[3] == "delete":
                    return self.send_html(delete_page(session, state, proto,
                                                      acct))
            return self.send_html(page(
                session, "Not found",
                '<div class="card empty">No such page. '
                '<a href="/">Dashboard</a></div>', "", state), status=404)
        except manage.ManageError as exc:
            if session and session.get("username"):
                # Rendered, not redirected: a missing state file would
                # otherwise bounce between pages that all need it.
                return self.send_html(page(
                    session, "Something is missing",
                    f'<div class="flash error">{e(exc)}</div>'
                    '<a class="btn" href="/">Dashboard</a>', "", None),
                    status=404)
            return self.send_html(login_page(session or SESSIONS.create()[1],
                                             str(exc)), status=500)
        except Exception:
            traceback.print_exc()
            return self.send_html(
                "<!doctype html><title>Error</title>"
                "<p>The panel hit an internal error; see its journal.</p>"
                + FOOTER_CREDIT,
                status=500)

    # -- POST ---------------------------------------------------------------
    def do_POST(self):
        path = urllib.parse.urlsplit(self.path).path.rstrip("/") or "/"
        token, session = self.current_session()
        try:
            form = self.read_form()
        except ValueError as exc:
            return self.send_html(f"<!doctype html><p>{e(exc)}</p>" + FOOTER_CREDIT,
                                  status=413 if "large" in str(exc) else 400)
        if not self.check_csrf(session, form):
            return self.send_html(
                "<!doctype html><title>Forbidden</title><p>CSRF check "
                "failed. Reload the page and try again.</p>" + FOOTER_CREDIT,
                status=403)
        try:
            if path == "/setup":
                return self._setup(token, session, form)
            if not is_configured():
                return self.redirect("/setup")
            if path == "/login":
                return self._login(token, session, form)
            if not session.get("username"):
                return self.redirect("/login")
            if path == "/logout":
                SESSIONS.drop(token)
                return self.redirect("/login",
                                     (self.cookie_header("", clear=True),))
            return self._action(token, session, path, form)
        except Exception as exc:
            # ManageError is the expected voice here; a failed systemctl or
            # a missing binary should also reach the operator as a sentence,
            # with the traceback in the journal rather than the browser.
            if not isinstance(exc, (manage.ManageError, ValueError)):
                traceback.print_exc()
            self.flash(session, "error", str(exc) or exc.__class__.__name__)
            return self.redirect(self.safe_back())

    def _setup(self, token, session, form):
        if is_configured():
            return self.redirect("/login")
        ip = self.client_address[0]
        if SETUP_LIMITER.blocked(ip):
            return self.send_html(setup_page(
                session, "Too many wrong setup codes from this address. "
                         "Wait 15 minutes."), status=429)
        with _SETUP_LOCK:
            if is_configured():      # someone finished setup meanwhile
                return self.redirect("/login")
            if not check_setup_code(form.get("setup_code") or ""):
                blocked = SETUP_LIMITER.fail(ip)
                return self.send_html(setup_page(
                    session, "Too many wrong setup codes from this "
                             "address. Wait 15 minutes." if blocked else
                             "Wrong setup code. Menu 14 on the server "
                             "shows the current one."),
                    status=429 if blocked else 401)
            password = form.get("password") or ""
            if password != (form.get("confirm_password") or ""):
                return self.send_html(setup_page(
                    session, "Passwords do not match."), status=400)
            try:
                username = set_credentials(form.get("username") or "",
                                           password)
            except ValueError as exc:
                return self.send_html(setup_page(session, str(exc)),
                                      status=400)
        SETUP_LIMITER.succeed(ip)
        SESSIONS.drop(token)              # no session fixation
        new_token, _new = SESSIONS.create(username)
        return self.redirect("/", (self.cookie_header(new_token),))


    def _login(self, token, session, form):
        ip = self.client_address[0]
        if LIMITER.blocked(ip):
            return self.send_html(login_page(
                session, "Too many failed logins from this address. "
                         "Wait 15 minutes."), status=429)
        if not is_configured():
            return self.redirect("/setup")
        username = (form.get("username") or "").strip()
        if not check_credentials(username, form.get("password") or ""):
            blocked = LIMITER.fail(ip)
            return self.send_html(login_page(
                session, "Too many failed logins from this address. "
                         "Wait 15 minutes." if blocked else
                         "Wrong username or password."),
                status=429 if blocked else 401)
        LIMITER.succeed(ip)
        SESSIONS.drop(token)              # no session fixation
        new_token, _new = SESSIONS.create(username)
        return self.redirect("/", (self.cookie_header(new_token),))

    def _refresh(self, session, kind):
        try:
            quiet(manage.refresh_usage, kind)
            self.flash(session, "ok", "Usage refreshed.")
        except Exception as exc:
            # A dead daemon still leaves last known state worth showing.
            self.flash(session, "warn",
                       f"Usage could not be sampled ({exc}); showing the "
                       "last recorded state.")

    def _action(self, token, session, path, form):
        if path == "/dropbear":
            choice = (form.get("choice") or "").strip()
            if choice != "latest" and choice not in manage.DROPBEAR_VERSIONS:
                raise ValueError(manage._db_t(
                    "unknown Dropbear version {p0}; choose latest "
                    "or one of: {p1}", p0=choice,
                    p1=", ".join(manage.DROPBEAR_VERSIONS)))
            if (form.get("confirm") or "") != "RUN":
                raise ValueError(manage._db_t("Not switched"))
            record = manage.start_dropbear_job(choice, surface="web")
            return self.redirect(f"/system/jobs/{record['id']}")
        parts = [urllib.parse.unquote(p) for p in path.split("/") if p]
        if len(parts) == 3 and parts[0] == "protocols" \
                and parts[1] in PROTOCOLS:
            proto, action = parts[1], parts[2]
            if action == "refresh":
                self._refresh(session, PROTOCOLS[proto][1])
                return self.redirect(f"/protocols/{proto}")
            if action == "files" and proto == "openvpn":
                quiet(manage.ensure_openvpn_client_files, manage.load_state())
                self.flash(session, "ok", "OpenVPN client files repaired.")
                return self.redirect("/protocols/openvpn")
            days = number(form, "days", "days", low=1, high=3650)
            quota = number(form, "quota", "quota", integer=False, low=0,
                           high=100000, default=0)
            limit = number(form, "limit", "limit", low=0, high=1000, default=0)
            if action == "create":
                password = form.get("password") or None
                if proto in PASSWORD_PROTOS and not password:
                    raise ValueError("choose a password for this account")
                acct = create_account(proto, (form.get("name") or "").strip(),
                                      days, quota, limit, password)
                trial = False
            elif action == "trial":
                acct, password = trial_account(proto, days, quota, limit)
                trial = True
            else:
                raise ValueError("no such action")
            session.setdefault("once", {})[f"{proto}/{acct['name']}"] = {
                "password": password, "trial": trial}
            return self.redirect(account_url(proto, acct["name"]))

        if len(parts) == 4 and parts[0] == "accounts" \
                and parts[1] in PROTOCOLS:
            proto, name, action = parts[1], parts[2], parts[3]
            kind = PROTOCOLS[proto][1]
            state = manage.load_state()
            manage.find_account(state, kind, name)   # state-only, never guess
            back = account_url(proto, name)
            if action == "refresh":
                self._refresh(session, kind)
            elif action == "renew":
                _acct, text = capture(
                    manage.renew, state, kind, name,
                    number(form, "days", "days", low=1, high=3650),
                    reset_usage=form.get("reset_usage") == "1")
                self.flash(session, "ok", f"Renewed {name}.")
                for tone, line in notices(text):
                    self.flash(session, tone, line)
            elif action == "limits":
                _acct, text = capture(
                    manage.set_limits, state, kind, name,
                    quota_gb=number(form, "quota", "quota", integer=False,
                                    low=0, high=100000),
                    ip_limit=number(form, "limit", "limit", low=0, high=1000))
                self.flash(session, "ok", "Limits saved.")
                for tone, line in notices(text):
                    self.flash(session, tone, line)
            elif action in ("unlock", "unlock-reset"):
                reset = action == "unlock-reset"
                _acct, text = capture(manage.unlock, state, kind, name,
                                      reset_usage=reset)
                self.flash(session, "ok", "Unlocked"
                           + (" · usage reset." if reset else "."))
                for tone, line in notices(text):
                    self.flash(session, tone, line)
            elif action == "lock":
                quiet(manage.lock, state, kind, name)
                self.flash(session, "ok", f"Locked {name}.")
            elif action == "kick":
                _r, text = capture(manage.kick, state, kind, name)
                self.flash(session, "ok",
                           " ".join(text.split()) or f"Kicked {name}.")
            elif action == "delete":
                quiet(manage.delete, state, kind, name)
                self.flash(session, "ok",
                           f"Deleted {PROTOCOLS[proto][0]} account {name}.")
                return self.redirect(f"/protocols/{proto}")
            else:
                raise ValueError("no such action")
            return self.redirect(back)

        if path == "/auto-reboot":
            # Auth and CSRF were checked in do_POST. Only the four
            # intervals manage.py offers, or off, ever reach it.
            choice = (form.get("interval") or "").strip()
            if choice != "off" and choice not in AUTO_REBOOT_VALUES:
                self.flash(session, "error",
                           "Pick 6h, 12h, 24h or 30d — or disable it.")
                return self.redirect("/auto-reboot")
            try:
                status = manage.auto_reboot_set(
                    None if choice == "off" else choice)
            except manage.ManageError as exc:
                self.flash(session, "error", str(exc))
                return self.redirect("/auto-reboot")
            if choice == "off":
                self.flash(session, "ok", "Auto reboot disabled. This "
                           "server only reboots when you say so.")
            else:
                nxt = status.get("next_reboot_display")
                self.flash(session, "ok",
                           f"Auto reboot: {status.get('interval_label')}"
                           + (f" · next {nxt} ({status.get('timezone')})"
                              if nxt else ""))
            if status.get("warning"):
                self.flash(session, "warn", status["warning"])
            return self.redirect("/auto-reboot")
        if path == "/expired/prune":
            _r, text = capture(manage.prune, manage.load_state())
            self.flash(session, "ok", " ".join(text.split())
                       or "Nothing expired.")
            return self.redirect("/expired")
        if len(parts) == 2 and parts[0] == "banner" \
                and parts[1] in ("set", "reset", "enable", "disable"):
            quiet(manage.banner_action, parts[1],
                  form.get("text") if parts[1] == "set" else None)
            self.flash(session, "ok", {
                "set": "Banner updated; new SSH connections see it at once.",
                "reset": "Default banner restored.",
                "enable": "Banner enabled.",
                "disable": "Banner disabled. Text kept."}[parts[1]])
            return self.redirect("/banner")
        if len(parts) == 2 and parts[0] == "dnstt" \
                and parts[1] in ("setup", "mtu", "restart", "disable"):
            state = manage.load_state()
            if parts[1] == "setup":
                quiet(manage.dnstt, state, "setup",
                      ns=(form.get("ns") or "").strip() or None,
                      tns=(form.get("tns") or "").strip() or None)
                self.flash(session, "ok", "DNSTT is up. Add the A/NS "
                           "records below, then use the nameserver and "
                           "public key in the app.")
            elif parts[1] == "mtu":
                _result, text = capture(manage.dnstt, state, "mtu",
                                        mtu=form.get("mtu"))
                self.flash(session, "ok", text.strip())
            elif parts[1] == "restart":
                quiet(manage.dnstt, state, "restart")
                self.flash(session, "ok",
                           "DNSTT and the UDP 53 multiplexer restarted.")
            else:
                quiet(manage.dnstt, state, "disable")
                self.flash(session, "ok", "DNSTT disabled. Key kept; "
                           "Hysteria on UDP 53 keeps working.")
            return self.redirect("/dnstt")
        if len(parts) == 3 and parts[:2] == ["system", "tools"]:
            return self._system_action(session, parts[2], form)
        if path == "/speedtest/run":
            # CSRF and auth were checked in do_POST. This only starts
            # the thread; the page it redirects to polls the status.
            run_id = start_speedtest()
            if run_id:
                # This session alone sees the live test and its result.
                session["speedtest_run"] = run_id
            else:
                self.flash(session, "warn", "A Speedtest is already "
                           "running in this panel — one at a time.")
            return self.redirect("/speedtest")
        if path == "/backup/create":
            saved = quiet(manage.auto_backup, manage.load_state())
            self.flash(session, "ok", f"Backup done: {saved}")
            return self.redirect("/backup")
        if path == "/backup/download":
            return self._backup_download()
        if path == "/settings":
            return self._settings(token, session, form)
        raise ValueError("no such action")

    def _system_action(self, session, tool_id, form):
        """One System & Tools POST. Auth and CSRF were checked in
        do_POST; every backend is manage.py's, state reloaded here."""
        manage.system_tool(tool_id)
        action = form.get("action") or ""
        state = manage.load_state()
        if tool_id in ("restart-services", "fix-tls-certificate",
                       "renew-tls-certificate", "clear-cache",
                       "clear-logs") and action == "start":
            record = manage.start_system_job(tool_id, surface="web")
            return self.redirect(f"/system/jobs/{record['id']}")
        if tool_id == "change-domain" and action in ("check", "start"):
            new = (form.get("domain") or "").strip()
            old = manage.check_new_domain(state, new)
            if action == "check":
                return self.send_html(_change_domain_confirm_page(
                    session, state, old, new))
            record = manage.start_system_job(
                tool_id, {"domain": new}, surface="web")
            return self.redirect(f"/system/jobs/{record['id']}")
        if tool_id == "cloudflare-dns" and action == "start":
            token = (form.get("token") or "").strip()
            if not token:
                raise ValueError("no Cloudflare token given")
            record = manage.start_secret_tool(
                tool_id,
                lambda token=token: manage.cloudflare_dns(
                    manage.load_state(), token=token, quiet=True))
            return self.redirect(f"/system/secret/{record['id']}")
        if tool_id == "ports" and action in ("open-all", "close-all",
                                             "open", "close"):
            port = ((form.get("port") or "").strip()
                    if action in ("open", "close") else None)
            with manage.system_mutation_lock():
                result = manage.change_ports(action, port)
            self.flash(session, "ok", result["message"])
            return self.redirect("/system/tools/ports")
        if tool_id == "speed-limit" and action in ("set", "clear"):
            rate = None
            if action == "set":
                try:
                    rate = float((form.get("mbps") or "").strip())
                except ValueError:
                    raise ValueError("Mbit/s must be a number")
            with manage.system_mutation_lock():
                _r, text = capture(manage.limit_speed, state, action, rate)
            self.flash(session, "ok", " ".join(text.split()))
            return self.redirect("/system/tools/speed-limit")
        if tool_id == "autokill-multi-login" and action in ("enable",
                                                            "disable"):
            with manage.system_mutation_lock():
                _r, text = capture(manage.autokill_settings, action)
            self.flash(session, "ok", " ".join(text.split()))
            return self.redirect("/system/tools/autokill-multi-login")
        if tool_id == "quic-block" and action in ("enable", "disable"):
            changed = bool(state.get("block_quic")) != (action == "enable")
            with manage.system_mutation_lock():
                on = quiet(manage.quic_block, state, action)
            self.flash(session, "ok", f"QUIC block {'ON' if on else 'OFF'}."
                       + (" Xray restarted; reconnect the VPN to test."
                          if changed else " Already in that state."))
            return self.redirect("/system/tools/quic-block")
        if tool_id == "slowdns" and action == "setup":
            ns = (form.get("ns") or "").strip()
            password = form.get("password") or ""
            record = manage.start_secret_tool(
                tool_id,
                lambda password=password: manage.slowdns(
                    manage.load_state(), "setup", ns=ns,
                    password=password))
            return self.redirect(f"/system/secret/{record['id']}")
        if tool_id == "update-script" and action == "check":
            return self.send_html(_update_check_page(
                session, state, manage.update_status(state)))
        if tool_id == "update-script" and action == "previous":
            return self.send_html(_update_previous_page(
                session, state, manage.update_status(state)))
        if tool_id == "update-script" and action == "download":
            # Version and action enum only; any URL, ref or commit a
            # form might carry is never even read.
            return self.send_html(_update_download_page(
                session, state, manage.download_release(
                    (form.get("version") or "").strip(),
                    (form.get("release_action") or "").strip(), state)))
        if tool_id == "update-script" and action == "run":
            confirm = form.get("confirm") or ""
            if confirm not in ("RUN", "ROLLBACK"):
                raise ValueError("update cancelled: type the word shown "
                                 "to install that exact file")
            digest = (form.get("sha256") or "").strip()
            # The word this file needs comes from its re-verified
            # server-side metadata, never from the form.
            info = manage.downloaded_release(digest)
            if confirm != info["confirm"]:
                raise ValueError(f"update cancelled: type "
                                 f"{info['confirm']} to install that "
                                 f"exact file")
            record = manage.start_system_job(
                tool_id, {"sha256": digest}, surface="web")
            return self.redirect(f"/system/jobs/{record['id']}")
        if tool_id == "uninstall" and action == "start":
            if (form.get("confirm") or "") != "DELETE":
                raise ValueError("uninstall cancelled: type DELETE to "
                                 "go ahead")
            if not check_credentials(session.get("username") or "",
                                     form.get("current_password") or ""):
                raise ValueError("current password is wrong")
            manage.start_system_job(tool_id, surface="web")
            # Rendered, not redirected: in a few seconds there is no
            # panel to redirect to.
            return self.send_html(_system_card(
                session, state, tool_id,
                '<div class="card"><p><b>Uninstalling now.</b> This '
                'panel will stop and there will be no completion page. '
                'Root SSH and packages stay.</p>'
                f'<p>Log on the server: '
                f'<code>{e(manage.UNINSTALL_LOG_PATH)}</code></p></div>'))
        raise ValueError("no such action")

    def _backup_download(self):
        state = manage.load_state()
        os.makedirs(manage.ETC_DIR, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=manage.ETC_DIR,
                                   prefix=".web-panel-backup-",
                                   suffix=".json")
        os.close(fd)
        try:
            quiet(manage.backup, state, tmp)
            with open(tmp, "rb") as fh:
                body = fh.read()
        finally:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
        stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
        filename = f"vps-autoscript-backup-{stamp}.json"
        self._headers(200, "application/json", len(body), (
            ("Content-Disposition", f'attachment; filename="{filename}"'),))
        self.wfile.write(body)

    def _settings(self, token, session, form):
        data = _read_auth()
        if data is None or not check_credentials(
                data["username"], form.get("current_password") or ""):
            raise ValueError("current password is wrong")
        new_password = form.get("new_password") or ""
        if new_password and new_password != (form.get("confirm_password")
                                             or ""):
            raise ValueError("new passwords do not match")
        username = set_credentials(
            form.get("username") or "",
            new_password or form.get("current_password") or "")
        SESSIONS.drop_others(token)
        session["username"] = username
        session["auth"] = _auth_fingerprint()
        session["csrf"] = secrets.token_urlsafe(32)
        self.flash(session, "ok", "Panel login saved. Other sessions were "
                   "logged out.")
        return self.redirect("/settings")

    def do_PUT(self):
        self._headers(405, length=0, extra=(("Allow", "GET, POST"),))

    do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = do_PUT


# --------------------------------------------------------------------------
# Server and CLI
# --------------------------------------------------------------------------

class PanelServer(ThreadingHTTPServer):
    daemon_threads = True
    tls_context = None

    def handle_error(self, request, client_address):
        # A browser that hung up, or an oversized body we refused to read,
        # is not a journal traceback.
        if not isinstance(sys.exc_info()[1],
                          (BrokenPipeError, ConnectionResetError,
                           ssl.SSLError, TimeoutError)):
            super().handle_error(request, client_address)

    # Chrome opens several connections at once, some speculative and
    # idle; a small listen backlog drops the real ones behind them.
    request_queue_size = 128

    def process_request(self, sock, addr):
        """Handle each connection in its own thread from the start.

        The first-byte peek and the TLS handshake used to run in
        get_request(), i.e. in the single accept loop: one slow,
        stalled or speculative preconnect client (common from a phone
        browser, worse through a VPN tunnel) blocked every other
        panel connection behind its handshake timeout, so the panel
        appeared not to load. Now only accept() runs in the loop."""
        thread = threading.Thread(
            target=self._process_request_thread, args=(sock, addr),
            daemon=True)
        thread.start()

    def _process_request_thread(self, sock, addr):
        try:
            prepared = self._prepare_request(sock, addr)
        except (ConnectionResetError, ssl.SSLError, OSError):
            return  # redirected plain HTTP, or a dead/stalled client
        if prepared is None:
            return
        wrapped, addr = prepared
        self.process_request_thread(wrapped, addr)

    def _prepare_request(self, sock, addr):
        """With TLS on, peek the first byte: a TLS ClientHello (0x16)
        is wrapped as before, while a plain HTTP request (Chrome
        guessing http:// for host:2083) gets a 302 to the same
        host/path over HTTPS instead of an empty reply. NO_TLS
        loopback mode is plain HTTP on purpose. Runs in the
        connection's own thread, never in the accept loop."""
        if addr and isinstance(addr[0], str) \
                and addr[0].startswith("::ffff:"):
            addr = (addr[0][7:],) + addr[1:]
        if self.tls_context is None:
            return sock, addr
        sock.settimeout(10)
        try:
            first = sock.recv(1, socket.MSG_PEEK)
        except OSError:
            sock.close()
            raise
        if first == b"\x16":
            try:
                wrapped = self.tls_context.wrap_socket(
                    sock, server_side=True)
            except (ssl.SSLError, OSError):
                with contextlib.suppress(OSError):
                    sock.close()
                raise
            wrapped.settimeout(None)
            return wrapped, addr
        try:
            self._redirect_plain_http(sock)
        finally:
            with contextlib.suppress(OSError):
                sock.close()
        raise ConnectionResetError("plain HTTP redirected to HTTPS")

    def _redirect_plain_http(self, sock):
        data = b""
        while b"\r\n\r\n" not in data and len(data) < 16384:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
        lines = data.decode("iso-8859-1", "replace").split("\r\n")
        parts = lines[0].split(" ") if lines else []
        target = parts[1] if len(parts) > 1 else "/"
        if not target.startswith("/") or "\\" in target \
                or any(ord(c) < 33 for c in target):
            target = "/"
        host = ""
        for line in lines[1:]:
            if line.lower().startswith("host:"):
                host = line[5:].strip()
                break
        host = re.sub(r":\d+$", "", host).strip("[]")
        if not re.match(r"^[A-Za-z0-9._-]+$", host or ""):
            host = _domain() or "localhost"
        if ":" in host:  # bare IPv6 literal needs brackets
            host = f"[{host}]"
        port = self.server_address[1]
        location = f"https://{host}" + ("" if port == 443
                                         else f":{port}") + target
        body = (f"<!doctype html><title>Redirect</title>"
                f'<a href="{location}">Continue to HTTPS</a>')
        sock.sendall(
            f"HTTP/1.1 302 Found\r\nLocation: {location}\r\n"
            f"Content-Type: text/html; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Connection: close\r\n\r\n{body}".encode())


class PanelServer6(PanelServer):
    address_family = socket.AF_INET6


def make_server(bind=None, port=None, no_tls=None):
    bind = PANEL_BIND if bind is None else bind
    port = PANEL_PORT if port is None else port
    no_tls = NO_TLS if no_tls is None else no_tls
    if no_tls and bind not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("VPS_AUTOSCRIPT_PANEL_NO_TLS=1 is loopback only; "
                         f"refusing plain HTTP on {bind}")
    if bind == "0.0.0.0":
        # Dual-stack where IPv6 exists (V6ONLY off), IPv4-only boxes
        # fall back to the old bind; an explicit bind is respected.
        try:
            server = PanelServer6(("::", port), PanelHandler,
                                  bind_and_activate=False)
            server.socket.setsockopt(socket.IPPROTO_IPV6,
                                     socket.IPV6_V6ONLY, 0)
            server.server_bind()
            server.server_activate()
        except OSError:
            with contextlib.suppress(Exception):
                server.server_close()
            server = PanelServer((bind, port), PanelHandler)
    elif ":" in bind:
        server = PanelServer6((bind, port), PanelHandler)
    else:
        server = PanelServer((bind, port), PanelHandler)
    server.tls = not no_tls
    if not no_tls:
        cert = f"{manage.TLS_DIR}/fullchain.pem"
        key = f"{manage.TLS_DIR}/privkey.pem"
        if not (os.path.isfile(cert) and os.path.isfile(key)):
            server.server_close()
            raise ValueError(f"TLS certificate missing ({cert} / {key}); "
                             "rerun the installer or fix the certificate "
                             "before starting the web panel")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(cert, key)
        server.tls_context = context
    return server


def serve():
    if not is_configured():
        ensure_setup_code()   # first visit needs a code to check against;
        # never printed here, so it cannot land in the journal
    try:
        server = make_server()
    except (ValueError, OSError, ssl.SSLError) as exc:
        print(f"web panel cannot start: {exc}", file=sys.stderr)
        return 1
    scheme = "http" if NO_TLS else "https"
    print(f"vps-autoscript web panel on {scheme}://{PANEL_BIND}:{PANEL_PORT}/",
          flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def _domain():
    try:
        return manage.load_state().get("domain") or ""
    except Exception:
        return ""


def status():
    data = _read_auth()
    domain = _domain()
    print(f"web panel: {'configured' if data else 'not configured'}")
    if data:
        print(f"username: {data['username']}")
    print(f"url: {panel_url(domain) if domain else f'https://<domain>:{PANEL_PORT}/'}")
    print(f"port: {PANEL_PORT}")
    print(f"credentials: {AUTH_PATH}")
    if not data:
        print(f"setup code: {ensure_setup_code()}")
        print("open the URL above and create the admin account with that "
              "one-time code (or: web_panel.py set-password)")
    return 0


def set_password_cli(username=None):
    if not username:
        username = input("Panel username [admin]: ").strip() or "admin"
    password = getpass.getpass("Panel password (10+ characters): ")
    again = getpass.getpass("Repeat panel password: ")
    if password != again:
        print("passwords do not match; nothing saved", file=sys.stderr)
        return 1
    try:
        saved = set_credentials(username, password)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    domain = _domain()
    print(f"web panel login saved for {saved} ({AUTH_PATH}, scrypt, 0600)")
    if domain:
        print(panel_url(domain))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="vps-autoscript admin web panel (HTTPS, manage.py "
                    "accounts, no default password)")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("serve", help="serve the panel (the default)")
    setup = sub.add_parser("set-password",
                           help="set or replace the panel login")
    setup.add_argument("--username",
                       help="panel username (prompted, default admin)")
    sub.add_parser("status", help="configured or not, and the URL")
    sub.add_parser("clear-credentials",
                   help="remove the panel login, mint a new setup code")
    sub.add_parser("setup-code",
                   help="print the pending one-time setup code")
    args = parser.parse_args(argv)
    if args.command == "set-password":
        return set_password_cli(args.username)
    if args.command == "status":
        return status()
    if args.command == "setup-code":
        code = ensure_setup_code()
        if code:
            print(code)
        return 0 if code else 1
    if args.command == "clear-credentials":
        print("web panel credentials removed; a fresh one-time setup "
              "code is ready (menu web-panel status shows it)"
              if clear_credentials() else
              "web panel had no credentials; a fresh one-time setup "
              "code is ready (menu web-panel status shows it)")
        return 0
    return serve()


if __name__ == "__main__":
    raise SystemExit(main())
