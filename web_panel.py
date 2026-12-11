#!/usr/bin/env python3
"""Admin web panel for vps-autoscript, on HTTPS port 2083 by default.

Original code, Python standard library only: no framework, no CDN, no
external font or script, and no static directory to mis-serve. Every page
is rendered here with embedded CSS/JS, and every account or service action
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
*{box-sizing:border-box}html{color-scheme:dark}
body{margin:0;font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;background:#070a12;color:#e8ecf6}
body:before{content:"";position:fixed;inset:0;pointer-events:none;background:radial-gradient(720px 420px at 12% -8%,rgba(0,229,255,.14),transparent 65%),radial-gradient(760px 460px at 92% 0,rgba(140,82,255,.15),transparent 65%),linear-gradient(180deg,#090d18,#06080f)}
a{color:#54e3ff;text-decoration:none}a:hover{text-decoration:underline}
.shell{position:relative;display:grid;grid-template-columns:238px minmax(0,1fr);min-height:100vh}
.side{position:sticky;top:0;height:100vh;padding:22px 16px;border-right:1px solid rgba(148,170,220,.14);background:rgba(8,11,20,.82);backdrop-filter:blur(14px);overflow:auto}
.brand{display:flex;gap:11px;align-items:center;padding:2px 6px 20px}
.mark{width:38px;height:38px;border-radius:12px;display:grid;place-items:center;font-weight:900;color:#061018;background:linear-gradient(135deg,#00e5ff,#8c52ff);box-shadow:0 8px 26px rgba(0,190,255,.25)}
.brand b{display:block;letter-spacing:.08em;font-size:13px}.brand small{color:#8d99b5}
.navlabel{margin:18px 8px 7px;color:#66738f;font-size:11px;font-weight:800;letter-spacing:.16em;text-transform:uppercase}
.nav{display:grid;gap:3px}.nav a{display:flex;align-items:center;gap:10px;padding:9px 10px;border-radius:11px;color:#b9c3d9;font-weight:600}
.nav a:hover{background:rgba(120,150,220,.09);text-decoration:none;color:#fff}
.nav a.on{background:linear-gradient(90deg,rgba(0,229,255,.16),rgba(140,82,255,.12));color:#fff;box-shadow:inset 0 0 0 1px rgba(84,227,255,.18)}
.nav i{font-style:normal;width:20px;text-align:center;color:#54e3ff}.nav em{margin-left:auto;font-style:normal;color:#7d8aa7;font-size:12px}
.main{min-width:0;padding:28px clamp(16px,3.4vw,42px) 54px;max-width:1320px;width:100%;margin:0 auto}
.top{display:flex;justify-content:space-between;gap:18px;align-items:flex-start;margin-bottom:22px}
.eyebrow{color:#54e3ff;font-size:11px;font-weight:900;letter-spacing:.18em;text-transform:uppercase}
h1{font-size:clamp(27px,4vw,40px);line-height:1.08;margin:5px 0 7px;letter-spacing:-.035em}
h2{font-size:18px;margin:0 0 5px;letter-spacing:-.015em}h3{font-size:15px;margin:0}
.lede,.muted{color:#94a1bc}.lede{margin:0;max-width:760px}
.userbox{display:flex;gap:9px;align-items:center;white-space:nowrap}.avatar{width:34px;height:34px;border-radius:50%;display:grid;place-items:center;background:#17213a;border:1px solid #2b3b61;font-weight:800}
.grid{display:grid;gap:16px}.cols2{grid-template-columns:repeat(2,minmax(0,1fr))}.cols3{grid-template-columns:repeat(3,minmax(0,1fr))}.cols4{grid-template-columns:repeat(4,minmax(0,1fr))}
.card{background:linear-gradient(180deg,rgba(20,28,48,.88),rgba(11,16,29,.92));border:1px solid rgba(148,170,220,.15);border-radius:19px;padding:19px;box-shadow:0 18px 45px rgba(0,0,0,.22)}
.cardhead{display:flex;justify-content:space-between;gap:14px;align-items:flex-start;margin-bottom:15px}
.stat{font-size:30px;font-weight:850;letter-spacing:-.04em;line-height:1.1}.stat small{font-size:13px;color:#8d99b5;letter-spacing:0}
.label{color:#7d8aa7;font-size:11px;font-weight:850;letter-spacing:.14em;text-transform:uppercase;margin-bottom:8px}
.bar{height:9px;border-radius:99px;background:#1a243c;overflow:hidden;margin-top:11px}
.bar span{display:block;height:100%;border-radius:99px;background:linear-gradient(90deg,#00c9a7,#00e5ff)}
.bar.warn span{background:linear-gradient(90deg,#ffb300,#ffd600)}.bar.bad span{background:linear-gradient(90deg,#ff416c,#ff6b35)}
.bar.unlimited span{width:100%;background:repeating-linear-gradient(115deg,rgba(84,227,255,.42) 0 8px,rgba(140,82,255,.18) 8px 16px)}
.quota-top{display:flex;justify-content:space-between;gap:12px;align-items:baseline}.quota-top span{color:#94a1bc;font-size:12.5px;text-align:right}
.quota .bar{margin-top:7px}.quota.compact strong{font-size:13.5px}.quota.compact .bar{height:7px}
.services{display:grid;grid-template-columns:repeat(auto-fit,minmax(138px,1fr));gap:9px}
.service{display:flex;gap:9px;align-items:center;padding:10px 11px;border-radius:12px;background:rgba(7,11,20,.55);border:1px solid rgba(148,170,220,.1);font-weight:650}
.dot{width:9px;height:9px;border-radius:50%;background:#5c6882;flex:none}.dot.green{background:#00e676;box-shadow:0 0 12px rgba(0,230,118,.65)}.dot.amber{background:#ffd600;box-shadow:0 0 12px rgba(255,214,0,.5)}.dot.red{background:#ff5252;box-shadow:0 0 12px rgba(255,82,82,.55)}
.proto{display:block;color:inherit;transition:.16s}.proto:hover{transform:translateY(-2px);text-decoration:none;border-color:rgba(84,227,255,.42)}
.proto .glyph{font-size:22px;color:#54e3ff}.proto p{color:#8d99b5;margin:4px 0 16px;font-size:13px}
.btn,button.btn{display:inline-flex;align-items:center;justify-content:center;gap:7px;border:1px solid rgba(148,170,220,.22);background:#16203a;color:#e8ecf6;border-radius:11px;padding:9px 14px;font:inherit;font-weight:750;cursor:pointer}
.btn:hover{border-color:rgba(84,227,255,.55);text-decoration:none}.btn.primary{background:linear-gradient(135deg,#00b8d9,#7047e8);border:0;color:white}.btn.danger{background:rgba(255,65,108,.13);border-color:rgba(255,82,82,.38);color:#ff9db1}.btn.ghost{background:transparent}
.mini{border:1px solid rgba(148,170,220,.2);background:#131d33;color:#b9c3d9;border-radius:8px;padding:3px 9px;font:inherit;font-size:12px;font-weight:750;cursor:pointer}
.actions{display:flex;flex-wrap:wrap;gap:9px;align-items:center}.actions form{display:inline}
.field{display:grid;gap:6px;margin-bottom:13px}.field>span{font-size:12.5px;font-weight:800;color:#b9c3d9}.field small{color:#74819e}
input,textarea,select{width:100%;border:1px solid #263554;background:#080d18;color:#f2f5ff;border-radius:11px;padding:10px 12px;font:inherit;outline:none}
input:focus,textarea:focus,select:focus{border-color:#00b8d9;box-shadow:0 0 0 3px rgba(0,229,255,.13)}
textarea{min-height:300px;resize:vertical;font:13px/1.55 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
.formgrid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0 13px}.check{display:flex;gap:9px;align-items:center;color:#b9c3d9;margin:4px 0 14px}.check input{width:auto}
.flash{border-radius:14px;padding:12px 15px;margin-bottom:14px;border:1px solid}.flash.ok{background:rgba(0,230,118,.09);border-color:rgba(0,230,118,.32)}.flash.warn{background:rgba(255,214,0,.09);border-color:rgba(255,214,0,.34)}.flash.error{background:rgba(255,65,108,.1);border-color:rgba(255,82,82,.4)}
.tablewrap{overflow:auto;border:1px solid rgba(148,170,220,.13);border-radius:16px}
table{width:100%;border-collapse:collapse;min-width:760px}th{text-align:left;color:#74819e;font-size:11px;letter-spacing:.12em;text-transform:uppercase;padding:12px 14px;background:rgba(7,11,20,.7)}
td{padding:13px 14px;border-top:1px solid rgba(148,170,220,.09);vertical-align:middle}tr:hover td{background:rgba(84,227,255,.025)}
td .quota{min-width:190px}.name{font-weight:850;color:#fff}.sub{color:#7d8aa7;font-size:12.5px}
.pill{display:inline-block;border-radius:99px;padding:3px 9px;font-size:11px;font-weight:900;letter-spacing:.04em}.pill.good{background:rgba(0,230,118,.12);color:#62f0a4}.pill.bad{background:rgba(255,82,82,.13);color:#ff9d9d}.pill.dim{background:#1a243c;color:#94a1bc}
.kv{display:grid;grid-template-columns:minmax(120px,.75fr) minmax(0,1.5fr);gap:16px;padding:9px 0;border-bottom:1px solid rgba(148,170,220,.09)}
.kv span{color:#7d8aa7}.kv strong{overflow-wrap:anywhere}
.copy{background:#070b14;border:1px solid rgba(148,170,220,.14);border-radius:13px;padding:11px 12px;margin-top:10px}
.copy-head{display:flex;justify-content:space-between;gap:10px;color:#94a1bc;font-size:12px;font-weight:800;margin-bottom:7px}.copy-actions{display:flex;gap:6px}
code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}.copy code{display:block;overflow-wrap:anywhere;color:#9cecff;font-size:12.5px}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#070b14;border:1px solid rgba(148,170,220,.13);border-radius:13px;padding:14px;color:#c5d0e8;font-size:12.5px}
.search{display:flex;gap:9px;min-width:min(360px,100%)}.empty{padding:34px;text-align:center;color:#8d99b5}
.login{position:relative;min-height:100vh;display:grid;place-items:center;padding:20px}.loginbox{width:min(430px,100%)}
.loginbox .card{padding:28px}.loginbox .brand{padding:0 0 22px}.loginbox .btn{width:100%;padding:12px}
.once{border-color:rgba(255,214,0,.42);background:linear-gradient(180deg,rgba(54,43,8,.72),rgba(20,18,10,.9))}
.section{margin-top:16px}.split{display:grid;grid-template-columns:minmax(0,1.35fr) minmax(300px,.75fr);gap:16px;align-items:start}
.foot{color:#5f6c88;font-size:12px;margin-top:28px}
.credit{text-align:center;color:#7d8aa7;font-size:12.5px;line-height:1.8;margin-top:14px;overflow-wrap:anywhere}
.credit a{color:#9cecff;font-weight:700;text-decoration:none}.credit a:hover{text-decoration:underline}
@property --p{syntax:"<number>";inherits:false;initial-value:0}
.gauges{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:18px;justify-items:center;padding:8px 0 2px}
.gauge-wrap{text-align:center}.gauge-wrap .label{margin:13px 0 0}
.gauge{--p:0;position:relative;width:198px;height:198px;border-radius:50%;display:grid;place-items:center;background:conic-gradient(from -90deg,var(--c1) 0,var(--c2) calc(var(--p)*1%),#1a243c calc(var(--p)*1%));box-shadow:0 14px 38px rgba(0,0,0,.35),inset 0 0 0 1px rgba(148,170,220,.14);transition:--p .45s ease}
.gauge:before{content:"";position:absolute;inset:14px;border-radius:50%;background:linear-gradient(180deg,#0d1426,#080c16);border:1px solid rgba(148,170,220,.12)}
.gauge.down{--c1:#00c9a7;--c2:#00e5ff}.gauge.up{--c1:#7047e8;--c2:#c084fc}
.gauge-inner{position:relative;text-align:center;padding:0 12px}
.gauge-inner b{display:block;font-size:37px;font-weight:880;letter-spacing:-.045em;line-height:1.05}
.gauge-inner span{color:#8d99b5;font-size:12px;font-weight:800;letter-spacing:.12em;text-transform:uppercase}
.speedrun{display:flex;gap:14px;align-items:center}
.spinner{width:20px;height:20px;flex:none;border-radius:50%;border:3px solid rgba(84,227,255,.2);border-top-color:#54e3ff;animation:spin .8s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
@media(prefers-reduced-motion:reduce){.spinner{animation:none}.gauge,.speedprogress .bar span{transition:none}}
.speedlive-head{display:flex;gap:14px;align-items:center}
.speedmeta{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px;margin:16px 0 4px}
.speedmeta>div{background:rgba(7,11,20,.55);border:1px solid rgba(148,170,220,.11);border-radius:13px;padding:11px 13px;min-width:0}
.speedmeta .label{margin-bottom:4px}.speedmeta b{font-size:18px;letter-spacing:-.02em}.speedmeta small{color:#8d99b5}
.speedprogress{margin-top:16px}.speedprogress-top{display:flex;justify-content:space-between;gap:12px;align-items:baseline;color:#94a1bc}
.speedprogress-top b{color:#e8ecf6;font-size:18px}.speedprogress .bar{height:12px;margin-top:7px}.speedprogress .bar span{transition:width .45s ease}
.gaugescale{text-align:center;color:#66738f;font-size:12px;margin-top:10px}
.speedstrip{display:flex;flex-wrap:wrap;gap:14px;align-items:center;justify-content:space-between}
.speednums{display:flex;flex-wrap:wrap;gap:8px 26px;align-items:baseline}
.speednums b{font-size:22px;letter-spacing:-.03em}.speednums span{color:#8d99b5;font-size:12.5px}
button.btn:disabled{opacity:.55;cursor:not-allowed}
.terms{color:#5f6c88;font-size:12px;margin-top:14px}
@media(max-width:640px){.gauges{grid-template-columns:1fr}.speedmeta{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:1050px){.cols4{grid-template-columns:repeat(2,1fr)}.cols3{grid-template-columns:repeat(2,1fr)}.split{grid-template-columns:1fr}}
@media(max-width:780px){.shell{display:block}.side{position:relative;height:auto;padding:14px}.side .brand{padding-bottom:10px}.navlabel{display:none}.nav{display:flex;overflow:auto;padding-bottom:5px}.nav a{white-space:nowrap}.nav em{display:none}.main{padding-top:20px}.cols2,.cols3,.cols4,.formgrid{grid-template-columns:1fr}.top{display:block}.userbox{margin-top:14px}.search{min-width:0}}
"""

JS = """
document.addEventListener('click',function(ev){
 var b=ev.target.closest('[data-copy]'); if(!b)return;
 var el=document.getElementById(b.getAttribute('data-copy')); if(!el)return;
 var text=el.textContent;
 function done(){var old=b.textContent;b.textContent='Copied';setTimeout(function(){b.textContent=old},1400)}
 if(navigator.clipboard&&window.isSecureContext){navigator.clipboard.writeText(text).then(done)}
 else{var t=document.createElement('textarea');t.value=text;t.style.position='fixed';t.style.opacity='0';
  document.body.appendChild(t);t.select();try{document.execCommand('copy');done()}finally{t.remove()}}
});
document.addEventListener('submit',function(ev){
 var m=ev.target.getAttribute('data-confirm');
 if(m&&!window.confirm(m))ev.preventDefault();
});
var s=document.querySelector('[data-live-search]');
if(s){s.addEventListener('input',function(){var q=s.value.toLowerCase();
 document.querySelectorAll('[data-search]').forEach(function(r){
  r.style.display=r.getAttribute('data-search').toLowerCase().includes(q)?'':'none'})})}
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
"""


FOOTER_CREDIT = (
    '<div class="credit">© 2026 <a href="https://github.com/techclin" '
    'target="_blank" rel="noopener noreferrer">techclin</a><br>'
    'Telegram: <a href="https://t.me/+KfbiD7eYYME5Y2Y0" '
    'target="_blank" rel="noopener noreferrer">'
    'https://t.me/+KfbiD7eYYME5Y2Y0</a></div>')


def page(session, title, body, active="", state=None, eyebrow="VPS Autoscript",
         lede=""):
    flashes = session.pop("flash", []) if session else []
    flash_html = "".join(f'<div class="flash {e(kind)}">{e(text)}</div>'
                         for kind, text in flashes)
    counts = {}
    if state:
        try:
            raw = manage._account_counts(state)
            counts = {p: raw[PROTOCOLS[p][1]] for p in PROTOCOLS}
        except Exception:
            counts = {}
    def nav_link(href, glyph, label, key, count=None):
        return (f'<a href="{e(href)}" class="{"on" if active == key else ""}">'
                f'<i>{e(glyph)}</i>{e(label)}'
                + (f'<em>{e(count)}</em>' if count is not None else "") + "</a>")
    nav = [nav_link("/", "◉", "Dashboard", "dashboard"),
           nav_link("/online", "●", "Online now", "online"),
           nav_link("/expired", "◷", "Expired", "expired")]
    protos = [nav_link(f"/protocols/{p}", spec[3], spec[0], p, counts.get(p))
              for p, spec in PROTOCOLS.items()]
    tools = [nav_link("/dnstt", "≋", "DNSTT setup", "dnstt-setup"),
             nav_link("/banner", "▤", "Banner", "banner"),
             nav_link("/system", "⚙", "System", "system"),
             nav_link("/speedtest", "⚡", "Speedtest", "speedtest"),
             nav_link("/backup", "▣", "Backup", "backup"),
             nav_link("/settings", "⚿", "Settings", "settings")]
    user = session.get("username") if session else ""
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>{e(title)} · vps-autoscript</title><style>{CSS}</style></head>
<body><div class="shell">
<aside class="side">
 <div class="brand"><div class="mark">V</div><div><b>VPS AUTOSCRIPT</b>
 <small>premium tunnel panel</small></div></div>
 <div class="navlabel">Overview</div><nav class="nav">{''.join(nav)}</nav>
 <div class="navlabel">Protocols</div><nav class="nav">{''.join(protos)}</nav>
 <div class="navlabel">Server</div><nav class="nav">{''.join(tools)}</nav>
</aside>
<main class="main">
 <div class="top"><div><div class="eyebrow">{e(eyebrow)}</div>
 <h1>{e(title)}</h1>{f'<p class="lede">{e(lede)}</p>' if lede else ''}</div>
 <div class="userbox"><div class="avatar">{e((user or '?')[:1].upper())}</div>
 <div><b>{e(user)}</b><div class="sub">administrator</div></div>
 <form method="post" action="/logout">{csrf_field(session)}
 <button class="btn ghost">Log out</button></form></div></div>
 {flash_html}{body}
 <div class="foot">manage.py is the source of truth — terminal, Telegram and
 web all use the same accounts, quotas and service logic.</div>
 {FOOTER_CREDIT}
</main></div><script>{JS}</script></body></html>"""


def setup_page(session, error=""):
    inner = f"""<h1>Create admin account</h1>
<p class="lede" style="margin-bottom:20px">First visit — there is no
default password. Enter the one-time setup code shown at the end of the
install (or in <code>menu</code> → <b>14 Web Panel</b>), then choose your
own login. The code stops working the moment this succeeds.</p>
{f'<div class="flash error">{e(error)}</div>' if error else ''}
<form method="post" action="/setup">{csrf_field(session)}
{field('One-time setup code', 'setup_code', required=True, hint='XXXX-XXXX-XXXX · menu 14 shows it', attrs='autocomplete="one-time-code" autofocus autocapitalize="characters" spellcheck="false"')}
{field('Username', 'username', required=True, attrs='autocomplete="username"')}
{field('Password', 'password', kind='password', required=True, hint='10+ characters — this panel manages every account', attrs='autocomplete="new-password"')}
{field('Confirm password', 'confirm_password', kind='password', required=True, attrs='autocomplete="new-password"')}
<button class="btn primary">Create admin account</button></form>
<p class="muted">Prefer the terminal? <code>menu web-panel setup</code>
does the same thing.</p>"""
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>Create admin account · vps-autoscript</title><style>{CSS}</style></head>
<body><div class="login"><div class="loginbox"><div class="card">
<div class="brand"><div class="mark">V</div><div><b>VPS AUTOSCRIPT</b>
<small>premium tunnel panel</small></div></div>{inner}
</div>{FOOTER_CREDIT}</div></div></body></html>"""


def login_page(session, error=""):
    configured = is_configured()
    if configured:
        inner = f"""<h1>Welcome back</h1>
<p class="lede" style="margin-bottom:20px">Sign in to manage accounts,
quotas and tunnels.</p>
{f'<div class="flash error">{e(error)}</div>' if error else ''}
<form method="post" action="/login">{csrf_field(session)}
{field('Username', 'username', required=True, attrs='autocomplete="username" autofocus')}
{field('Password', 'password', kind='password', required=True, attrs='autocomplete="current-password"')}
<button class="btn primary">Sign in</button></form>"""
    else:
        return setup_page(session, error)
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>Sign in · vps-autoscript</title><style>{CSS}</style></head>
<body><div class="login"><div class="loginbox"><div class="card">
<div class="brand"><div class="mark">V</div><div><b>VPS AUTOSCRIPT</b>
<small>premium tunnel panel</small></div></div>{inner}
</div>{FOOTER_CREDIT}</div></div></body></html>"""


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


def dashboard_page(session, state):
    ram_used, ram_total, disk = resources()
    cpu = cpu_percent()
    cert = manage._cert_days()
    traffic = manage._vnstat_totals()
    counts = manage._account_counts(state)
    online = manage._online_count(state)
    states = manage._service_states(state)
    os_release = manage._read_kv_file("/etc/os-release", "=")
    if traffic:
        traffic_html = (f'<div class="stat">{e(manage.format_bytes(traffic[0] + traffic[1]))}</div>'
                        f'<div class="muted">today · ↓ {e(manage.format_bytes(traffic[0]))} '
                        f'↑ {e(manage.format_bytes(traffic[1]))}<br>month · '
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
    cards = f"""
<div class="grid cols4">
 <div class="card"><div class="label">CPU</div>
  <div class="stat">{'—' if cpu is None else f'{cpu * 100:.0f}<small>%</small>'}</div>
  {bar_html(cpu or 0, 'CPU usage')}
  <div class="muted" style="margin-top:9px">{e(manage._cpu_model())} ×{os.cpu_count() or 1}<br>
  load {', '.join(f'{n:.2f}' for n in os.getloadavg())}</div></div>
 <div class="card"><div class="label">Memory</div>
  <div class="stat">{e(manage._compact_bytes(ram_used))}<small> / {e(manage._compact_bytes(ram_total))}</small></div>
  {bar_html(ram_used / ram_total if ram_total else 0, 'Memory usage')}
  <div class="muted" style="margin-top:9px">{ram_used / ram_total * 100 if ram_total else 0:.0f}% used</div></div>
 <div class="card"><div class="label">Disk</div>
  <div class="stat">{e(manage._compact_bytes(disk.used))}<small> / {e(manage._compact_bytes(disk.total))}</small></div>
  {bar_html(disk.used / disk.total if disk.total else 0, 'Disk usage')}
  <div class="muted" style="margin-top:9px">{e(manage.format_bytes(disk.free))} free</div></div>
 <div class="card"><div class="label">Traffic</div>{traffic_html}</div>
</div>"""
    green = sum(1 for v in states.values() if v == "green")
    services = "".join(
        f'<div class="service"><span class="dot {e(value or "")}"></span>'
        f'{e(label)}</div>' for label, value in states.items())
    proto_cards = []
    for proto, (label, kind, note, glyph) in PROTOCOLS.items():
        proto_cards.append(f"""<a class="card proto" href="/protocols/{e(proto)}">
<div class="glyph">{e(glyph)}</div><h2>{e(label)}</h2><p>{e(note)}</p>
<div class="stat">{counts[kind]}<small> account(s)</small></div>
{'<div class="sub">shared SSH accounts</div>' if proto in ('dnstt', 'openvpn') else ''}
</a>""")
    body = cards + f"""
<div class="grid cols3 section">
 <div class="card"><div class="label">Server</div>{kv_rows([
    ('Domain', state.get('domain')), ('IPv4', manage.server_ipv4() or 'unknown'),
    ('OS', os_release.get('PRETTY_NAME', 'unknown')),
    ('Kernel', os.uname().release), ('Uptime', manage._human_uptime()),
    ('Time', datetime.datetime.now().strftime('%a %d %b %Y · %H:%M'))])}</div>
 <div class="card"><div class="label">Online now</div>
  <div class="stat">{online}</div><p class="muted">SSH/OpenVPN sessions,
  recent Xray users and Hysteria devices.</p>
  <a class="btn" href="/online">Check login</a></div>
 <div class="card"><div class="label">Certificate</div>
  <div class="stat">{e(cert_text)}</div>
  <p class="muted">{'TLS certificate expiry could not be read.' if cert is None else 'left on the TLS certificate this panel and the tunnels share.'}</p>
  <a class="btn" href="/system">System status</a></div>
</div>
{_speedtest_strip()}
<div class="card section"><div class="cardhead"><div><h2>Services</h2>
<div class="muted">Green means running and its key ports listening — not
just a systemd word.</div></div><span class="pill {'good' if green == len(states) else 'dim'}">
{green}/{len(states)} healthy</span></div>
<div class="services">{services}</div></div>
<div class="cardhead section"><div><h2>Protocols</h2>
<div class="muted">DNSTT and OpenVPN share the SSH accounts.</div></div></div>
<div class="grid cols4">{''.join(proto_cards)}</div>"""
    return page(session, "Dashboard", body, "dashboard", state,
                lede=f"{state.get('domain', '')} · everything the terminal "
                     "menu can do, in the browser.")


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
                  ("Upstream", "Dropbear 127.0.0.1:143"),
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
                  ("Any payload", "YES — any method/path/Host, any blocks"),
                  ("Host / SNI", f"{domain} (or any value, payload mode)"),
                  ("OpenVPN", "TCP + UDP 1194 · WS path /ovpn-ws"),
                  ("UDP gateway", "127.0.0.1:7100 / 7200 / 7300 (in tunnel)"),
                  ("SOCKS5", "1080 (same username/password)")]
        url = manage.download_url(state)
        if url:
            links = [("OpenVPN client files", url, url),
                     ("OpenVPN UDP profile", url + "client-udp.ovpn",
                      url + "client-udp.ovpn"),
                     ("OpenVPN TCP profile", url + "client-tcp.ovpn",
                      url + "client-tcp.ovpn")]
        notes += [f"Example payload: GET / HTTP/1.1[crlf]Host: {domain}"
                  "[crlf]Upgrade: websocket[crlf][crlf]",
                  "Reserved first paths: /vmess /vless /trojan /ss "
                  "/ssh-ws /ovpn-ws.",
                  "Quota counts SSH traffic only; OpenVPN/SOCKS5 excluded."]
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
            pairs.append(("gRPC", f"2053 · service {spec['grpc_service']}"))
        pairs += [("TLS ports", "443 / 8443 / 2096 / 2087"),
                  ("Plain ports", "80 / 8080 / 8880"),
                  ("Host / SNI", domain)]
        links = [(label, link, None)
                 for label, link in manage.links_for(state, acct)]
        notes.append("WS links also answer on the other TLS/plain ports "
                     "above — change only the port.")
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
 <a class="btn" href="/online?proto={e(proto)}">Check login</a></div></div>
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
    kind = PROTOCOLS[proto][1] if proto in PROTOCOLS else None
    _result, text = capture(manage.online, state, kind)
    lines = [line for line in text.splitlines() if line.strip()]
    tabs = "".join(
        f'<a class="btn{" primary" if proto == key else ""}" '
        f'href="/online?proto={e(key)}">{e(spec[0])}</a>'
        for key, spec in PROTOCOLS.items())
    rows = "".join(f'<div class="service"><span class="dot green"></span>'
                   f'<span>{e(line)}</span></div>' for line in lines)
    note = ("<p class=\"muted\">DNSTT lands on Dropbear, so these are the "
            "SSH sessions it shares.</p>" if proto == "dnstt" else "")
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


def dnstt_page(session, state):
    info = state.get("dnstt", {})
    enabled = bool(info.get("enabled"))
    domain = info.get("domain") or f"t.{state['domain']}"
    tns = info.get("tns") or f"tns.{state['domain']}"
    ip = manage._mux_ipv4()
    if not ip or ip == "0.0.0.0":
        ip = manage.server_ipv4() or "this server IPv4"
    _result, status = capture(manage.dnstt, state, "status")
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
Dropbear 127.0.0.1:143.</div></div>
<span class="pill {'good' if enabled else 'dim'}">{'ENABLED' if enabled else 'NOT ENABLED'}</span></div>
{kv_rows([('Nameserver (for the app)', domain),
          ('Nameserver name', tns),
          ('Public key', manage._dnstt_pubkey() or 'not set up yet'),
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
<div class="card"><h2>DNS records to add</h2>
{copy_block('A record', f'A  {tns}  ->  {ip}', 'dnstt-a')}
{copy_block('NS record', f'NS  {domain}  ->  {tns}', 'dnstt-nsrec')}
<p class="muted">Grey-cloud / DNS-only if your provider has a proxy toggle.
No AAAA for either name, and nothing else under {e(domain)}. It answers
nothing until these records exist and have propagated.</p></div>
</div></div>"""
    return page(session, "DNSTT setup", body, "dnstt-setup", state)


def system_page(session, state):
    states = manage._service_states(state)
    _r, services_text = capture(manage.service_status)
    _r, ports_text = capture(manage.ports_report)
    _r, info_text = capture(manage.system_info, state)
    services = "".join(
        f'<div class="service"><span class="dot {e(v or "")}"></span>{e(k)}</div>'
        for k, v in states.items())
    body = f"""<div class="card"><div class="cardhead"><div><h2>Services</h2>
<div class="muted">Functional checks: units active and key ports listening.</div>
</div><form method="post" action="/system/restart"
 data-confirm="Restart the tunnel services? Live connections drop briefly.">
{csrf_field(session)}<button class="btn danger">Restart services</button>
</form></div><div class="services">{services}</div></div>
<div class="grid cols2 section">
<div class="card"><h2>System information</h2><pre>{e(info_text.strip())}</pre></div>
<div class="card"><h2>Units</h2><pre>{e(services_text.strip())}</pre></div></div>
<div class="card section"><h2>Ports</h2><pre>{e(ports_text.strip())}</pre></div>"""
    return page(session, "System", body, "system", state)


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
            f'<h2>History</h2><div class="muted">Earlier tests, newest '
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
    return page(session, "Speedtest", "".join(parts), "speedtest", state,
                lede="Official Ookla Speedtest, measured on this server.")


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
server.</p></div></div>"""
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
        sys.stderr.write(f"{self.client_address[0]} {self.command} "
                         f"{urllib.parse.urlsplit(self.path).path}\n")

    @property
    def tls(self):
        return bool(getattr(self.server, "tls", False))

    def _headers(self, status, content_type="text/html; charset=utf-8",
                 length=0, extra=()):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; style-src 'unsafe-inline'; "
                         "script-src 'unsafe-inline'; img-src data:; "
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
            state = manage.load_state()          # fresh, every request
            parts = [urllib.parse.unquote(p) for p in path.split("/") if p]
            if path == "/":
                return self.send_html(dashboard_page(session, state))
            if path == "/online":
                proto = query.get("proto") if query.get("proto") in PROTOCOLS else None
                return self.send_html(online_page(session, state, proto))
            if path == "/expired":
                return self.send_html(expired_page(session, state))
            if path == "/banner":
                return self.send_html(banner_page(session, state))
            if path == "/dnstt":
                return self.send_html(dnstt_page(session, state))
            if path == "/system":
                return self.send_html(system_page(session, state))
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
                and parts[1] in ("setup", "restart", "disable"):
            state = manage.load_state()
            if parts[1] == "setup":
                quiet(manage.dnstt, state, "setup",
                      ns=(form.get("ns") or "").strip() or None,
                      tns=(form.get("tns") or "").strip() or None)
                self.flash(session, "ok", "DNSTT is up. Add the A/NS "
                           "records below, then use the nameserver and "
                           "public key in the app.")
            elif parts[1] == "restart":
                quiet(manage.dnstt, state, "restart")
                self.flash(session, "ok",
                           "DNSTT and the UDP 53 multiplexer restarted.")
            else:
                quiet(manage.dnstt, state, "disable")
                self.flash(session, "ok", "DNSTT disabled. Key kept; "
                           "Hysteria on UDP 53 keeps working.")
            return self.redirect("/dnstt")
        if path == "/system/restart":
            if manage.TEST_MODE:
                _r, text = capture(manage.restart_services)
                self.flash(session, "ok", " ".join(text.split())
                           or "Services restarted.")
            else:
                # restart_services restarts this panel's own unit when it is
                # active, so it cannot run before the response: answer
                # first, restart a second later, and say plainly that the
                # panel (and this in-memory session) goes with it.
                def later():
                    time.sleep(1)
                    try:
                        capture(manage.restart_services)
                    except Exception:
                        traceback.print_exc()
                threading.Thread(target=later, daemon=True).start()
                self.flash(session, "warn", "Restarting the services now, "
                           "this panel included — give it a few seconds, "
                           "then log in again.")
            return self.redirect("/system")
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

    def handle_error(self, request, client_address):
        # A browser that hung up, or an oversized body we refused to read,
        # is not a journal traceback.
        if not isinstance(sys.exc_info()[1],
                          (BrokenPipeError, ConnectionResetError)):
            super().handle_error(request, client_address)


def make_server(bind=None, port=None, no_tls=None):
    bind = PANEL_BIND if bind is None else bind
    port = PANEL_PORT if port is None else port
    no_tls = NO_TLS if no_tls is None else no_tls
    if no_tls and bind not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("VPS_AUTOSCRIPT_PANEL_NO_TLS=1 is loopback only; "
                         f"refusing plain HTTP on {bind}")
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
        server.socket = context.wrap_socket(server.socket, server_side=True)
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
