#!/usr/bin/env python3
"""OS support matrix: Ubuntu 20.04/22.04/24.04/26.04, Debian 10-13.

Installer behaviour is asserted from the shipped text (the real
per-OS proof is the rootfs/Linode runs in the evidence report);
manage.py helpers are exercised with mocked daemon versions.
"""
import datetime
import importlib.util
import json
import os
import pathlib
import re
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
TMP = tempfile.mkdtemp(prefix="os-support-test-")
os.environ.update({
    "VPS_AUTOSCRIPT_TEST": "1",
    "VPS_AUTOSCRIPT_ETC_DIR": TMP,
    "VPS_AUTOSCRIPT_STATE": os.path.join(TMP, "state.json"),
    "VPS_AUTOSCRIPT_NO_GEO": "1",
})
pathlib.Path(TMP, "state.json").write_text(json.dumps(
    {"version": 2, "domain": "example.com", "ssh": [], "xray": [],
     "hysteria": [], "dnstt": {}}))
INSTALL = (ROOT / "install.sh").read_text(encoding="utf-8")


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


manage = load("manage_os_under_test", "manage.py")
socks = load("socks_os_under_test", "socks5_proxy.py")

SUPPORTED = ["ubuntu:20.04", "ubuntu:22.04", "ubuntu:24.04",
             "ubuntu:26.04", "debian:10", "debian:11", "debian:12",
             "debian:13"]


class InstallerMatrix(unittest.TestCase):
    def test_os_gate_accepts_exactly_the_supported_set(self):
        match = re.search(r'case "\$OS_ID:\$OS_VERSION" in\s*\n\s*'
                          r'([a-z0-9:.|]+)\)', INSTALL)
        self.assertIsNotNone(match)
        self.assertEqual(match.group(1).split("|"), SUPPORTED)

    def test_unsupported_message_names_every_release(self):
        for text in ("Ubuntu 20.04", "22.04", "24.04", "26.04",
                     "Debian 10", "11", "12", "13"):
            self.assertIn(text, INSTALL)

    def test_eol_warning_covers_the_eol_releases(self):
        self.assertIn("ubuntu:20.04|debian:10|debian:11)", INSTALL)

    def test_archived_debian_sources_rewritten_with_backup(self):
        self.assertIn('"$OS_ID:$OS_VERSION" == "debian:10" '
                      '|| "$OS_ID:$OS_VERSION" == "debian:11"', INSTALL)
        self.assertIn("archive.debian.org", INSTALL)
        self.assertIn(".vps-autoscript.bak", INSTALL)

    def test_archived_debian_missing_suites_added(self):
        # Full-matrix Debian 11 bug: Linode's provider mirror
        # (mirrors.linode.com bullseye + bullseye-updates, security
        # commented out) is untouched by the *.debian.org rewrite,
        # so libc6-dev lagged the installed libc6 and the Dropbear
        # 2019.78 default build fell back to the distro version.
        # The installer must add every missing archive suite --
        # main, updates and security -- in its own sources file.
        self.assertIn("vps-autoscript-archive.list", INSTALL)
        self.assertIn('ARCHIVE_CODENAME="buster"', INSTALL)
        self.assertIn('ARCHIVE_SECURITY_SUITE="buster/updates"',
                      INSTALL)
        self.assertIn('ARCHIVE_CODENAME="bullseye"', INSTALL)
        self.assertIn('ARCHIVE_SECURITY_SUITE="bullseye-security"',
                      INSTALL)
        self.assertIn(
            "deb [check-valid-until=no] "
            "http://archive.debian.org/debian $ARCHIVE_CODENAME "
            "main contrib non-free", INSTALL)
        self.assertIn(
            "http://archive.debian.org/debian "
            "$ARCHIVE_CODENAME-updates main contrib non-free",
            INSTALL)
        self.assertIn(
            "http://archive.debian.org/debian-security "
            "$ARCHIVE_SECURITY_SUITE main contrib non-free", INSTALL)
        # manage.py carries the same fix for menu-initiated builds
        # on installs that predate it.
        source = (ROOT / "manage.py").read_text(encoding="utf-8")
        self.assertIn("_ensure_archived_debian_sources", source)
        self.assertIn('"11": ("bullseye", "bullseye-security")',
                      source)
        self.assertIn('"10": ("buster", "buster/updates")', source)

    def test_package_selection(self):
        self.assertIn('DNS_PKG="bind9-dnsutils"', INSTALL)
        self.assertIn('== "debian:10" ]] && DNS_PKG="dnsutils"', INSTALL)
        self.assertIn("apt-cache policy dante-server", INSTALL)
        self.assertIn("$DANTE_PKG", INSTALL)
        self.assertIn("$DNS_PKG", INSTALL)
        self.assertIn("socks5_proxy.py", INSTALL)

    def test_daemon_version_gates_not_distro_gates(self):
        self.assertNotIn('"$VERSION_ID" == "26.04"', INSTALL)
        self.assertIn("SSHD_MAJOR > 9", INSTALL)          # OpenSSH 9.8+
        self.assertIn("nginx_minor > 25", INSTALL)        # nginx 1.25.1+
        self.assertIn("certbot --help all", INSTALL)      # --key-type 1.10+
        self.assertIn("ncp-ciphers", INSTALL)             # OpenVPN 2.4
        self.assertIn("--genkey --secret", INSTALL)
        self.assertIn("mkdir -p /etc/ssh/sshd_config.d", INSTALL)
        self.assertIn("Include /etc/ssh/sshd_config.d/*.conf", INSTALL)

    def test_go_toolchain_selection_and_pinned_fallback(self):
        for pkg in ("golang-1.24", "golang-1.23", "golang-1.22",
                    "golang-1.21"):
            self.assertIn(pkg, INSTALL)
        self.assertIn('GO_VERSION="1.23.12"', INSTALL)
        self.assertIn("go1.23.12.linux-amd64.tar.gz", INSTALL)
        self.assertRegex(INSTALL, r'GO_TARBALL_SHA256="[0-9a-f]{64}"')

    def test_readme_and_issue_template_name_the_matrix(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("Ubuntu 20.04", readme)
        self.assertIn("Debian 10, 11, 12 or 13", readme)
        bug = (ROOT / ".github/ISSUE_TEMPLATE/bug_report.md").read_text(
            encoding="utf-8")
        self.assertIn("Debian 10 / 11 / 12 / 13", bug)


class ManageHelpers(unittest.TestCase):
    def run_result(self, stdout):
        return subprocess.CompletedProcess([], 0, stdout=stdout, stderr="")

    def test_certbot_key_args_by_capability(self):
        manage._CERTBOT_KEY_ARGS = None
        with mock.patch.object(manage.subprocess, "run",
                               return_value=self.run_result("  --key-type")):
            self.assertEqual(manage._certbot_key_args(),
                             ["--key-type", "ecdsa",
                              "--elliptic-curve", "secp384r1"])
        manage._CERTBOT_KEY_ARGS = None
        with mock.patch.object(manage.subprocess, "run",
                               return_value=self.run_result("usage")):
            self.assertEqual(manage._certbot_key_args(), [])
        manage._CERTBOT_KEY_ARGS = None

    def test_openvpn_client_profile_old_core_compatible(self):
        # HTTP Custom/forked cores reject data-ciphers/ncp-ciphers
        # in client profiles; plain cipher works everywhere, and
        # allow-recursive-routing lets the panel (same public IP)
        # load while connected.
        source = (ROOT / "manage.py").read_text(encoding="utf-8")
        self.assertIn("cipher AES-256-GCM", source)
        self.assertIn("allow-recursive-routing", source)
        self.assertNotIn("auth SHA256", source)
        self.assertNotIn("data-ciphers AES", source)
        self.assertNotIn("ncp-ciphers AES", source)

    def test_vnstat1_kib_multiplier(self):
        today = datetime.date.today()
        payload = {"vnstatversion": "1.18", "interfaces": [{"traffic": {
            "day": [{"date": {"year": today.year, "month": today.month,
                              "day": today.day}, "rx": 10, "tx": 2}],
            "month": [{"date": {"year": today.year, "month": today.month},
                       "rx": 100, "tx": 20}]}}]}
        manage._UI_CACHE.pop("vnstat_at", None)
        with mock.patch.object(manage, "TEST_MODE", False), \
                mock.patch.object(manage.shutil, "which",
                                  return_value="/usr/bin/vnstat"), \
                mock.patch.object(manage.subprocess, "run",
                                  return_value=self.run_result(
                                      json.dumps(payload))):
            self.assertEqual(manage._vnstat_totals(),
                             (10 * 1024, 2 * 1024, 100 * 1024, 20 * 1024))

    def test_status_file_vnstat1_shape(self):
        with tempfile.TemporaryDirectory() as tmp:
            iface = pathlib.Path(tmp, "eth0")
            iface.write_text("x")
            with mock.patch.object(manage.os.path, "exists",
                                   return_value=False), \
                    mock.patch.object(manage.os, "listdir",
                                      return_value=["eth0"]), \
                    mock.patch.object(manage.os.path, "isfile",
                                      return_value=True), \
                    mock.patch.object(manage.os.path, "join",
                                      side_effect=lambda *a: "/".join(a)):
                self.assertTrue(manage._status_file_exists(
                    "/var/lib/vnstat/vnstat.db"))
                self.assertFalse(manage._status_file_exists(
                    "/run/fail2ban/fail2ban.sock"))

    def test_timer_fallback_property(self):
        # Covered end-to-end in rootfs/systemd terms by the report;
        # here the fallback parser shape is pinned in the source.
        source = (ROOT / "manage.py").read_text(encoding="utf-8")
        self.assertIn("NextElapseUSecRealtime", source)

    def test_timezone_validation_without_zoneinfo(self):
        with mock.patch.object(manage, "zoneinfo", None):
            self.assertEqual(manage._valid_timezone("Etc/UTC"), "Etc/UTC")
            self.assertIsNone(manage._valid_timezone("No/Such_Zone"))
            self.assertIsNone(manage._valid_timezone("../etc/passwd"))


class SocksProxy(unittest.TestCase):
    def test_private_destinations_refused(self):
        for host in ("127.0.0.1", "10.0.0.1", "192.168.1.1",
                     "169.254.1.1", "::1"):
            self.assertIsNone(socks.resolve_global(host, 80, 1), host)

    def test_log_lines_parse_as_dante_sessions(self):
        now = datetime.datetime.now()
        stamp = now.strftime("%Y-%m-%d %H:%M:%S")
        text = (f"{stamp} connect pass username=alice 203.0.113.7:5000 "
                f"to 198.51.100.2:443\n"
                f"{stamp} block refused username=alice 203.0.113.7:5001 "
                f"to 127.0.0.1:10085\n")
        seen = manage.parse_dante_log(text, ["alice"], now=now)
        self.assertEqual(seen, {"alice": ["203.0.113.7"]})

    def test_udp_associate_relay_with_fake_sockets(self):
        # The VM blocks UDP sends, so the relay loop is driven with a
        # scripted socket: client datagram in, peer reply back out
        # wrapped in a SOCKS UDP header. Real UDP is a Linode check.
        import socket as socket_module
        import struct
        import threading
        import time

        class FakeRelay:
            def __init__(self):
                self.sent = []
                self.incoming = [
                    (b"\x00\x00\x00\x01"
                     + socket_module.inet_aton("198.51.100.2")
                     + struct.pack("!H", 53) + b"query",
                     ("203.0.113.7", 5000)),
                    (b"answer", ("198.51.100.2", 53)),
                ]
            def bind(self, addr): pass
            def settimeout(self, value): pass
            def getsockname(self): return ("0.0.0.0", 41000)
            def recvfrom(self, size):
                if self.incoming:
                    return self.incoming.pop(0)
                raise socket_module.timeout()
            def sendto(self, data, addr): self.sent.append((data, addr))
            def close(self): pass

        class FakeClient:
            def __init__(self): self.sent = b""
            def getsockname(self): return ("192.0.2.1", 1080)
            def sendall(self, data): self.sent += data
            def settimeout(self, value): pass
            def recv(self, size):
                time.sleep(0.3)
                return b""

        relay = FakeRelay()
        client = FakeClient()
        with mock.patch.object(socks.socket, "socket",
                               return_value=relay):
            socks.handle_udp(client, ("203.0.113.7", 5000), "alice")
        self.assertEqual(relay.sent[0], (b"query", ("198.51.100.2", 53)))
        self.assertTrue(relay.sent[1][0].endswith(b"answer"))
        self.assertEqual(relay.sent[1][1], ("203.0.113.7", 5000))


class PipefailGates(unittest.TestCase):
    """Live Ubuntu 20.04 failure: `openvpn --version | head -n 1 | grep -q`
    under `set -o pipefail` dies by SIGPIPE, so the 2.4 gate fell through
    to 2.5+ syntax. Version/feature gates must not pipe into head/grep -q."""

    def test_no_sigpipe_prone_gates(self):
        text = INSTALL
        self.assertNotIn("| head", text)
        for line in text.splitlines():
            if "| grep -q" in line:
                self.fail("pipefail/SIGPIPE-prone gate: " + line.strip())
        self.assertIn("=~ OpenVPN", text)
        self.assertIn("ports_verify_retry", text)


if __name__ == "__main__":
    unittest.main()
