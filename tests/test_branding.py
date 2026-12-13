"""© TECHCLIN / UNIFIED VPS display branding on every surface.

Fixtures only: example.com, mocked markers and reads, no network, no
server, and banner files only inside a temporary directory.
"""
import contextlib
import hashlib
import io
import pathlib
import re
import tempfile
import unittest
from unittest import mock

import test_system_tools as base

manage, telegram, web = base.manage, base.telegram, base.web
ROOT = base.ROOT

TECHCLIN_ART = [
    "█████ ████  ███ █  █  ███ █    ███ █  █",
    "  █   ███  █    ████ █    █     █  ██ █",
    "  █   █    █    █  █ █    █     █  █ ██",
    "  █   ████  ███ █  █  ███ ████ ███ █  █",
]


def marker(version="1.0.1"):
    return {"edition": manage.EDITION, "version": version,
            "installer_sha256": None, "installed_at": None,
            "known": bool(version),
            "error": "" if version else "no version marker on this server"}


@contextlib.contextmanager
def installed(version="1.0.1"):
    # web_panel.py loads its own manage instance in this harness.
    with mock.patch.object(manage, "installed_version",
                           return_value=marker(version)), \
            mock.patch.object(web.manage, "installed_version",
                              return_value=marker(version)):
        yield


def plain(lines):
    return [manage._ANSI_RE.sub("", line) for line in lines]


def system_fixture():
    return {
        "domain": "example.com", "edition": "unified-vps-panel",
        "marker": dict(marker(), installed_at="2026-12-13T00:00:00Z"),
        "version_label": "v1.0.1", "os": "Ubuntu 24.04",
        "kernel": "6.8", "arch": "x86_64", "cpu": "Example CPU",
        "cpu_count": 2, "ram_total": 2 << 30, "ram_available": 1 << 30,
        "swap_total": 0, "disk_total": 40 << 30, "disk_used": 10 << 30,
        "disk_free": 30 << 30, "uptime": "2d 3h",
        "load": (0.1, 0.2, 0.3), "cert_days": 42,
        "accounts": {"ssh": 2, "xray": 3, "hysteria": 1, "disabled": 0},
        "tcp_listening": [22, 443], "tcp_missing": [],
        "udp_listening": [443], "hysteria_unit": "active",
        "udp53_unit": "active", "dnstt_unit": "inactive",
        "dnstt_domain": "", "hopping": True,
        "web_panel": {"url": "https://example.com:2083", "port": 2083,
                      "configured": True, "unit": "active",
                      "listening": True}}


class Branding(base.Base):
    def setUp(self):
        super().setUp()
        self.patches = (base.fake_backends(manage)
                        + base.fake_backends(web.manage)
                        + [mock.patch.object(manage, "_online_count",
                                             return_value=0),
                           mock.patch.object(manage, "server_ipv4",
                                             return_value="example-ip")])
        for patcher in self.patches[-2:]:
            patcher.start()
        self.addCleanup(lambda: [p.stop() for p in self.patches])
        self.state = manage.load_state()
        self.session = {"username": "admin", "csrf": "test-csrf",
                        "flash": []}


class Terminal(Branding):
    def test_banner_every_width_known_and_unknown(self):
        self.assertEqual(manage._TECHCLIN_ART, TECHCLIN_ART)
        self.assertEqual([len(row) for row in TECHCLIN_ART], [39] * 4)
        for version, badge in (("1.0.1", "[ v1.0.1 ]"),
                               (None, "[ version unknown ]")):
            with installed(version):
                for width in (40, 50, 60, 64, 73, 74, 76, 80, 100):
                    lines = plain(manage._banner(width))
                    text = "\n".join(lines)
                    self.assertTrue(
                        all(len(line) <= width for line in lines),
                        (width, lines))
                    self.assertIn("UNIFIED VPS", text, width)
                    self.assertIn(badge, text, width)
                    self.assertIn("Xray · SSH · Hysteria2 · DNSTT",
                                  text, width)
                    if width >= 74:
                        # Box edge + space, VPS art padded to 27, 2-space
                        # gap: the 41-column © block starts at column 31.
                        self.assertEqual(lines[1].index("©"), 31, width)
                        for index, row in enumerate(TECHCLIN_ART):
                            prefix = "© " if index == 0 else "  "
                            self.assertIn(prefix + row,
                                          lines[1 + index], width)
                        self.assertIn("UNIFIED VPS " + badge, lines[5])
                        self.assertIn("Xray · SSH", lines[6])
                    else:
                        self.assertIn("© TECHCLIN", text, width)
                        self.assertNotIn(TECHCLIN_ART[0], text, width)
                    if width < 64:
                        self.assertNotIn(manage._BANNER_ART[0], text)
                        own = [line for line in lines if badge in line]
                        self.assertEqual(len(own), 1)
                        self.assertNotIn("UNIFIED VPS", own[0])
                    else:
                        self.assertIn(manage._BANNER_ART[0], text, width)

    def test_banner_colours(self):
        with installed(), mock.patch.object(manage, "_colour",
                                            return_value=True):
            lines = manage._banner(80)
        text = "\n".join(lines)
        self.assertIn("\x1b[1;36m" + manage._BANNER_ART[0], text)
        self.assertIn("\x1b[1;97m© " + TECHCLIN_ART[0], text)
        self.assertIn("\x1b[1;97mUNIFIED VPS\x1b[0m "
                      "\x1b[1;36m[ v1.0.1 ]", text)
        self.assertTrue(all(len(line) <= 80 for line in plain(lines)))

    def test_mini_header_and_version_report(self):
        for version, badge in (("1.0.1", "[ v1.0.1 ]"),
                               (None, "[ version unknown ]")):
            with installed(version):
                for width in (40, 50, 64, 80, 100):
                    lines = plain(manage._mini_header(
                        self.state, "SYSTEM & TOOLS", width))
                    text = "\n".join(lines)
                    self.assertTrue(all(len(l) <= width for l in lines))
                    self.assertIn("© TECHCLIN", text)
                    self.assertIn("UNIFIED VPS", text)
                    self.assertIn(badge, text)
        out = io.StringIO()
        with installed(), contextlib.redirect_stdout(out):
            manage.version_report()
        self.assertIn("© TECHCLIN UNIFIED VPS [ v1.0.1 ]", out.getvalue())
        # The internal edition id is still reported, unchanged.
        self.assertIn("edition:   unified-vps-panel", out.getvalue())


class Panels(Branding):
    def test_telegram_dashboard_and_system(self):
        panel = telegram.Panel(mg=manage)
        with installed():
            text = panel.dashboard()[0]
        self.assertIn("<b>© TECHCLIN</b>", text)
        self.assertIn("<b>UNIFIED VPS</b> <b>[ v1.0.1 ]</b>", text)
        self.assertLessEqual(len(text), telegram.MESSAGE_LIMIT)
        with installed(None):
            self.assertIn("<b>[ version unknown ]</b>",
                          panel.dashboard()[0])
            self.assertIn("[ version unknown ]",
                          panel._update_screen()[0])
        with installed(), mock.patch.object(manage, "BRAND", "<script>"):
            escaped = panel.dashboard()[0]
        self.assertIn("&lt;script&gt;", escaped)
        self.assertNotIn("<script>", escaped)
        with mock.patch.object(manage, "system_info_data",
                               return_value=system_fixture()):
            lines = "\n".join(panel._system_info_lines(self.state))
            terminal = "\n".join(plain(
                manage._terminal_system_lines(self.state, 80)))
        self.assertIn("© TECHCLIN UNIFIED VPS [ v1.0.1 ]", lines)
        self.assertIn("© TECHCLIN UNIFIED VPS [ v1.0.1 ]", terminal)

    def test_web_header_login_setup_and_system(self):
        with installed():
            page = web.page(self.session, "Dashboard", "<p>body</p>",
                            "dashboard", dict(self.state,
                                              domain="<example>"))
            with mock.patch.object(web, "is_configured",
                                   return_value=True):
                login = web.login_page(self.session)
            setup = web.setup_page(self.session)
        for html in (page, login, setup):
            self.assertIn("© TECHCLIN", html)
            self.assertIn("UNIFIED VPS", html)
            self.assertIn('<span class="version-badge">[ v1.0.1 ]</span>',
                          html)
            self.assertNotIn("VPS AUTOSCRIPT", html)
        self.assertIn("&lt;example&gt;", page)
        self.assertNotIn("<example>", page)
        with installed(None):
            self.assertIn("[ version unknown ]",
                          web.setup_page(self.session))
            self.assertIn("[ version unknown ]",
                          web.page(self.session, "Dashboard", "",
                                   "dashboard", self.state))
        with mock.patch.object(web.manage, "system_info_data",
                               return_value=system_fixture()):
            self.assertIn("© TECHCLIN UNIFIED VPS [ v1.0.1 ]",
                          web._system_info_html(self.state))


class SshBanner(Branding):
    def test_default_migration_custom_and_disabled(self):
        default = manage.DEFAULT_BANNER
        self.assertIn("© TECHCLIN", default)
        self.assertIn("UNIFIED VPS", default)
        self.assertLessEqual(len(default.encode("utf-8")), 4096)
        self.assertEqual(manage._check_banner(default), default)
        self.assertIn("© TECHCLIN", manage.banner_plain(default))
        # The exact previous default: only the two heading lines differ.
        old = default.replace(
            "✦ © TECHCLIN ✦", "✦ VPS-AUTOSCRIPT ✦").replace(
            "UNIFIED VPS · Premium Tunnel Server",
            "Premium Tunnel Server · techclin")
        self.assertNotEqual(old, default)
        self.assertTrue(manage._is_old_default_banner(old))
        self.assertTrue(manage._is_old_default_banner(
            manage.OLD_DEFAULT_BANNER))
        custom = "<b>My own banner</b><br>\n"
        self.assertFalse(manage._is_old_default_banner(custom))
        self.assertFalse(manage._is_old_default_banner(old + "edited\n"))

        with tempfile.TemporaryDirectory() as tmp:
            live = pathlib.Path(tmp) / "banner.txt"
            saved = pathlib.Path(tmp) / "banner.saved.txt"
            plain_path = pathlib.Path(tmp) / "banner.plain.txt"
            with mock.patch.object(manage, "BANNER_PATH", str(live)), \
                    mock.patch.object(manage, "BANNER_SAVED_PATH",
                                      str(saved)), \
                    mock.patch.object(manage, "BANNER_PLAIN_PATH",
                                      str(plain_path)):
                live.write_text(old)
                manage.ensure_banner()
                self.assertEqual(live.read_text(), default)
                live.write_text(custom)
                manage.ensure_banner()
                self.assertEqual(live.read_text(), custom)
                live.write_text("")
                saved.write_text(old)
                manage.ensure_banner()
                self.assertEqual(live.read_text(), "")  # still disabled
                self.assertEqual(saved.read_text(), default)
                saved.write_text(custom)
                manage.ensure_banner()
                self.assertEqual(saved.read_text(), custom)
                with contextlib.redirect_stdout(io.StringIO()):
                    manage.banner_action("reset")
                self.assertEqual(live.read_text(), default)


class InstallerAndPins(Branding):
    def test_installer_docs_ids_and_component_pins(self):
        install = (ROOT / "install.sh").read_text()
        version = re.search(r'^SCRIPT_VERSION="(\d+\.\d+\.\d+)"$',
                            install, re.M).group(1)
        self.assertIn('SCRIPT_EDITION="unified-vps-panel"', install)
        self.assertEqual(manage.EDITION, "unified-vps-panel")
        self.assertIn('BRAND="© TECHCLIN"', install)
        self.assertIn('DISPLAY_NAME="UNIFIED VPS"', install)
        self.assertIn("%s [ v%s ]", install)
        self.assertIn("\nprint_header\n", install)
        self.assertTrue((ROOT / "README.md").read_text().startswith(
            "# © TECHCLIN · UNIFIED VPS\n"))
        self.assertIn("## " + version, (ROOT / "CHANGELOG.md").read_text())
        pins = {"MANAGE": "manage.py", "WS": "ssh_ws_proxy.py",
                "TELEGRAM": "telegram_bot.py", "UDP53": "udp53_mux.py",
                "PAYLOAD": "ssh_payload_proxy.py", "PANEL": "web_panel.py"}
        for name, filename in pins.items():
            pin = re.search("^" + name + r'_SHA256="([0-9a-f]{64})"$',
                            install, re.M).group(1)
            self.assertEqual(
                pin, hashlib.sha256((ROOT / filename).read_bytes())
                .hexdigest(), filename)


if __name__ == "__main__":
    unittest.main()
