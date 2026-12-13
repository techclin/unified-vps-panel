"""Grouped, styled System & Tools on terminal, Telegram and web.

Fixtures only: example.com, mocked reads, no network or system changes.
"""
import contextlib
import io
import re
import unittest
from unittest import mock

import test_system_tools as base

manage, telegram, web = base.manage, base.telegram, base.web
buttons = base.buttons


def service_fixture():
    services = [{"label": "Xray", "state": "green"},
                {"label": "HAProxy", "state": "red"},
                {"label": "SSH", "state": "amber"},
                {"label": "Mystery", "state": None}]
    return {"services": services, "active": services[:1],
            "attention": services[1:3], "unknown": services[3:],
            "counts": {"active": 1, "amber": 1, "red": 1, "unknown": 1},
            "total": 4}


def ports_fixture():
    return [
        {"proto": "tcp", "ports": "443", "what": "HAProxy",
         "mark": "up", "status": "up"},
        {"proto": "tcp", "ports": "2053", "what": "nginx Xray WS",
         "mark": "DOWN", "status": "attention"},
        {"proto": "udp", "ports": "443", "what": "Hysteria2",
         "mark": "up", "status": "up"},
        {"proto": "tcp", "ports": "127.0.0.1:10000", "what": "Xray inbound",
         "mark": "up", "status": "up"},
        {"proto": "udp", "ports": "5300", "what": "DNSTT",
         "mark": "off", "status": "off"}]


def system_fixture(cpu="Example CPU"):
    return {
        "domain": "example.com", "edition": "unified-vps-panel",
        "marker": {"known": True, "version": "1.0.0",
                   "installed_at": "2026-12-13T00:00:00Z", "error": ""},
        "version_label": "v1.0.0", "os": "Ubuntu 24.04",
        "kernel": "6.8", "arch": "x86_64", "cpu": cpu, "cpu_count": 2,
        "ram_total": 2 << 30, "ram_available": 1 << 30, "swap_total": 0,
        "disk_total": 40 << 30, "disk_used": 10 << 30,
        "disk_free": 30 << 30, "uptime": "2d 3h", "load": (0.1, 0.2, 0.3),
        "cert_days": 42,
        "accounts": {"ssh": 2, "xray": 3, "hysteria": 1, "disabled": 0},
        "tcp_listening": [22, 443], "tcp_missing": [2053],
        "udp_listening": [443], "hysteria_unit": "active",
        "udp53_unit": "active", "dnstt_unit": "inactive",
        "dnstt_domain": "", "hopping": True,
        "web_panel": {"url": "https://example.com:2083", "port": 2083,
                      "configured": True, "unit": "active",
                      "listening": True}}


def bandwidth_fixture():
    return {"vnstat": True,
            "totals": {"today_down": 1 << 30, "today_up": 1 << 29,
                       "month_down": 10 << 30, "month_up": 5 << 30},
            "interfaces": [{"name": "eth0", "received": 2 << 30,
                            "sent": 1 << 30}],
            "detail": "eth0 today\n" + "x" * 5000}


class Shared(base.Base):
    def test_groups_cover_19_exactly_once(self):
        self.assertEqual(
            [(g[1], g[3], g[4]) for g in manage.SYSTEM_TOOL_GROUPS],
            [("Status & performance", 1, 7), ("Domain & TLS", 8, 11),
             ("Maintenance & controls", 12, 17),
             ("Script & danger", 18, 19)])
        tools = [t for i in range(1, 5) for t in manage.system_group_tools(i)]
        self.assertEqual([t[0] for t in tools], list(range(1, 20)))
        self.assertEqual([t[1:] for t in tools], list(manage.SYSTEM_TOOLS))
        for number, tid, *_rest in tools:
            group = manage.system_group_for_tool(tid)
            self.assertLessEqual(group[4], number)
            self.assertLessEqual(number, group[5])
        with self.assertRaises(manage.ManageError):
            manage.system_tool_group("no-such-group")


class Terminal(base.Base):
    def setUp(self):
        super().setUp()
        self.state = manage.load_state()

    def menu(self, answers, **patches):
        out = io.StringIO()
        stack = contextlib.ExitStack()
        stack.enter_context(mock.patch("builtins.input",
                                       side_effect=answers))
        stack.enter_context(mock.patch.object(manage, "_clear"))
        stack.enter_context(mock.patch.object(
            manage, "latest_system_job",
            return_value=patches.pop("job", None)))
        for name, value in patches.items():
            stack.enter_context(mock.patch.object(manage, name, value))
        with stack, contextlib.redirect_stdout(out):
            manage._system_menu(self.state)
        return out.getvalue()

    def test_index_groups_narrow_and_aligned_nav(self):
        with mock.patch.object(manage, "latest_system_job", return_value=None):
            index = manage._system_index_lines(self.state, 40)
        text = "\n".join(index)
        for label in ("Status & performance", "Domain & TLS",
                      "Maintenance & controls", "Script & danger"):
            self.assertIn(label, text)
        self.assertNotIn("Service status", text)
        for group in range(1, 5):
            lines = manage._system_group_lines(self.state, group, 40)
            plain = [manage._ANSI_RE.sub("", x) for x in lines]
            self.assertTrue(all(len(x) <= 40 for x in plain), plain)
            self.assertIn(f"{group}/4", "\n".join(plain))
            self.assertIn("P  Previous", "\n".join(plain))
            self.assertIn("N  Next", "\n".join(plain))
            self.assertIn("0  Back", "\n".join(plain))
            self.assertIn("M  Main menu", "\n".join(plain))
            for number, _t, name, _h, _k in manage.system_group_tools(group):
                self.assertIn(name, "\n".join(plain))

    def test_navigation_wrap_invalid_result_back_and_main(self):
        out = self.menu(
            ["x", "1", "n", "P", "1", "", "p", "0", "0"],
            _terminal_service_lines=lambda state: ["SERVICE FIXTURE"])
        self.assertIn("is not on this page", out)
        self.assertIn("SERVICE FIXTURE", out)
        self.assertIn("2/4", out)
        self.assertIn("4/4", out)       # P from group 1 wraps
        out = self.menu(["1", "1", "m"],
                        _terminal_service_lines=lambda state: ["DONE"])
        self.assertIn("DONE", out)

    def test_eof_ctrl_c_and_latest_job(self):
        with mock.patch("builtins.input", side_effect=EOFError), \
                mock.patch.object(manage, "_clear"), \
                mock.patch.object(manage, "latest_system_job",
                                  return_value=None), \
                contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(EOFError):
                manage._system_menu(self.state)
        self.menu([KeyboardInterrupt])  # returns, no traceback
        job = {"id": "a" * 16, "label": "Clear cache", "state": "done",
               "elapsed": 2, "error": "", "log_tail": "clean"}
        out = self.menu(["j", "", "m"], job=job,
                        system_job=lambda _id: job)
        self.assertIn("JOB STATUS / RESULT", out)
        self.assertIn("LOG (TAIL, TRUNCATED)", out)

    def test_styled_fixtures_and_errors(self):
        with mock.patch.object(manage, "service_status_data",
                               return_value=service_fixture()):
            text = "\n".join(manage._terminal_service_lines(self.state, 40))
        self.assertLess(text.index("NEEDS ATTENTION"), text.index("ACTIVE"))
        self.assertIn("1 active", text)
        self.assertIn("optional", text.lower())
        with mock.patch.object(manage, "ports_data",
                               return_value=ports_fixture()):
            text = "\n".join(manage._terminal_ports_lines(40))
        for word in ("NEEDS ATTENTION", "PUBLIC", "UDP", "LOOPBACK",
                     "2053"):
            self.assertIn(word, text)
        with mock.patch.object(manage, "system_info_data",
                               return_value=system_fixture()):
            text = "\n".join(manage._terminal_system_lines(self.state, 40))
        for word in ("example.com", "v1.0.0", "RESOURCES", "ACCOUNTS",
                     "NETWORK", "Example CPU"):
            self.assertIn(word, text)
        with mock.patch.object(manage, "bandwidth_data",
                               return_value=bandwidth_fixture()):
            text = "\n".join(manage._terminal_bandwidth_lines(40))
        self.assertLess(text.index("TODAY"), text.index("VNSTAT DETAIL"))
        with mock.patch.object(manage, "service_status_data",
                               side_effect=OSError("no systemd")):
            self.assertIn("Could not read", "\n".join(
                manage._terminal_service_lines(self.state, 40)))
        empty = {"services": [], "active": [], "attention": [],
                 "unknown": [], "counts": {"active": 0, "amber": 0,
                                           "red": 0, "unknown": 0},
                 "total": 0}
        with mock.patch.object(manage, "service_status_data",
                               return_value=empty):
            self.assertIn("0 active", "\n".join(
                manage._terminal_service_lines(self.state, 40)))


class Telegram(base.Base):
    def setUp(self):
        super().setUp()
        self.patches = base.fake_backends(manage)
        self.addCleanup(lambda: [p.stop() for p in self.patches])
        self.panel = telegram.Panel(mg=manage)

    def callbacks(self, screen):
        return [b.get("callback_data") for b in buttons(screen)]

    def test_index_group_nav_wrap_and_job(self):
        screen = self.panel.system_tools_screen()
        self.assertEqual(self.callbacks(screen),
                         ["st|g|1", "st|g|2", "st|g|3", "st|g|4", "menu"])
        job = {"id": "b" * 16, "label": "Clear logs", "state": "done"}
        with mock.patch.object(manage, "latest_system_job", return_value=job):
            self.assertIn("st|job|" + "b" * 16,
                          self.callbacks(self.panel.system_tools_screen()))
        for group in range(1, 5):
            screen = self.panel.system_group_screen(group)
            rows = screen[1]["inline_keyboard"]
            self.assertIn(f"{group}/4", screen[0])
            self.assertEqual([b["callback_data"] for b in rows[-2]],
                             [f"st|g|{(group - 2) % 4 + 1}",
                              f"st|g|{group % 4 + 1}"])
            self.assertEqual([b["callback_data"] for b in rows[-1]],
                             ["system", "menu"])

    def test_every_option_back_exact_group_and_callbacks_fit(self):
        for group in range(1, 5):
            for _n, tid, _name, _h, _k in manage.system_group_tools(group):
                screen = self.panel.system_tool_screen(tid)
                self.assertEqual(
                    [b["callback_data"]
                     for b in screen[1]["inline_keyboard"][-1]],
                    [f"st|g|{group}", "menu"], tid)
                for b in buttons(screen):
                    self.assertLessEqual(
                        len(b.get("callback_data", "").encode()), 64, tid)

    def test_old_callbacks_flow_and_cancel(self):
        for data in ("system", "st|ports", "st|update-script|download",
                     "st|g|99", "ports", "quic"):
            screen = self.panel.handle_callback(data)
            self.assertTrue(screen[0][0] if isinstance(screen[0], tuple)
                            else screen[0], data)
        flow = self.panel._system_flow("speed-limit", "mbps")
        screen = self.panel._system_flow_screen(flow)
        self.assertEqual([b["callback_data"]
                          for b in screen[1]["inline_keyboard"][-1]],
                         ["st|g|3", "menu"])
        flow = self.panel._system_flow("uninstall", "delete")
        screen, _done = self.panel._advance_system_flow(flow, "no")
        self.assertIn("4/4", screen[0])

    def test_styled_fixtures_escaping_empty_error(self):
        fixture = service_fixture()
        fixture["active"][0]["label"] = "<b>Xray</b>"
        with mock.patch.object(manage, "service_status_data",
                               return_value=fixture):
            text = self.panel.system_tool_screen("service-status")[0]
        self.assertNotIn("<pre>", text)
        self.assertLess(text.index("Needs attention"), text.index("Active"))
        self.assertIn("&lt;b&gt;Xray", text)
        self.assertIn("🟢 <b>1 active</b>", text)
        with mock.patch.object(manage, "ports_data",
                               return_value=ports_fixture()):
            text = self.panel.system_tool_screen("ports")[0]
        self.assertNotIn("<pre>", text)
        self.assertIn("<code>tcp 2053</code>", text)
        with mock.patch.object(manage, "system_info_data",
                               return_value=system_fixture("<script>CPU")):
            text = self.panel.system_tool_screen("system-information")[0]
        self.assertNotIn("<pre>", text)
        self.assertIn("example.com", text)
        self.assertIn("&lt;script&gt;CPU", text)
        with mock.patch.object(manage, "bandwidth_data",
                               return_value=bandwidth_fixture()):
            text = self.panel.system_tool_screen("bandwidth")[0]
        self.assertLess(text.index("Today"), text.index("vnstat detail"))
        self.assertIn("truncated", text)
        with mock.patch.object(manage, "ports_data", return_value=[]):
            self.assertIn("0 up",
                          self.panel.system_tool_screen("ports")[0])
        with mock.patch.object(manage, "ports_data",
                               side_effect=OSError("<down>")):
            text = self.panel.system_tool_screen("ports")[0]
        self.assertIn("Could not read ports", text)
        self.assertIn("&lt;down&gt;", text)


class Web(base.Base):
    def setUp(self):
        super().setUp()
        self.patches = base.fake_backends(web.manage)
        self.addCleanup(lambda: [p.stop() for p in self.patches])
        self.session = {"username": "admin", "csrf": "csrf-token",
                        "flash": []}
        self.state = web.manage.load_state()

    def handler(self):
        handler = object.__new__(web.PanelHandler)
        handler.result = []
        handler.redirect = lambda url, extra=(): \
            handler.result.append(("redirect", url))
        handler.send_html = lambda text, status=200, extra=(): \
            handler.result.append(("html", status, text))
        return handler

    def test_index_routes_nav_and_phone_markup(self):
        html = web.system_page(self.session, self.state)
        self.assertEqual(html.count("/system/groups/"), 4)
        self.assertNotIn("/system/tools/", html)
        self.assertIn(".systemnav{display:grid;grid-template-columns:1fr 1fr",
                      web.CSS)
        self.assertRegex(web.CSS, r"@media\(max-width:\d+px\)")
        web.set_credentials("admin", "a-long-password")
        handler = self.handler()
        handler.current_session = lambda: ("t", dict(self.session))
        for group in range(1, 5):
            handler.path = web._system_group_url(group)
            handler.do_GET()
            page = handler.result[-1][2]
            self.assertIn(f"group {group}/4", page)
            self.assertIn(f'href="{web._system_group_url((group - 2) % 4 + 1)}"',
                          page)
            self.assertIn(f'href="{web._system_group_url(group % 4 + 1)}"',
                          page)
            self.assertIn('href="/system">⬅ Back</a>', page)
            self.assertIn('href="/">⚡ Main menu</a>', page)
            for _n, tid, _name, _h, _k in web.manage.system_group_tools(group):
                self.assertIn(web._system_tool_url(tid), page)
        handler.path = "/system/groups/not-a-group"
        handler.do_GET()
        self.assertEqual(handler.result[-1][1], 404)
        handler.path = "/system/tools/ports"      # direct URL still works
        handler.do_GET()
        self.assertIn("3. Ports", handler.result[-1][2])
        handler.path = "/system/tools/speedtest"
        handler.do_GET()
        self.assertEqual(handler.result[-1], ("redirect", "/speedtest"))

    def test_every_option_job_secret_exact_back(self):
        for group in range(1, 5):
            for _n, tid, _name, _h, _k in web.manage.system_group_tools(group):
                html = (web.speedtest_page(self.session, self.state)
                        if tid == "speedtest" else
                        web.system_tool_page(self.session, self.state, tid))
                self.assertIn(
                    f'href="{web._system_group_url(group)}">⬅ Back</a>',
                    html, tid)
                self.assertIn('href="/">⚡ Main menu</a>', html, tid)
        record = {"id": "c" * 16, "tool": "cloudflare-dns",
                  "label": "Cloudflare DNS", "state": "done", "elapsed": 1,
                  "error": "", "log_tail": "<ok>"}
        with mock.patch.object(web.manage, "secret_tool_status",
                               return_value=record):
            html = web.system_job_page(self.session, self.state, "c" * 16,
                                       secret=True)
        self.assertIn(f'href="{web._system_group_url(2)}">⬅ Back</a>', html)
        self.assertIn("Log (tail, truncated)", html)
        self.assertIn("&lt;ok&gt;", html)

    def test_styled_fixtures_escaping_empty_error(self):
        fixture = service_fixture()
        fixture["active"][0]["label"] = "<b>Xray</b>"
        with mock.patch.object(web.manage, "service_status_data",
                               return_value=fixture):
            html = web.system_tool_page(self.session, self.state,
                                        "service-status")
        self.assertIn("Needs attention", html)
        self.assertIn("&lt;b&gt;Xray", html)
        self.assertNotIn("<h2>Units</h2><pre>", html)
        with mock.patch.object(web.manage, "ports_data",
                               return_value=ports_fixture()):
            html = web.system_tool_page(self.session, self.state, "ports")
        self.assertIn("<table>", html)
        self.assertIn("Loopback", html)
        self.assertNotIn("<pre>", html.split("3. Ports", 1)[-1])
        with mock.patch.object(web.manage, "system_info_data",
                               return_value=system_fixture("<script>CPU")):
            html = web.system_tool_page(self.session, self.state,
                                        "system-information")
        self.assertIn("example.com", html)
        self.assertIn("&lt;script&gt;CPU", html)
        self.assertIn("Resources", html)
        with mock.patch.object(web.manage, "bandwidth_data",
                               return_value=bandwidth_fixture()):
            html = web.system_tool_page(self.session, self.state, "bandwidth")
        self.assertLess(html.index("Today"), html.index("vnstat detail"))
        with mock.patch.object(web.manage, "ports_data", return_value=[]):
            self.assertIn("0 up", web.system_tool_page(
                self.session, self.state, "ports"))
        with mock.patch.object(web.manage, "ports_data",
                               side_effect=OSError("<down>")):
            html = web.system_tool_page(self.session, self.state, "ports")
        self.assertIn("Could not read ports", html)
        self.assertIn("&lt;down&gt;", html)

    def test_group_route_auth_and_cancel_exact(self):
        web.set_credentials("admin", "a-long-password")
        handler = self.handler()
        handler.path = web._system_group_url(1)
        handler.current_session = lambda: (
            "t", dict(self.session, username=None))
        handler.do_GET()
        self.assertEqual(handler.result[-1], ("redirect", "/login"))
        html = web.system_tool_page(self.session, self.state, "clear-cache")
        self.assertIn(f'href="{web._system_group_url(3)}">Cancel</a>', html)
        self.assertIn('name="csrf"', html)


if __name__ == "__main__":
    unittest.main()
