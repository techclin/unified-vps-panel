"""System & Tools alignment tests: fake state, mocked subprocess/systemd.

Nothing here restarts, updates, uninstalls, touches TLS or talks to a
network. The one real child process is `python3 -c print(...)`, to prove
a detached job's log captures child output as well as manage.py's own.
"""
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
TMP = tempfile.mkdtemp(prefix="system-tools-test-")
os.environ.update({
    "VPS_AUTOSCRIPT_TEST": "1",
    "VPS_AUTOSCRIPT_ETC_DIR": TMP,
    "VPS_AUTOSCRIPT_STATE": os.path.join(TMP, "state.json"),
    "VPS_AUTOSCRIPT_MANAGE": str(ROOT / "manage.py"),
    "VPS_AUTOSCRIPT_PANEL_AUTH": os.path.join(TMP, "web-panel.json"),
    "VPS_AUTOSCRIPT_UNINSTALL_LOG": os.path.join(TMP, "uninstall.log"),
    "VPS_AUTOSCRIPT_NO_GEO": "1",
})
pathlib.Path(TMP, "state.json").write_text(json.dumps(
    {"version": 2, "domain": "example.com", "ssh": [], "xray": [],
     "hysteria": [], "dnstt": {}}))


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


manage = load("manage_under_test", "manage.py")
telegram = load("telegram_under_test", "telegram_bot.py")

EXPECTED = [
    ("service-status", "Service status", ""),
    ("restart-services", "Restart services", ""),
    ("ports", "Ports", ""),
    ("system-information", "System information", ""),
    ("bandwidth", "Bandwidth", "vnstat"),
    ("speedtest", "Speedtest (Ookla)", "official"),
    ("speedtest-history", "Speedtest history", "last 20"),
    ("change-domain", "Change domain", ""),
    ("fix-tls-certificate", "Fix TLS certificate", ""),
    ("renew-tls-certificate", "Renew TLS certificate", ""),
    ("cloudflare-dns", "Cloudflare DNS", "your token"),
    ("clear-cache", "Clear cache", ""),
    ("clear-logs", "Clear logs", ""),
    ("speed-limit", "Speed limit", "tc"),
    ("autokill-multi-login", "Autokill multi-login", ""),
    ("quic-block", "QUIC block", "Xray streaming"),
    ("slowdns", "SlowDNS", "status/setup"),
    ("update-script", "Update script", "from GitHub"),
    ("uninstall", "Uninstall", "danger"),
]


def fake_backends(mg):
    """Patch every read a panel screen needs; returns the patchers."""
    def printer(text):
        return lambda *a, **k: print(text)
    slow = {"script_present": True, "script_path": "/x/slowdns-setup.sh",
            "udp53_listening": True, "units": {}, "setup_possible": False,
            "refusal": "UDP 53 is the Hysteria/DNSTT multiplexer",
            "note": mg.SLOWDNS_NOTE}
    patches = [
        mock.patch.object(mg, "_service_states", return_value={"Xray": "green"}),
        mock.patch.object(mg, "service_status", printer("xray active")),
        mock.patch.object(mg, "ports_report",
                          printer("tcp 443 HAProxy  [up]")),
        mock.patch.object(mg, "system_info", printer("domain: example.com")),
        mock.patch.object(mg, "bandwidth", printer("vnstat table")),
        mock.patch.object(mg, "_vnstat_totals", return_value=None),
        mock.patch.object(mg, "_cert_days", return_value=42),
        mock.patch.object(mg, "speedtest_history", return_value=[]),
        mock.patch.object(mg, "last_speedtest", return_value=None),
        mock.patch.object(mg, "slowdns_status", return_value=slow),
        mock.patch.object(mg, "slowdns", printer("SlowDNS status")),
    ]
    for patcher in patches:
        patcher.start()
    return patches


class Base(unittest.TestCase):
    def setUp(self):
        shutil.rmtree(manage.SYSTEM_JOBS_DIR, ignore_errors=True)
        self.addCleanup(lambda: shutil.rmtree(
            manage.SYSTEM_JOBS_DIR, ignore_errors=True))

    def job_record(self, tool="clear-cache", **kw):
        record = {"id": "a" * 16, "tool": tool,
                  "label": manage.system_tool(tool)[2], "params": {},
                  "surface": "web", "state": "running",
                  "created": time.time(), "finished": None, "error": "",
                  "boot_id": manage._boot_id(), "delay": 0}
        record.update(kw)
        manage._write_system_job(record)
        return record


class RegistryAndValidators(Base):
    def test_registry_is_the_terminal_19(self):
        self.assertEqual([(t, l, h) for t, l, h, _k in manage.SYSTEM_TOOLS],
                         EXPECTED)

    def test_terminal_menu_uses_registry(self):
        source = (ROOT / "manage.py").read_text()
        self.assertIn("system_group_tools(index)", source)
        self.assertIn("{tid for tid, *_r in SYSTEM_TOOLS}", source)

    def test_autokill_typo_never_disables(self):
        with mock.patch.object(manage, "system_run") as run:
            for bad in ("enabel", "on", "yes", "", "disable "):
                with self.assertRaises(manage.ManageError):
                    manage.autokill_settings(bad)
            run.assert_not_called()

    def test_speed_limit_rejects_non_finite_and_negative(self):
        state = manage.load_state()
        for bad in (float("inf"), float("-inf"), float("nan"), -1, 0,
                    "inf", "nan", None, "fast"):
            with self.assertRaises(manage.ManageError):
                manage.limit_speed(state, "set", bad)

    def test_bandwidth_empty_vnstat_says_so(self):
        import contextlib, io
        out = io.StringIO()
        with mock.patch.object(manage, "TEST_MODE", False), \
                mock.patch.object(manage.shutil, "which",
                                  return_value="/usr/bin/vnstat"), \
                mock.patch.object(manage.subprocess, "run",
                                  return_value=subprocess.CompletedProcess(
                                      [], 0, "", "")), \
                contextlib.redirect_stdout(out):
            manage.bandwidth()
        self.assertIn("vnstat has no data yet", out.getvalue())

    def test_cloudflare_token_parameter_never_in_result(self):
        calls = []
        def api(token, method, path, payload=None, opener=None):
            calls.append((token, method, path))
            if path.startswith("/zones?name="):
                return [{"id": "z", "name": "example.com"}]
            if method == "GET":
                return [{"id": "1"}, {"id": "2"}]
            return {}
        with mock.patch.object(manage, "_cloudflare", api), \
                mock.patch.object(manage, "server_ipv4",
                                  return_value="8.8.8.8"):
            result = manage.cloudflare_dns(manage.load_state(),
                                           token="SECRET-TOKEN")
        self.assertEqual(result["action"], "updated")
        self.assertEqual(result["other_records"], 1)
        self.assertNotIn("SECRET-TOKEN", json.dumps(result))
        self.assertTrue(all(c[0] == "SECRET-TOKEN" for c in calls))

    def test_slowdns_refusal_and_legacy_password_by_env(self):
        state = manage.load_state()
        with mock.patch.object(manage, "unit_exists", return_value=True):
            with self.assertRaises(manage.ManageError) as ctx:
                manage.slowdns(state, "setup", ns="t.example.com",
                               password="pw")
            self.assertIn("multiplexer", str(ctx.exception))
        seen = {}
        def fake_run(cmd, **kw):
            seen.update(cmd=cmd, kw=kw)
            return subprocess.CompletedProcess(cmd, 0, "up", "")
        with mock.patch.object(manage, "unit_exists", return_value=False), \
                mock.patch.object(manage.os, "access", return_value=True), \
                mock.patch.object(manage, "system_run", fake_run):
            out = manage.slowdns(state, "setup", ns="t.example.com",
                                 password="SECRET-PW")
        self.assertEqual(out, "up")
        self.assertNotIn("SECRET-PW", seen["cmd"])
        self.assertEqual(seen["kw"]["env"]["SLOWDNS_PASSWORD"], "SECRET-PW")


class JobRunner(Base):
    def test_start_is_detached_params_by_file_and_exclusive(self):
        with mock.patch.object(manage.subprocess, "run",
                               return_value=subprocess.CompletedProcess(
                                   [], 0, "", "")) as run, \
                mock.patch.object(manage, "check_new_domain",
                                  return_value="example.com"):
            record = manage.start_system_job(
                "change-domain", {"domain": "new.example.com"},
                surface="telegram")
            with self.assertRaises(manage.ManageError):
                manage.start_system_job("clear-cache")
        cmd = run.call_args[0][0]
        self.assertEqual(cmd[0], "systemd-run")
        self.assertIn("--collect", cmd)
        self.assertIn("--no-block", cmd)  # else systemd-run waits for the job
        self.assertIn("--service-type=oneshot", cmd)
        self.assertEqual(cmd[-3:], ["system-job", "run", record["id"]])
        self.assertNotIn("new.example.com", cmd)
        saved = manage.system_job(record["id"])
        self.assertEqual(saved["params"], {"domain": "new.example.com"})
        self.assertEqual(oct(os.stat(
            manage._system_job_paths(record["id"])[0]).st_mode)[-3:], "600")

    def test_secrets_and_unknown_tools_cannot_be_jobs(self):
        for tool, params in (("cloudflare-dns", {"token": "x"}),
                             ("clear-cache", {"token": "x"}),
                             ("speedtest", {}), ("nope", {})):
            with self.assertRaises(manage.ManageError):
                manage.start_system_job(tool, params)

    def test_worker_captures_child_output_and_reports_done(self):
        self.job_record()
        def fake():
            print("own output")
            subprocess.run([sys.executable, "-c", "print('child output')"])
        with mock.patch.object(manage, "clear_cache", fake):
            self.assertEqual(manage.run_system_job("a" * 16), 0)
        record = manage.system_job("a" * 16)
        self.assertEqual(record["state"], "done")
        self.assertIn("own output", record["log_tail"])
        self.assertIn("child output", record["log_tail"])

    def test_worker_failure_and_interrupted(self):
        self.job_record()
        with mock.patch.object(manage, "clear_cache",
                               side_effect=manage.ManageError("nope")):
            self.assertEqual(manage.run_system_job("a" * 16), 1)
        self.assertEqual(manage.system_job("a" * 16)["error"], "nope")
        self.job_record(id="b" * 16, boot_id="another-boot")
        self.assertEqual(manage.system_job("b" * 16)["state"],
                         "interrupted")

    def test_restart_skips_legacy_stunnel(self):
        # Live 2026-12-13: restarting disabled stunnel4 beside our own
        # unit timed out after 5 min and its orphan held 445/777.
        present = {"ssh", "stunnel4", "vps-autoscript-stunnel"}
        with mock.patch.object(manage, "TEST_MODE", False), \
                mock.patch.object(manage, "unit_exists",
                                  side_effect=lambda u: u in present), \
                mock.patch.object(manage, "_unit_active",
                                  return_value=False, create=True), \
                mock.patch.object(manage, "system_run") as run:
            manage.restart_services()
        cmd = run.call_args[0][0]
        self.assertIn("vps-autoscript-stunnel", cmd)
        self.assertNotIn("stunnel4", cmd)

    def test_sync_mutation_refused_while_job_runs(self):
        self.job_record()
        with self.assertRaises(manage.ManageError):
            with manage.system_mutation_lock():
                pass

    def test_update_two_step_same_file_and_bot_restart(self):
        # A fake released v1.0.0 in a fake manifest, the way the real
        # check resolves one: exact commit, verified hash, sidecar.
        script = (b"#!/bin/bash\n# unified-vps-panel vps-autoscript\n"
                  b'SCRIPT_EDITION="unified-vps-panel"\n'
                  b'SCRIPT_VERSION="1.0.0"\n' + b"# padding\n" * 200)
        manifest = {"edition": "unified-vps-panel", "versions": [
            {"version": "1.0.0", "commit": "a" * 40,
             "installer_sha256": hashlib.sha256(script).hexdigest(),
             "released": "2026-12-13", "state_version": 2}]}
        response = mock.MagicMock()
        response.read.return_value = script
        response.__enter__ = lambda s: s
        response.__exit__ = lambda *a: False
        with mock.patch.object(manage.urllib.request, "urlopen",
                               return_value=response) as urlopen:
            info = manage.download_release("1.0.0", "update",
                                           manage.load_state(), manifest)
        self.assertTrue(urlopen.call_args[0][0].endswith(
            "/" + "a" * 40 + "/install.sh"))
        self.assertIn(manage.SYSTEM_JOBS_DIR, info["path"])
        with mock.patch.object(manage, "system_run") as run, \
                mock.patch.object(manage, "backup",
                                  return_value="/root/backup.json"), \
                mock.patch.object(manage, "_unit_active", return_value=True):
            manage.run_update(manage.load_state(), info["sha256"])
        self.assertEqual(run.call_args_list[0][0][0][:2],
                         ["bash", info["path"]])
        self.assertTrue(run.call_args_list[0][1]["env"]
                        ["VPS_AUTOSCRIPT_RAW"].endswith("/" + "a" * 40))
        self.assertIn("vps-autoscript-telegram",
                      run.call_args_list[1][0][0])
        pathlib.Path(info["path"]).write_bytes(b"tampered")
        with self.assertRaises(manage.ManageError):
            manage.run_update(manage.load_state(), info["sha256"])

    def test_secret_tool_in_memory_only(self):
        record = manage.start_secret_tool(
            "cloudflare-dns", lambda: {"message": "done, no secret"})
        for _ in range(100):
            status = manage.secret_tool_status(record["id"])
            if status["state"] != "running":
                break
            time.sleep(0.01)
        self.assertEqual(status["log_tail"], "done, no secret")
        files = [p for p in pathlib.Path(manage.SYSTEM_JOBS_DIR).rglob("*")
                 if p.is_file()]
        self.assertEqual([p.name for p in files], [".lock"])


def buttons(screen):
    return [b for row in screen[1].get("inline_keyboard", []) for b in row]


class TelegramPanel(Base):
    def setUp(self):
        super().setUp()
        self.patches = fake_backends(manage)
        self.addCleanup(lambda: [p.stop() for p in self.patches])
        self.panel = telegram.Panel(mg=manage)

    def test_hub_is_four_groups_and_groups_list_19_in_order(self):
        screen = self.panel.system_tools_screen()
        self.assertEqual(
            [b["callback_data"] for b in buttons(screen)
             if b.get("callback_data", "").startswith("st|g|")],
            [f"st|g|{i}" for i in range(1, 5)])
        seen = []
        for group in range(1, 5):
            page = self.panel.system_group_screen(group)
            tools = [b for b in buttons(page)
                     if b.get("callback_data", "").startswith("st|")
                     and not b["callback_data"].startswith("st|g|")]
            seen += tools
            for b in buttons(page):
                self.assertLessEqual(
                    len(b.get("callback_data", "").encode()), 64)
        self.assertEqual([b["callback_data"][3:] for b in seen],
                         [x for x, _l, _h in EXPECTED])
        for number, (button, (_t, label, hint)) in enumerate(
                zip(seen, EXPECTED), 1):
            self.assertIn(f"{number}. {label}", button["text"])
            if hint:
                self.assertIn(hint, button["text"])

    def test_every_tool_screen_opens_on_shared_backend(self):
        for tid, _label, _hint in EXPECTED:
            screen = self.panel.system_tool_screen(tid)
            self.assertTrue(screen[0], tid)
            for b in buttons(screen):
                self.assertLessEqual(
                    len(b.get("callback_data", "").encode()), 64, tid)

    def test_confirm_cancel_and_one_time_token(self):
        screen = self.panel.system_tool_screen("restart-services")
        self.assertIn("st|g|1", [b.get("callback_data")
                                 for b in buttons(screen)])
        token = [b["callback_data"] for b in buttons(screen)
                 if b.get("callback_data", "").startswith("st|confirm|")][0]
        record = {"id": "c" * 16, "tool": "restart-services",
                  "label": "Restart services", "state": "running",
                  "elapsed": 0, "error": "", "log_tail": ""}
        with mock.patch.object(manage, "start_system_job",
                               return_value=record) as start, \
                mock.patch.object(manage, "system_job", return_value=record):
            self.panel.handle_callback(token)
            start.assert_called_once_with("restart-services", {},
                                          surface="telegram")
            with self.assertRaises(ValueError):
                self.panel.handle_callback(token)

    def test_change_domain_and_speed_limit_validation(self):
        flow = self.panel._system_flow("change-domain", "domain")
        screen, finished = self.panel._advance_system_flow(flow, "not a domain")
        self.assertFalse(finished)
        flow = self.panel._system_flow("speed-limit", "mbps")
        _screen, finished = self.panel._advance_system_flow(flow, "inf")
        self.assertFalse(finished)

    def test_typed_run_and_delete(self):
        flow = self.panel._system_flow("update-script", "run",
                                       {"sha256": "d" * 64})
        screen, finished = self.panel._advance_system_flow(flow, "run")
        self.assertIn("cancelled", screen[0])
        flow = self.panel._system_flow("uninstall", "delete")
        screen, _f = self.panel._advance_system_flow(flow, "delete")
        self.assertIn("cancelled", screen[0])
        with mock.patch.object(manage, "start_system_job",
                               return_value={"id": "e" * 16}) as start:
            flow = self.panel._system_flow("uninstall", "delete")
            screen, _f = self.panel._advance_system_flow(flow, "DELETE")
        start.assert_called_once()
        self.assertIn("no completion message", screen[0])

    def test_admin_only_and_secret_message_deleted_first(self):
        bot = telegram.Telegram("fake", panel=self.panel)
        calls = []
        bot.call = lambda method, payload=None, timeout=30: \
            calls.append(method) or {}
        bot.handle_update({"message": {"from": {"id": 9},
                                       "chat": {"id": 1},
                                       "text": "/menu"}}, {7})
        self.assertEqual(calls, [])
        flow = self.panel._system_flow("cloudflare-dns", "token",
                                       secret=True)
        bot.flows[(1, 7)] = flow
        with mock.patch.object(
                manage, "cloudflare_dns",
                return_value={"message": "updated"}) as cf:
            bot.handle_update({"message": {"from": {"id": 7},
                                           "chat": {"id": 1},
                                           "message_id": 5,
                                           "text": "SECRET-TOKEN"}}, {7})
            for _ in range(100):
                if cf.called:
                    break
                time.sleep(0.01)
        self.assertEqual(calls[0], "deleteMessage")
        self.assertEqual(cf.call_args[1]["token"], "SECRET-TOKEN")
        for path in pathlib.Path(manage.SYSTEM_JOBS_DIR).rglob("*"):
            if path.is_file():
                self.assertNotIn("SECRET-TOKEN", path.read_text(
                    errors="replace"))


web = load("web_under_test", "web_panel.py")


class WebPanel(Base):
    def setUp(self):
        super().setUp()
        self.patches = fake_backends(web.manage)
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

    def test_hub_is_four_groups_and_groups_list_19_in_order(self):
        html = web.system_page(self.session, self.state)
        self.assertEqual(html.count('/system/groups/'), 4)
        self.assertNotIn('/system/tools/', html)
        found = []
        for group in range(1, 5):
            page = web.system_group_page(self.session, self.state, group)
            found += re.findall(r" (\d+)\. ([^<]+)</h2>", page)
            for _n, _t, _l, hint, _k in manage.system_group_tools(group):
                if hint:
                    self.assertIn(hint, page)
        self.assertEqual(found, [(str(i), label) for i, (_t, label, _h)
                                 in enumerate(EXPECTED, 1)])

    def test_every_tool_page_and_quic_moved(self):
        for tid, _label, _hint in EXPECTED:
            html = (web.speedtest_page(self.session, self.state)
                    if tid == "speedtest" else
                    web.system_tool_page(self.session, self.state, tid))
            self.assertIn("System &amp; Tools", html, tid)
        settings = web.settings_page(self.session, self.state)
        self.assertIn("/system/tools/quic-block", settings)
        self.assertNotIn("/settings/quic", settings)

    def test_csrf_and_auth(self):
        web.set_credentials("admin", "a-long-password")
        handler = self.handler()
        handler.path = "/system/tools/clear-cache"
        handler.current_session = lambda: ("t", dict(self.session))
        handler.read_form = lambda: {"csrf": "wrong", "action": "start"}
        handler.do_POST()
        self.assertEqual(handler.result[0][1], 403)
        handler = self.handler()
        handler.path = "/system/tools/clear-cache"
        anon = dict(self.session, username=None)
        handler.current_session = lambda: ("t", anon)
        handler.read_form = lambda: {"csrf": "csrf-token",
                                     "action": "start"}
        handler.do_POST()
        self.assertEqual(handler.result[0], ("redirect", "/login"))

    def test_actions_route_to_shared_backend(self):
        handler = self.handler()
        with mock.patch.object(web.manage, "start_system_job",
                               return_value={"id": "f" * 16}) as start:
            handler._system_action(self.session, "fix-tls-certificate",
                                   {"action": "start"})
        start.assert_called_once_with("fix-tls-certificate", surface="web")
        self.assertEqual(handler.result[0][1], "/system/jobs/" + "f" * 16)
        with self.assertRaises(ValueError):
            handler._system_action(self.session, "update-script",
                                   {"action": "run", "confirm": "run",
                                    "sha256": "d" * 64})
        # Real backend validator, under the real mutating lock.
        with self.assertRaises(web.manage.ManageError):
            handler._system_action(self.session, "speed-limit",
                                   {"action": "set", "mbps": "inf"})

    def test_cloudflare_secret_and_uninstall_reauth(self):
        web.set_credentials("admin", "a-long-password")
        handler = self.handler()
        with mock.patch.object(web.manage, "cloudflare_dns",
                               return_value={"message": "updated"}) as cf:
            handler._system_action(self.session, "cloudflare-dns",
                                   {"action": "start",
                                    "token": "SECRET-TOKEN"})
            for _ in range(100):
                if cf.called:
                    break
                time.sleep(0.01)
        self.assertEqual(cf.call_args[1]["token"], "SECRET-TOKEN")
        for path in pathlib.Path(web.manage.SYSTEM_JOBS_DIR).rglob("*"):
            if path.is_file():
                self.assertNotIn("SECRET-TOKEN",
                                 path.read_text(errors="replace"))
        with mock.patch.object(web.manage, "start_system_job") as start:
            with self.assertRaises(ValueError):
                handler._system_action(
                    self.session, "uninstall",
                    {"action": "start", "confirm": "DELETE",
                     "current_password": "wrong-password"})
            with self.assertRaises(ValueError):
                handler._system_action(
                    self.session, "uninstall",
                    {"action": "start", "confirm": "delete",
                     "current_password": "a-long-password"})
            start.assert_not_called()
            handler._system_action(
                self.session, "uninstall",
                {"action": "start", "confirm": "DELETE",
                 "current_password": "a-long-password"})
            start.assert_called_once_with("uninstall", surface="web")
        self.assertIn("no completion page", handler.result[-1][2])


    def test_get_routes_and_job_status_json(self):
        web.set_credentials("admin", "a-long-password")
        handler = self.handler()
        handler.current_session = lambda: ("t", dict(self.session))
        handler.send_json = lambda data, status=200: \
            handler.result.append(("json", data))
        handler.path = "/system/tools/ports"
        handler.do_GET()
        self.assertIn("3. Ports", handler.result[-1][2])
        record = {"id": "a" * 16, "tool": "clear-cache",
                  "label": "Clear cache", "state": "done", "elapsed": 3,
                  "error": "", "log_tail": "ok", "params": {}}
        with mock.patch.object(web.manage, "system_job",
                               return_value=record):
            handler.path = "/system/jobs/" + "a" * 16 + "/status"
            handler.do_GET()
        self.assertEqual(handler.result[-1][1]["state"], "done")
        self.assertNotIn("params", handler.result[-1][1])


if __name__ == "__main__":
    unittest.main()
