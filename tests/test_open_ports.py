"""v1.0.3 Ports menu: all open by default, one persistent setting.

Mocked UFW and source guards only: nothing here runs UFW, iptables, an
installer or a service. Live proof needs a real box and external TCP
and UDP checks in both modes.
"""
import contextlib
import io
import json
import pathlib
import re
import subprocess
import tempfile
import unittest
from unittest import mock

import test_system_tools as base

manage, telegram, web = base.manage, base.telegram, base.web
ROOT = pathlib.Path(__file__).resolve().parent.parent
INSTALL = (ROOT / "install.sh").read_text(encoding="utf-8")
MANAGE = (ROOT / "manage.py").read_text(encoding="utf-8")
LABELS = ["View current ports",
          "Open all ports not used by the script",
          "Close all ports not used by the script",
          "Open a specific port",
          "Close a specific port"]
NOTE = ("Incoming TCP + UDP together. Outgoing always stays open, "
        "or tunnels and updates would break.")


class PortsBase(base.Base):
    def setUp(self):
        super().setUp()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = pathlib.Path(self.tmp.name)
        self.state_path = root / "ports.json"
        self.defaults = root / "ufw-defaults"
        self.defaults.write_text(
            'IPV6=yes\nDEFAULT_FORWARD_POLICY="ACCEPT"\n')
        self.calls = []
        self.active = True
        self.verbose = ""
        for patcher in (
                mock.patch.object(manage, "PORTS_STATE_PATH",
                                  str(self.state_path)),
                mock.patch.object(manage, "UFW_DEFAULTS_PATH",
                                  str(self.defaults)),
                mock.patch.object(manage, "_ufw", self.fake_ufw),
                mock.patch.object(manage, "_reapply_nat",
                                  lambda: self.calls.append(("nat.sh",))),
                mock.patch.object(
                    manage, "_ports_service_aftercare",
                    lambda: self.calls.append(("aftercare",)))):
            patcher.start()
            self.addCleanup(patcher.stop)

    def fake_ufw(self, *args, check=True):
        self.calls.append(args)
        out = ""
        if args == ("status",):
            out = "Status: active\n" if self.active else "Status: inactive\n"
        elif args == ("status", "verbose"):
            out = self.verbose
        return subprocess.CompletedProcess(["ufw"] + list(args), 0, out, "")

    def save(self, mode, specific=None):
        self.state_path.write_text(json.dumps(
            {"mode": mode, "specific": specific or {}}))

    def saved(self):
        return json.loads(self.state_path.read_text())

    def index(self, call):
        return self.calls.index(call)


class Backend(PortsBase):
    def test_missing_is_open_and_apply_persists_it(self):
        self.assertEqual(manage.ports_settings()["mode"], "open")
        result = manage.apply_ports_settings()
        self.assertEqual(self.saved(), {"mode": "open", "specific": {}})
        self.assertIn("All ports open", result["message"])
        # Default allow before any old script allow is deleted.
        self.assertLess(self.index(("default", "allow", "incoming")),
                        self.index(("--force", "delete", "allow", "in",
                                    "22/tcp")))
        self.assertIn(("default", "allow", "outgoing"), self.calls)
        self.assertIn(("--force", "delete", "allow", "in",
                       "20000:30000/udp"), self.calls)
        self.assertNotIn(("default", "deny", "incoming"), self.calls)
        self.assertNotIn(("--force", "enable"), self.calls)
        self.assertEqual(self.calls[-1], ("nat.sh",))

    def test_close_all_allows_script_first_and_clears_specifics(self):
        self.save("open", {"3000": "closed", "4000": "open"})
        result = manage.change_ports("close-all")
        self.assertEqual(self.saved(), {"mode": "closed", "specific": {}})
        self.assertEqual(result["mode_label"], "Script ports only")
        specs = [c[3] for c in self.calls
                 if c[:3] == ("prepend", "allow", "in")]
        self.assertEqual(specs, manage._script_port_specs())
        for spec in ("22/tcp", "53/udp", "2083/tcp", "20000:30000/udp"):
            self.assertIn(spec, specs)
        # Every exact script deny goes before any script allow is
        # added, or live UFW would skip that allow as existing.
        first_allow = self.index(("prepend", "allow", "in", specs[0]))
        for spec in specs:
            self.assertLess(self.index(("--force", "delete", "deny",
                                        "in", spec)), first_allow, spec)
        deny = self.index(("default", "deny", "incoming"))
        self.assertLess(self.index(("prepend", "allow", "in",
                                    "20000:30000/udp")), deny)
        self.assertLess(deny, self.index(("default", "allow", "outgoing")))
        # Stale managed pairs go only after the deny is live.
        for call in (("--force", "delete", "deny", "in", "3000/tcp"),
                     ("--force", "delete", "deny", "in", "3000/udp"),
                     ("--force", "delete", "allow", "in", "4000/tcp"),
                     ("--force", "delete", "allow", "in", "4000/udp")):
            self.assertGreater(self.index(call), deny, call)

    def test_open_all_flips_default_first_and_clears_specifics(self):
        self.save("closed", {"3000": "open"})
        manage.change_ports("open-all")
        self.assertEqual(self.saved(), {"mode": "open", "specific": {}})
        allow = self.index(("default", "allow", "incoming"))
        for call in (("--force", "delete", "allow", "in", "22/tcp"),
                     ("--force", "delete", "allow", "in", "3000/tcp"),
                     ("--force", "delete", "allow", "in", "3000/udp")):
            self.assertGreater(self.index(call), allow, call)
        self.assertNotIn(("default", "deny", "incoming"), self.calls)
        self.assertNotIn(("default", "deny", "outgoing"), self.calls)

    def test_specific_pairs_in_both_modes_and_transitions(self):
        manage.change_ports("close", "3000")
        self.assertEqual(self.saved(),
                         {"mode": "open", "specific": {"3000": "closed"}})
        self.assertIn(("prepend", "deny", "in", "3000/tcp"), self.calls)
        self.assertIn(("prepend", "deny", "in", "3000/udp"), self.calls)
        self.calls.clear()
        manage.change_ports("open", 3000)   # exception flips in place
        # Contrary first, TCP+UDP both: live UFW skips prepending the
        # opposite action for a port/protocol it already has (the
        # SkipExistingUfw regression tests below prove the end state).
        for proto in ("tcp", "udp"):
            self.assertLess(
                self.index(("--force", "delete", "deny", "in",
                            f"3000/{proto}")),
                self.index(("prepend", "allow", "in", "3000/tcp")))
        self.save("closed", {})
        self.calls.clear()
        manage.change_ports("open", "3001")
        self.assertEqual(self.saved(),
                         {"mode": "closed", "specific": {"3001": "open"}})
        self.assertLess(self.index(("prepend", "allow", "in", "3001/udp")),
                        self.index(("default", "deny", "incoming")))
        self.calls.clear()
        manage.change_ports("close", "3002")
        self.assertIn(("prepend", "deny", "in", "3002/tcp"), self.calls)
        self.assertEqual(manage.ports_settings()["specific_opened"], [3001])
        self.assertEqual(manage.ports_settings()["specific_closed"], [3002])

    def test_apply_preserves_a_closed_box_and_never_opens_it(self):
        self.save("closed", {"3000": "open", "4000": "closed"})
        manage.apply_ports_settings()
        self.assertEqual(self.saved(),
                         {"mode": "closed",
                          "specific": {"3000": "open", "4000": "closed"}})
        self.assertNotIn(("default", "allow", "incoming"), self.calls)
        self.assertIn(("prepend", "allow", "in", "3000/tcp"), self.calls)
        self.assertIn(("prepend", "deny", "in", "4000/udp"), self.calls)

    def test_inactive_ufw_enabled_last_with_nat_and_aftercare(self):
        self.active = False
        self.save("closed", {})
        manage.apply_ports_settings()
        self.assertLess(self.index(("default", "deny", "incoming")),
                        self.index(("--force", "enable")))
        self.assertEqual(self.calls[-3:],
                         [("--force", "enable"), ("nat.sh",), ("aftercare",)])

    def test_defaults_ipv6_forward_and_reload(self):
        self.defaults.write_text(
            'IPV6=no\nDEFAULT_FORWARD_POLICY="DROP"\nOTHER=1\n')
        manage.apply_ports_settings()
        text = self.defaults.read_text()
        self.assertIn("IPV6=yes\n", text)
        self.assertIn('DEFAULT_FORWARD_POLICY="ACCEPT"\n', text)
        self.assertIn("OTHER=1\n", text)
        self.assertEqual(self.calls[-3:],
                         [("reload",), ("nat.sh",), ("aftercare",)])

    def test_invalid_setting_is_clear_and_never_reset(self):
        for text in ("not json", "[]",
                     '{"mode": "half", "specific": {}}',
                     '{"mode": "open", "specific": {}, "x": 1}',
                     '{"mode": "open", "specific": {"22": "closed"}}',
                     '{"mode": "open", "specific": {"03000": "open"}}',
                     '{"mode": "open", "specific": {"3000": "maybe"}}'):
            self.state_path.write_text(text)
            with self.assertRaises(manage.ManageError) as caught:
                manage.apply_ports_settings()
            self.assertIn("not reset", str(caught.exception))
            self.assertEqual(self.state_path.read_text(), text)
            self.assertEqual(self.calls, [])

    def test_protected_hopping_and_validation(self):
        for port in (22, 53, 443, 2083, 8388, "1194"):
            with self.assertRaises(manage.ManageError) as caught:
                manage.validate_specific_port(port)
            self.assertIn("used by the script", str(caught.exception))
        for port in (20000, 25000, 30000):
            with self.assertRaises(manage.ManageError) as caught:
                manage.validate_specific_port(port)
            self.assertIn("redirected to Hysteria2", str(caught.exception))
        for value in (0, 65536, -1, "", "3000-3001", "3000/tcp", "3.5",
                      "3000 4000", 3.5, True, None, "+3000"):
            with self.assertRaises(manage.ManageError):
                manage.validate_specific_port(value)
        self.assertEqual(manage.validate_specific_port(" 3000 "), 3000)
        self.assertEqual(manage.validate_specific_port(65535), 65535)

    def test_verify_saved_policy(self):
        self.save("closed", {"3000": "open"})
        self.verbose = ("Status: active\n"
                        "Default: deny (incoming), allow (outgoing), "
                        "allow (routed)\n")
        self.assertEqual(manage.ports_verify()["mode"], "closed")
        for verbose, defaults in (
                ("Status: inactive\n", None),
                ("Status: active\nDefault: allow (incoming), "
                 "allow (outgoing)\n", None),
                ("Status: active\nDefault: deny (incoming), "
                 "deny (outgoing)\n", None),
                (self.verbose, 'IPV6=no\nDEFAULT_FORWARD_POLICY="ACCEPT"\n'),
                (self.verbose, 'IPV6=yes\nDEFAULT_FORWARD_POLICY="DROP"\n')):
            self.verbose = verbose
            if defaults:
                self.defaults.write_text(defaults)
            with self.assertRaises(manage.ManageError):
                manage.ports_verify()
            self.defaults.write_text(
                'IPV6=yes\nDEFAULT_FORWARD_POLICY="ACCEPT"\n')

    def test_cli_status_confirmation_and_parser(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            manage.ports_command("status")
        for text in ("Mode: All ports open", "Specific opened: none",
                     "Specific closed: none", "Outgoing: open", NOTE):
            self.assertIn(text, out.getvalue())
        with self.assertRaises(manage.ManageError) as caught:
            manage.ports_command("close-all")
        self.assertIn("Other apps will become unreachable. "
                      "Script ports stay open.", str(caught.exception))
        self.assertEqual(self.calls, [])
        with contextlib.redirect_stdout(io.StringIO()):
            manage.ports_command("close-all", yes=True)
            manage.ports_command("open", "3000")
        self.assertEqual(self.saved(),
                         {"mode": "closed", "specific": {"3000": "open"}})
        args = manage.build_parser().parse_args(
            ["ports", "close-all", "--yes"])
        self.assertEqual((args.action, args.port, args.yes),
                         ("close-all", None, True))
        self.assertIsNone(manage.build_parser().parse_args(
            ["ports"]).action)


class SkipExistingUfw:
    """Real UFW's rule identity, proven live 2026-12-16 on Ubuntu
    22.04: rules are keyed by port/protocol spec alone, so prepending
    the opposite action for a spec already present is skipped
    ("Skipping inserting existing rule") and keeps the old action.
    Delete removes only a rule whose action matches. The call-list
    mock above cannot catch an ordering bug here; this can."""

    def __init__(self, rules=None):
        self.rules = dict(rules or {})       # spec -> "allow"/"deny"
        self.defaults = {}
        self.calls = []

    def __call__(self, *args, check=True):
        self.calls.append(args)
        out = ""
        if args == ("status",):
            out = "Status: active\n"
        elif args[:1] == ("prepend",):
            _prepend, verb, direction, spec = args
            if direction != "in":
                raise AssertionError(f"unexpected ufw call {args!r}")
            if spec in self.rules:
                out = "Skipping inserting existing rule\n"
            else:
                self.rules[spec] = verb
        elif args[:2] == ("--force", "delete"):
            _force, _delete, verb, direction, spec = args
            if direction != "in":
                raise AssertionError(f"unexpected ufw call {args!r}")
            if self.rules.get(spec) == verb:
                del self.rules[spec]
        elif args[:1] == ("default",):
            self.defaults[args[2]] = args[1]
        elif args not in (("reload",), ("--force", "enable")):
            raise AssertionError(f"unexpected ufw call {args!r}")
        return subprocess.CompletedProcess(["ufw"] + list(args), 0, out, "")


class RealUfwSemantics(PortsBase):
    """The live 2026-12-16 flip bug, as end states: adding the new
    rule before deleting the stale opposite meant UFW skipped the
    add, the delete then removed the only rule, and "Port 18080
    closed" left TCP+UDP reachable in open mode."""

    def use_ufw(self, rules):
        fake = SkipExistingUfw(rules)
        patcher = mock.patch.object(manage, "_ufw", fake)
        patcher.start()
        self.addCleanup(patcher.stop)
        return fake

    def test_fake_matches_the_live_skip_existing_behaviour(self):
        ufw = SkipExistingUfw({"18099/tcp": "allow"})
        out = ufw("prepend", "deny", "in", "18099/tcp").stdout
        self.assertIn("Skipping inserting existing rule", out)
        self.assertEqual(ufw.rules, {"18099/tcp": "allow"})
        ufw("--force", "delete", "deny", "in", "18099/tcp", check=False)
        self.assertEqual(ufw.rules, {"18099/tcp": "allow"})
        ufw("--force", "delete", "allow", "in", "18099/tcp", check=False)
        self.assertEqual(ufw.rules, {})

    def test_open_mode_close_specific_after_allow_really_denies(self):
        self.save("open", {"18080": "open"})
        ufw = self.use_ufw({"18080/tcp": "allow", "18080/udp": "allow",
                            "18081/tcp": "deny"})
        result = manage.change_ports("close", 18080)
        self.assertIn("Port 18080 closed", result["message"])
        self.assertEqual(ufw.rules.get("18080/tcp"), "deny")
        self.assertEqual(ufw.rules.get("18080/udp"), "deny")
        self.assertEqual(ufw.rules.get("18081/tcp"), "deny")   # untouched
        self.assertEqual(ufw.defaults,
                         {"incoming": "allow", "outgoing": "allow"})

    def test_closed_mode_open_specific_after_deny_really_allows(self):
        self.save("closed", {"18080": "closed"})
        ufw = self.use_ufw({"18080/tcp": "deny", "18080/udp": "deny",
                            "18081/tcp": "allow"})
        result = manage.change_ports("open", 18080)
        self.assertIn("Port 18080 open", result["message"])
        self.assertEqual(ufw.rules.get("18080/tcp"), "allow")
        self.assertEqual(ufw.rules.get("18080/udp"), "allow")
        self.assertEqual(ufw.rules.get("18081/tcp"), "allow")  # untouched
        self.assertEqual(ufw.defaults,
                         {"incoming": "deny", "outgoing": "allow"})

    def test_installer_apply_old_equals_new_contrary_rule(self):
        # apply_ports_settings passes old == new, so nothing is stale:
        # an operator or drifted opposite rule must still lose.
        for mode, value, contrary, wanted in (
                ("open", "closed", "allow", "deny"),
                ("closed", "open", "deny", "allow")):
            with self.subTest(mode=mode, value=value):
                self.save(mode, {"18080": value})
                ufw = self.use_ufw({"18080/tcp": contrary,
                                    "18080/udp": contrary})
                manage.apply_ports_settings()
                self.assertEqual(ufw.rules.get("18080/tcp"), wanted)
                self.assertEqual(ufw.rules.get("18080/udp"), wanted)

    def test_closed_operator_deny_on_script_ports_ends_allowed(self):
        self.save("closed", {})
        ufw = self.use_ufw({"22/tcp": "deny", "443/udp": "deny",
                            "2083/tcp": "deny",
                            "20000:30000/udp": "deny",
                            "18081/tcp": "deny"})
        manage.apply_ports_settings()
        for spec in manage._script_port_specs():
            self.assertEqual(ufw.rules.get(spec), "allow", spec)
        self.assertEqual(ufw.rules.get("18081/tcp"), "deny")   # untouched
        self.assertEqual(ufw.defaults,
                         {"incoming": "deny", "outgoing": "allow"})


class InstallerGuards(unittest.TestCase):
    def test_danted_log_is_logrotate_readable(self):
        # Live 2026-12-16: daily logrotate failed, Permission denied
        # on root-owned 640 danted.log under su $XRAY_USER.
        self.assertIn('chown "$XRAY_USER":root '
                      '/var/log/vps-autoscript/danted.log', INSTALL)

    def test_components_first_then_one_backend(self):
        fetch = INSTALL.index('fetch_component web_panel.py')
        log = INSTALL.index(
            'step "Configuring UFW ports (TCP + UDP; all open by default)"')
        apply = INSTALL.index('"$LIB_DIR/manage.py" ports apply')
        self.assertLess(fetch, log)
        self.assertLess(log, apply)
        # No duplicated bash firewall logic, and no reset anywhere.
        self.assertNotRegex(INSTALL, r"(?m)^\s*ufw\b")
        self.assertNotIn("ufw reset", INSTALL)
        self.assertNotRegex(MANAGE, r'_ufw\([^)]*"reset"')
        self.assertNotIn('"reset",', MANAGE.split("def _apply_ports")[1]
                         .split("def ")[0])

    def test_verification_checks_the_saved_policy(self):
        self.assertIn('check_cmd "UFW ports setting applied (TCP + UDP)" '
                      'ports_verify_retry', INSTALL)
        self.assertIn('"$LIB_DIR/manage.py" ports verify', INSTALL)
        for text in ("Status: active", "allow \\(outgoing\\)", "IPV6=yes",
                     'DEFAULT_FORWARD_POLICY="ACCEPT"'):
            self.assertIn(text, MANAGE)

    def test_script_ports_mirror_install_sh_exactly(self):
        tcp = re.search(r"PUBLIC_TCP=\(([^)]+)\)", INSTALL).group(1)
        tcp = [2083 if item == '"$PANEL_PORT"' else int(item)
               for item in tcp.split()]
        udp = [int(item) for item in
               re.search(r"PUBLIC_UDP=\(([^)]+)\)", INSTALL).group(1).split()]
        self.assertEqual(list(manage.PUBLIC_TCP_PORTS), tcp)
        self.assertEqual(list(manage.PUBLIC_UDP_PORTS), udp)
        self.assertIn(2083, manage.PUBLIC_TCP_PORTS)

    def test_no_script_rule_blocks_ordinary_outgoing(self):
        self.assertNotIn('"OUTPUT"', MANAGE)
        self.assertNotRegex(INSTALL, r"iptables[^\n]*\bOUTPUT\b")
        self.assertNotIn('("default", "deny", "outgoing")', MANAGE)
        self.assertIn('state["block_quic"] = bool(state.get("block_quic", False))',
                      MANAGE)
        self.assertIn('"geoip:private"', MANAGE)

    def test_hopping_is_local_destination_only(self):
        self.assertIn("iptables -t nat -C PREROUTING -p udp -m addrtype "
                      "--dst-type LOCAL --dport 20000:30000", INSTALL)
        self.assertIn("while iptables -t nat -D PREROUTING -p udp "
                      "--dport 20000:30000", INSTALL)
        self.assertIn('"--dst-type", "LOCAL"', MANAGE)

    def test_nat_sh_checks_are_silent(self):
        # Live 2026-12-16: iptables-nft -C prints the matching rule to
        # stdout, so every ports change printed ten iptables lines.
        nat = INSTALL.split('cat > "$LIB_DIR/nat.sh" <<\'EOF\'')[1] \
            .split("\nEOF\n")[0]
        checks = [line for line in nat.splitlines()
                  if not line.lstrip().startswith("#")
                  and "iptables" in line and " -C " in line]
        self.assertEqual(len(checks), 6)
        for line in checks:
            self.assertIn(">/dev/null 2>&1", line, line)

    def test_explicit_drops_still_present(self):
        self.assertIn("systemctl enable --now fail2ban", INSTALL)
        self.assertIn("ignoreip = 127.0.0.1/8 ::1", INSTALL)
        self.assertIn('chain = "VPS-SOCKS-LIMIT"', MANAGE)
        self.assertIn('for port in ("1080", "1081", "3128")', MANAGE)
        self.assertIn('run("-I", "INPUT", "1", "-p", "tcp", "--dport", '
                      'port, "-j", chain)', MANAGE)
        self.assertIn('"vps-autoscript-session-watch"', MANAGE)


class Parity(PortsBase):
    def setUp(self):
        super().setUp()
        self.save("closed", {"3000": "open", "4000": "closed"})

    def assert_order(self, text):
        positions = [text.index(label) for label in LABELS]
        self.assertEqual(positions, sorted(positions), text)

    def test_registry_and_terminal(self):
        self.assertEqual([label for _n, _a, label in manage.PORTS_OPTIONS],
                         LABELS)
        self.assertEqual(manage.SYSTEM_TOOLS[2][:2], ("ports", "Ports"))
        self.assertEqual(len(manage.SYSTEM_TOOLS), 19)
        text = "\n".join(manage._terminal_ports_menu_lines(80))
        self.assert_order(text)
        for word in ("Script ports only", "Specific opened", "3000",
                     "Specific closed", "4000", "Outgoing", "Back",
                     "Main menu"):
            self.assertIn(word, text)
        self.assertIn("Incoming TCP + UDP together.", text)

    def test_terminal_menu_confirm_specific_view_and_nav(self):
        self.state_path.unlink()
        out = io.StringIO()
        answers = ["3", "no", "3", "YES", "4", "3000", "1", "", "0"]
        with mock.patch("builtins.input", side_effect=answers), \
                mock.patch.object(manage, "_clear"), \
                mock.patch.object(manage, "ports_data", return_value=[]), \
                contextlib.redirect_stdout(out):
            self.assertEqual(manage._ports_menu(), "back")
        self.assertIn("Other apps will become unreachable.", out.getvalue())
        self.assertIn("1. VIEW CURRENT PORTS", out.getvalue())
        self.assertEqual(self.saved(),
                         {"mode": "closed", "specific": {"3000": "open"}})

    def test_telegram_screen_callbacks_confirm_and_flow(self):
        panel = telegram.Panel(mg=manage)
        text, keyboard = panel.ports_screen()
        for word in ("Script ports only", "Specific opened", "3000",
                     "Specific closed", "4000", "Outgoing", NOTE):
            self.assertIn(word, text)
        rows = keyboard["inline_keyboard"]
        self.assertEqual([row[0]["text"] for row in rows[:5]],
                         [f"{i}. {label}" for i, label in enumerate(LABELS, 1)])
        self.assertEqual([row[0]["callback_data"] for row in rows[:5]],
                         ["st|ports|view", "st|ports|open-all",
                          "st|ports|close-all", "st|ports|open",
                          "st|ports|close"])
        self.assertEqual([b["callback_data"] for b in rows[-1]],
                         ["st|g|1", "menu"])
        confirm, _flow, _clear = panel.handle_callback("st|ports|close-all")
        self.assertIn("Other apps will become unreachable. "
                      "Script ports stay open.", confirm[0])
        self.assertEqual(self.calls, [])          # asking changed nothing
        _screen, flow, _clear = panel.handle_callback("st|ports|open")
        screen, done = panel._advance_system_flow(flow, "5000")
        self.assertTrue(done)
        self.assertIn("Port 5000 open", screen[0])
        self.assertEqual(self.saved()["specific"]["5000"], "open")
        with mock.patch.object(manage, "ports_data", return_value=[]):
            view = panel.handle_callback("st|ports|view")[0]
        self.assertIn("1. View current ports", view[0])

    def test_web_page_forms_and_post(self):
        session = {"username": "admin", "csrf": "csrf-token", "flash": []}
        wm = web.manage
        with mock.patch.object(wm, "PORTS_STATE_PATH", str(self.state_path)), \
                mock.patch.object(wm, "ports_data", return_value=[
                    {"proto": "tcp", "ports": "443", "what": "HAProxy",
                     "mark": "up", "status": "up"}]):
            html = web.system_tool_page(session, wm.load_state(), "ports")
        self.assert_order(html)
        for text in ("Script ports only", "Specific opened", "3000",
                     "Specific closed", "4000", "Outgoing", NOTE,
                     'href="#current-ports"', 'id="current-ports"',
                     "<table>", "HAProxy", 'name="csrf"',
                     'data-confirm="Other apps will become unreachable. '
                     'Script ports stay open."'):
            self.assertIn(text, html)
        for action in ("open-all", "close-all", "open", "close"):
            self.assertIn(f'name="action" value="{action}"', html)
        self.assertEqual(html.count('name="port"'), 2)
        handler = object.__new__(web.PanelHandler)
        handler.result = []
        handler.redirect = lambda url, extra=(): handler.result.append(url)
        with mock.patch.object(wm, "change_ports",
                               return_value={"message": "done"}) as change:
            handler._system_action(session, "ports",
                                   {"action": "close", "port": "3000"})
        change.assert_called_once_with("close", "3000")
        self.assertEqual(handler.result, ["/system/tools/ports"])


class ListenerBinds(unittest.TestCase):
    def test_internal_services_are_loopback_bound(self):
        for text in ("listen 127.0.0.1:10080 default_server;",
                     "listen 127.0.0.1:10008",
                     "Environment=WS_LISTEN_HOST=127.0.0.1",
                     "Environment=PAYLOAD_LISTEN_HOST=127.0.0.1",
                     'server.bind(("127.0.0.1", port))',
                     "management 127.0.0.1 $mgmt",
                     "dnstt-server -udp 127.0.0.1:10053",
                     "10012 10014 10015 10016 10020 10021 10080 10085"):
            self.assertIn(text, INSTALL)
        for text in ('"tag": "api", "listen": "127.0.0.1", "port": 10085',
                     'f"{proto}-ws", "127.0.0.1"',
                     'f"{proto}-grpc", "127.0.0.1"',
                     '"127.0.0.1:10014"'):
            self.assertIn(text, MANAGE)

    def test_intended_public_services_unchanged(self):
        for text in ("bind :80", "bind :443 ssl", "accept = 445",
                     "accept = 777", "internal: 0.0.0.0 port = 1080",
                     "port 1194"):
            self.assertIn(text, INSTALL)
        self.assertIn('"listen: :443"', MANAGE)
        self.assertIn('"shadowsocks-direct", None, 8388', MANAGE)
        panel = (ROOT / "web_panel.py").read_text(encoding="utf-8")
        self.assertIn('"VPS_AUTOSCRIPT_PANEL_BIND", "0.0.0.0"', panel)
        self.assertIn("is loopback only", panel)


class Release(unittest.TestCase):
    def test_version_changelog_readme_and_manifest(self):
        self.assertEqual(
            re.findall(r'(?m)^SCRIPT_VERSION="([^"]+)"$', INSTALL),
            ["1.0.10"])
        manifest = json.loads((ROOT / "versions.json").read_text())
        self.assertIn([v["version"] for v in manifest["versions"]],
                      (["1.0.0", "1.0.1", "1.0.2", "1.0.3", "1.0.4", "1.0.5", "1.0.6", "1.0.7", "1.0.8", "1.0.9"],
                       ["1.0.0", "1.0.1", "1.0.2", "1.0.3", "1.0.4", "1.0.5", "1.0.6", "1.0.7", "1.0.8", "1.0.9", "1.0.10"]))
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertRegex(changelog, r"(?m)^## v?1\.0\.3$")
        self.assertIn("All ports are open by default, TCP and UDP", changelog)
        self.assertIn("Ports menu", changelog)
        self.assertIn("loopback", changelog)
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("all ports are open by default", readme.lower())
        self.assertIn("System & Tools → Ports", readme)
        self.assertIn("TCP and UDP", readme)

    def test_global_strings_in_all_14_languages(self):
        if "MSG_en[configuring_ufw]" not in INSTALL:
            self.skipTest("not the multi-language edition")
        self.fail("the Global edition carries its own language checks")


if __name__ == "__main__":
    unittest.main()
