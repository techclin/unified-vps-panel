"""Versioning tests: fake manifest, fake installers, no network.

The only real child processes are the fake installers themselves (small
bash scripts that write a version marker and nothing else) and the
install.sh marker snippet, run as a file and from stdin. Nothing here
touches a server, a service, TLS or GitHub: urlopen is a dict.
"""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
TMP = tempfile.mkdtemp(prefix="versions-test-")
os.environ.update({
    "VPS_AUTOSCRIPT_TEST": "1",
    "VPS_AUTOSCRIPT_ETC_DIR": TMP,
    "VPS_AUTOSCRIPT_STATE": os.path.join(TMP, "state.json"),
    "VPS_AUTOSCRIPT_VERSION_FILE": os.path.join(TMP, "version.json"),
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


manage = load("manage_versions_under_test", "manage.py")
telegram = load("telegram_versions_under_test", "telegram_bot.py")
web = load("web_versions_under_test", "web_panel.py")
web.manage = manage     # one instance, so a patch is seen by every surface


def commit_for(version):
    return hashlib.sha1(f"commit-{version}".encode()).hexdigest()


def installer(version, edition="unified-vps-panel", body=b"exit 0\n"):
    return (f"#!/usr/bin/env bash\n# {edition} fake installer\n"
            f'SCRIPT_EDITION="{edition}"\n'
            f'SCRIPT_VERSION="{version}"\n').encode() \
        + body + b"# padding\n" * 200


# A fake installer that behaves like the real one's ending: it records
# the raw base it was handed and writes the version marker, hash of the
# exact file running included.
FAKE_BODY = b"""printf '%s %s\\n' "$VPS_AUTOSCRIPT_RAW" "$*" > "$FAKE_INSTALLER_LOG"
hash="$(sha256sum "$0" | awk '{print $1}')"
printf '{"edition": "%s", "version": "%s", "installer_sha256": "%s", "installed_at": "2026-12-13T00:00:00Z"}\\n' \\
    "$SCRIPT_EDITION" "$SCRIPT_VERSION" "$hash" > "$VPS_AUTOSCRIPT_VERSION_FILE"
"""


def build(*entries):
    """(manifest, scripts-by-commit) from version strings or dicts."""
    versions, scripts = [], {}
    for entry in entries:
        if isinstance(entry, str):
            entry = {"version": entry}
        version = entry["version"]
        script = entry.get("script") or installer(version)
        commit = entry.get("commit") or commit_for(version)
        scripts[commit] = script
        versions.append({
            "version": version, "commit": commit,
            "installer_sha256": entry.get(
                "installer_sha256", hashlib.sha256(script).hexdigest()),
            "released": entry.get("released", "2026-12-13"),
            "state_version": entry.get("state_version", 2)})
    return {"edition": "unified-vps-panel", "versions": versions}, scripts


class Response:
    def __init__(self, body):
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, limit=-1):
        return self.body if limit < 0 else self.body[:limit]


@contextlib.contextmanager
def serve(manifest, scripts=None):
    urls = []

    def urlopen(url, timeout=None):
        urls.append(url)
        if url == manage.VERSIONS_URL:
            body = manifest if isinstance(manifest, bytes) \
                else json.dumps(manifest).encode()
        else:
            body = (scripts or {})[url.rsplit("/", 2)[-2]]
        return Response(body)

    with mock.patch.object(manage.urllib.request, "urlopen", urlopen):
        yield urls


class Base(unittest.TestCase):
    def setUp(self):
        shutil.rmtree(manage.SYSTEM_JOBS_DIR, ignore_errors=True)
        with contextlib.suppress(OSError):
            os.unlink(manage.VERSION_FILE)
        self.state = manage.load_state()
        self.manifest, self.scripts = build("1.0.0", "1.1.0")

    def hash_of(self, version):
        return hashlib.sha256(
            self.scripts[commit_for(version)]).hexdigest()

    def marker(self, version="1.0.0", digest="match", **kw):
        data = {"edition": "unified-vps-panel", "version": version,
                "installer_sha256": self.hash_of(version)
                if digest == "match" else digest,
                "installed_at": "2026-12-13T00:00:00Z"}
        data.update(kw)
        pathlib.Path(manage.VERSION_FILE).write_text(json.dumps(data))
        return data

    def status(self, manifest=None, state=None):
        return manage.update_status(state or self.state,
                                    manifest or self.manifest)


class MarkerAndSemver(Base):
    def test_version_tuple_numeric_and_v_input(self):
        self.assertEqual(manage.version_tuple("1.10.0"), (1, 10, 0))
        self.assertGreater(manage.version_tuple("1.10.0"),
                           manage.version_tuple("1.9.9"))
        self.assertEqual(manage.version_tuple(" v1.2.3 "), (1, 2, 3))
        for bad in ("1.2", "1.2.3.4", "1.02.3", "1.2.3-rc1", "main", "",
                    None, 1.2, "https://example.com/install.sh"):
            self.assertIsNone(manage.version_tuple(bad), bad)

    def test_marker_missing_corrupt_and_wrong(self):
        marker = manage.installed_version()
        self.assertFalse(marker["known"])
        self.assertIn("no version marker", marker["error"])
        for text in ("not json", "[]", '"1.0.0"'):
            pathlib.Path(manage.VERSION_FILE).write_text(text)
            self.assertFalse(manage.installed_version()["known"], text)
        self.marker(edition="vps-autoscript")
        self.assertIn("not this edition",
                      manage.installed_version()["error"])
        for version in ("v1.0.0", "1.0", "01.0.0", "1.0.0 "):
            self.marker(version=version, digest=None)
            self.assertFalse(manage.installed_version()["known"], version)

    def test_marker_known_unknown_hash_and_bad_stamp(self):
        self.marker(digest=None)
        marker = manage.installed_version()
        self.assertTrue(marker["known"])
        self.assertIsNone(marker["installer_sha256"])
        self.assertEqual(manage.version_label(marker), "v1.0.0")
        self.marker(digest="not-a-hash", installed_at="yesterday")
        marker = manage.installed_version()
        self.assertTrue(marker["known"])
        self.assertIsNone(marker["installer_sha256"])
        self.assertIsNone(marker["installed_at"])

    def test_version_report_and_headers(self):
        self.marker()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(manage.main(["version"]), 0)
        self.assertIn("unified-vps-panel", out.getvalue())
        self.assertIn("1.0.0", out.getvalue())
        self.assertIn("v1.0.0", "\n".join(manage._banner(100)))
        self.assertIn("v1.0.0", "\n".join(
            manage._mini_header(self.state, "SYSTEM & TOOLS", 100)))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            manage.system_info(self.state)
        self.assertIn("© TECHCLIN UNIFIED VPS [ v1.0.0 ]", out.getvalue())


class Manifest(Base):
    def test_repo_manifest_is_valid(self):
        data = json.loads((ROOT / "versions.json").read_text())
        clean = manage.validate_versions_manifest(data)
        self.assertEqual(clean["edition"], "unified-vps-panel")
        self.assertIn("1.0.0", [e["version"] for e in clean["versions"]])

    def test_sort_and_extra_fields_dropped(self):
        manifest, _s = build("1.10.0", "1.9.0", "1.0.0")
        manifest["versions"][0]["future_field"] = "x"
        clean = manage.validate_versions_manifest(manifest)
        self.assertEqual([e["version"] for e in clean["versions"]],
                         ["1.0.0", "1.9.0", "1.10.0"])
        self.assertNotIn("future_field", clean["versions"][-1])

    def test_strict_refusals(self):
        good, _s = build("1.0.0")
        cases = []
        cases.append([])
        cases.append(dict(good, edition="vps-autoscript"))
        cases.append(dict(good, versions={}))
        cases.append({"edition": "unified-vps-panel",
                      "versions": good["versions"] * 2})
        for key, value in (("version", "v1.0.0"), ("version", "1.0"),
                           ("commit", "abc123"), ("commit", "A" * 40),
                           ("installer_sha256", "a" * 63),
                           ("released", "2026-02-30"),
                           ("released", "13/12/2026"),
                           ("state_version", True), ("state_version", 0),
                           ("state_version", "2"), ("state_version", 9999)):
            entry = dict(good["versions"][0], **{key: value})
            cases.append({"edition": "unified-vps-panel",
                          "versions": [entry]})
        same_commit, _s = build("1.0.0", {"version": "1.1.0",
                                          "commit": commit_for("1.0.0")})
        cases.append(same_commit)
        for case in cases:
            with self.assertRaises(manage.ManageError):
                manage.validate_versions_manifest(case)

    def test_fetch_network_and_json_errors_are_plain(self):
        with mock.patch.object(
                manage.urllib.request, "urlopen",
                side_effect=urllib.error.URLError("no route")):
            with self.assertRaises(manage.ManageError) as caught:
                manage.fetch_versions()
        self.assertIn("could not download the release manifest",
                      str(caught.exception))
        self.assertIn("Nothing was changed", str(caught.exception))
        with serve(b"<html>not json"):
            with self.assertRaises(manage.ManageError) as caught:
                manage.fetch_versions()
        self.assertIn("not valid JSON", str(caught.exception))
        with serve(self.manifest, self.scripts) as urls:
            self.assertEqual(len(manage.fetch_versions()["versions"]), 2)
        self.assertEqual(urls, [manage.VERSIONS_URL])
        self.assertTrue(manage.VERSIONS_URL.endswith("/main/versions.json"))


class States(Base):
    def test_empty_manifest(self):
        self.marker()
        status = self.status({"edition": "unified-vps-panel",
                              "versions": []})
        self.assertEqual(status["status"], "no-releases")
        self.assertIn("No released versions", status["message"])
        self.assertIsNone(status["update"])
        self.assertEqual(status["previous"], [])

    def test_latest_modified_and_unknown_hash(self):
        self.marker("1.1.0")
        status = self.status()
        self.assertEqual(status["status"], "latest")
        self.assertEqual(status["repair"]["version"], "1.1.0")
        self.assertEqual([e["version"] for e in status["previous"]],
                         ["1.0.0"])
        self.marker("1.1.0", digest="b" * 64)
        status = self.status()
        self.assertEqual(status["status"], "modified")
        self.assertIn("does not match", status["message"])
        self.marker("1.1.0", digest=None)
        status = self.status()
        self.assertEqual(status["status"], "modified")
        self.assertIn("hash is unknown", status["message"])
        self.assertEqual(status["repair"]["version"], "1.1.0")

    def test_update_available_variants(self):
        self.marker("1.0.0")
        status = self.status()
        self.assertEqual(status["status"], "update-available")
        self.assertEqual(status["update"]["version"], "1.1.0")
        self.assertIsNone(status["repair"])
        self.marker("1.0.0", digest="b" * 64)
        status = self.status()
        self.assertEqual(status["update"]["version"], "1.1.0")
        self.assertEqual(status["repair"]["version"], "1.0.0")
        self.marker("1.0.5", digest=None)
        status = self.status()
        self.assertEqual(status["status"], "update-available")
        self.assertIn("not a released version", status["message"])
        self.assertEqual([e["version"] for e in status["previous"]],
                         ["1.0.0"])

    def test_newer_and_unknown(self):
        self.marker("2.0.0", digest=None)
        status = self.status()
        self.assertEqual(status["status"], "newer")
        self.assertIsNone(status["update"])
        self.assertEqual([e["version"] for e in status["previous"]],
                         ["1.1.0", "1.0.0"])
        os.unlink(manage.VERSION_FILE)
        status = self.status()
        self.assertEqual(status["status"], "unknown")
        self.assertEqual(status["update"]["version"], "1.1.0")
        self.assertEqual([e["version"] for e in status["previous"]],
                         ["1.0.0"])

    def test_state_version_refusal(self):
        manifest, scripts = build({"version": "1.0.0", "state_version": 1},
                                  "1.1.0")
        self.scripts = scripts
        self.marker("1.1.0")
        status = self.status(manifest)
        self.assertFalse(status["previous"][0]["installable"])
        self.assertIn("state is already version 2",
                      status["previous"][0]["refusal"])
        with serve(manifest, scripts):
            with self.assertRaises(manage.ManageError) as caught:
                manage.download_release("1.0.0", "rollback", self.state,
                                        manifest)
        self.assertIn("refusing", str(caught.exception))


class DownloadAndRun(Base):
    def test_action_semantics_and_resolution(self):
        manifest, scripts = build("1.0.0", "1.1.0", "1.2.0")
        self.scripts = scripts
        self.marker("1.0.0")
        bad = (("1.1.0", "update"),      # an update is the latest
               ("1.2.0", "repair"), ("1.0.0", "rollback"),
               ("1.2.0", "rollback"), ("9.9.9", "update"),
               ("1.2.0", "downgrade"), ("main", "update"),
               ("https://example.com/x", "update"))
        with serve(manifest, scripts):
            for version, action in bad:
                with self.assertRaises(manage.ManageError, msg=(version,
                                                                action)):
                    manage.download_release(version, action, self.state,
                                            manifest)
            info = manage.download_release("v1.2.0", "update", self.state,
                                           manifest)
        self.assertEqual(info["version"], "1.2.0")
        self.assertEqual(info["commit"], commit_for("1.2.0"))
        self.assertTrue(info["url"].endswith(
            f"/{commit_for('1.2.0')}/install.sh"))
        os.unlink(manage.VERSION_FILE)
        with serve(manifest, scripts):
            with self.assertRaises(manage.ManageError):
                manage.download_release("1.2.0", "rollback", self.state,
                                        manifest)

    def test_installer_mismatches_refused(self):
        self.marker("1.0.0")
        cases = [
            {"version": "1.1.0", "installer_sha256": "c" * 64},
            {"version": "1.1.0",
             "script": installer("1.1.0", edition="vps-autoscript")},
            {"version": "1.1.0", "script": installer("1.0.9")},
            {"version": "1.1.0", "script": b"#!/bin/bash\n"},
            {"version": "1.1.0",
             "script": installer("1.1.0")
             + b'SCRIPT_VERSION="1.1.0"\n'},
        ]
        for case in cases:
            manifest, scripts = build("1.0.0", case)
            with serve(manifest, scripts):
                with self.assertRaises(manage.ManageError, msg=str(case)[:60]):
                    manage.download_release("1.1.0", "update", self.state,
                                            manifest)

    def downloaded(self, action="update"):
        self.marker("1.0.0" if action == "update" else "1.1.0")
        version = "1.1.0" if action == "update" else "1.0.0"
        with serve(self.manifest, self.scripts):
            return manage.download_release(version, action, self.state,
                                           self.manifest)

    def test_sidecar_modes_and_job_params(self):
        info = self.downloaded()
        sidecar = pathlib.Path(info["path"][:-3] + ".json")
        meta = json.loads(sidecar.read_text())
        self.assertEqual(set(meta),
                         {"version", "commit", "action", "edition", "url"})
        self.assertEqual(meta["action"], "update")
        for path, mode in ((info["path"], 0o700), (str(sidecar), 0o600),
                           (os.path.dirname(info["path"]), 0o700)):
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), mode)
        with mock.patch.dict(os.environ,
                             {"VPS_AUTOSCRIPT_RAW_BASE":
                              manage.REPO_RAW_BASE}), \
                mock.patch.object(
                    manage.subprocess, "run",
                    return_value=subprocess.CompletedProcess([], 0, "",
                                                             "")) as run:
            record = manage.start_system_job(
                "update-script", {"sha256": info["sha256"]}, surface="web")
        self.assertEqual(record["params"], {"sha256": info["sha256"]})
        cmd = run.call_args[0][0]
        self.assertTrue(any(c.startswith("--setenv=VPS_AUTOSCRIPT_RAW_BASE=")
                            for c in cmd))
        self.assertNotIn(info["sha256"], " ".join(cmd))

    def test_tampered_file_and_metadata_refused(self):
        info = self.downloaded()
        sidecar = pathlib.Path(info["path"][:-3] + ".json")
        good = sidecar.read_text()
        for change in ({"commit": "d" * 40}, {"action": "uninstall"},
                       {"edition": "vps-autoscript"},
                       {"url": "https://example.com/install.sh"},
                       {"version": "1.0.0"}):
            meta = dict(json.loads(good), **change)
            sidecar.write_text(json.dumps(meta))
            with self.assertRaises(manage.ManageError, msg=str(change)):
                manage.downloaded_release(info["sha256"])
        sidecar.write_text(good)
        pathlib.Path(info["path"]).write_bytes(b"tampered" * 200)
        with self.assertRaises(manage.ManageError):
            manage.downloaded_release(info["sha256"])

    def test_backup_first_exact_commit_env_and_bot(self):
        info = self.downloaded()
        calls = []
        with mock.patch.object(
                    manage, "backup",
                    side_effect=lambda s: calls.append("backup")
                    or "/root/backup.json"), \
                mock.patch.object(
                    manage, "system_run",
                    side_effect=lambda cmd, **kw: calls.append((cmd, kw))), \
                mock.patch.object(manage, "_unit_active", return_value=True):
            with contextlib.redirect_stdout(io.StringIO()):
                manage.run_update(self.state, info["sha256"])
        self.assertEqual(calls[0], "backup")
        cmd, kw = calls[1]
        self.assertEqual(cmd, ["bash", info["path"], "--domain",
                               "example.com", "--skip-dns-check"])
        self.assertEqual(kw["env"]["VPS_AUTOSCRIPT_RAW"],
                         f"{manage.REPO_RAW_BASE}/{commit_for('1.1.0')}")
        self.assertIn("vps-autoscript-telegram", calls[2][0])

    def test_backup_failure_aborts_and_bot_stays_off(self):
        info = self.downloaded()
        with mock.patch.object(manage, "backup",
                               side_effect=OSError("disk full")), \
                mock.patch.object(manage, "system_run") as run:
            with self.assertRaises(manage.ManageError) as caught:
                with contextlib.redirect_stdout(io.StringIO()):
                    manage.run_update(self.state, info["sha256"])
        self.assertIn("nothing was installed", str(caught.exception))
        run.assert_not_called()
        with mock.patch.object(manage, "backup",
                               return_value="/root/backup.json"), \
                mock.patch.object(manage, "system_run") as run, \
                mock.patch.object(manage, "_unit_active", return_value=False):
            with contextlib.redirect_stdout(io.StringIO()):
                manage.run_update(self.state, info["sha256"])
        self.assertEqual(run.call_count, 1)   # no bot restart

    def test_simulated_update_then_rollback(self):
        manifest, scripts = build(
            {"version": "1.0.0", "script": installer("1.0.0", body=FAKE_BODY)},
            {"version": "1.1.0", "script": installer("1.1.0", body=FAKE_BODY)})
        self.scripts = scripts
        self.marker("1.0.0")
        log = os.path.join(TMP, "fake-installer.log")
        env = {"FAKE_INSTALLER_LOG": log}
        with serve(manifest, scripts), \
                mock.patch.dict(os.environ, env), \
                mock.patch.object(manage, "TEST_MODE", False), \
                mock.patch.object(manage, "backup",
                                  return_value="/root/backup.json"), \
                mock.patch.object(manage, "_unit_active", return_value=False):
            with contextlib.redirect_stdout(io.StringIO()):
                result = manage.update_script(self.state, yes=True)
            self.assertTrue(result["ran"])
            self.assertEqual(manage.installed_version()["version"], "1.1.0")
            self.assertIn(f"/{commit_for('1.1.0')} --domain example.com",
                          pathlib.Path(log).read_text())
            self.assertEqual(self.status(manifest)["status"], "latest")
            with contextlib.redirect_stdout(io.StringIO()):
                result = manage.rollback_script(self.state, "1.0.0",
                                                yes=True)
            self.assertTrue(result["ran"])
        marker = manage.installed_version()
        self.assertEqual(marker["version"], "1.0.0")
        self.assertEqual(marker["installer_sha256"], self.hash_of("1.0.0"))
        self.assertIn(f"/{commit_for('1.0.0')} ",
                      pathlib.Path(log).read_text())


class CliAndTerminal(Base):
    def run_cli(self, argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = manage.main(argv)
        return code, out.getvalue()

    def test_update_noop_repair_and_not_run(self):
        self.marker("1.1.0")
        with serve(self.manifest, self.scripts) as urls, \
                mock.patch.object(manage, "run_update") as run:
            _c, out = self.run_cli(["update", "--yes"])
        self.assertIn("Already on the latest", out)
        self.assertEqual(urls, [manage.VERSIONS_URL])   # no installer
        run.assert_not_called()
        with serve(self.manifest, self.scripts), \
                mock.patch.object(manage, "run_update") as run:
            self.run_cli(["update", "--yes", "--repair"])
        run.assert_called_once()
        self.marker("1.0.0")
        with serve(self.manifest, self.scripts), \
                mock.patch.object(manage, "run_update") as run:
            _c, out = self.run_cli(["update"])
        self.assertIn("not run", out)
        run.assert_not_called()

    def test_modified_latest_update_repairs(self):
        self.marker("1.1.0", digest="b" * 64)
        with serve(self.manifest, self.scripts), \
                mock.patch.object(manage, "run_update") as run:
            with contextlib.redirect_stdout(io.StringIO()):
                result = manage.update_script(self.state, yes=True)
        self.assertEqual(result["download"]["action"], "repair")
        run.assert_called_once()

    def test_rollback_list_and_yes(self):
        self.marker("1.1.0")
        with serve(self.manifest, self.scripts):
            _c, out = self.run_cli(["rollback"])
        self.assertIn("v1.0.0", out)
        self.assertIn("not a snapshot", out)
        self.assertIn("OS packages are not downgraded", out)
        with serve(self.manifest, self.scripts), \
                mock.patch.object(manage, "run_update") as run:
            _c, out = self.run_cli(["rollback", "v1.0.0"])
            self.assertIn("not run", out)
            run.assert_not_called()
            self.run_cli(["rollback", "1.0.0", "--yes"])
            run.assert_called_once()

    def terminal(self, answers):
        answers = iter(answers)
        out = io.StringIO()
        with serve(self.manifest, self.scripts), \
                mock.patch.object(manage, "_ask",
                                  side_effect=lambda *a, **k: next(answers)), \
                mock.patch.object(manage, "run_update") as run, \
                contextlib.redirect_stdout(out):
            manage.update_menu(self.state)
        return out.getvalue(), run

    def test_terminal_typed_confirmations(self):
        self.marker("1.0.0")
        out, run = self.terminal(["1", "1", "run"])
        self.assertIn("Installed: UNIFIED VPS [ v1.0.0 ]", out)
        self.assertIn("Check for update", out)
        self.assertIn("cancelled", out)
        run.assert_not_called()
        _out, run = self.terminal(["1", "1", "RUN"])
        run.assert_called_once()
        self.marker("1.1.0")
        out, run = self.terminal(["2", "1", "RUN"])   # rollback needs more
        self.assertIn("Previous versions / Rollback", out)
        self.assertIn("cancelled", out)
        run.assert_not_called()
        _out, run = self.terminal(["2", "1", "ROLLBACK"])
        run.assert_called_once()
        out, run = self.terminal(["1", "1", "RUN"])   # latest: repair
        self.assertIn("Repair / reinstall", out)
        run.assert_called_once()


def buttons(screen):
    return [b for row in screen[1].get("inline_keyboard", []) for b in row]


JOB = {"id": "e" * 16, "tool": "update-script", "label": "Update script",
       "state": "running", "elapsed": 0, "error": "", "log_tail": ""}


class Telegram(Base):
    def setUp(self):
        super().setUp()
        self.panel = telegram.Panel(mg=manage)

    def pick(self, screen, needle):
        return next(b["callback_data"] for b in buttons(screen)
                    if needle in b["text"])

    def test_screens_callbacks_and_one_time_pick(self):
        self.marker("1.0.0")
        screen = self.panel.system_tool_screen("update-script")
        self.assertIn("v1.0.0", screen[0])
        for b in buttons(screen):
            self.assertLessEqual(len(b["callback_data"].encode()), 64)
        with serve(self.manifest, self.scripts):
            screen, _f, _c = self.panel.handle_callback(
                "st|update-script|check")
            self.assertIn("Update available", screen[0])
            for b in buttons(screen):
                self.assertLessEqual(len(b["callback_data"].encode()), 64)
                self.assertNotIn("http", b["callback_data"])
                self.assertNotIn(commit_for("1.1.0"), b["callback_data"])
            data = self.pick(screen, "Update to v1.1.0")
            screen, flow, _c = self.panel.handle_callback(data)
            self.assertEqual(flow["data"]["confirm"], "RUN")
            self.assertIn("RUN", screen[0])
            with self.assertRaises(ValueError):    # one-time
                self.panel.handle_callback(data)

    def test_rollback_typed_word_and_job(self):
        self.marker("1.1.0")
        with serve(self.manifest, self.scripts):
            screen, _f, _c = self.panel.handle_callback(
                "st|update-script|previous")
            self.assertIn("not a snapshot", screen[0])
            screen, flow, _c = self.panel.handle_callback(
                self.pick(screen, "v1.0.0"))
        self.assertEqual(flow["data"]["confirm"], "ROLLBACK")
        screen, finished = self.panel._advance_system_flow(flow, "RUN")
        self.assertTrue(finished)
        self.assertIn("cancelled", screen[0])
        with mock.patch.object(manage, "start_system_job",
                               return_value=JOB) as start, \
                mock.patch.object(manage, "system_job", return_value=JOB):
            self.panel._advance_system_flow(flow, "ROLLBACK")
        start.assert_called_once_with(
            "update-script", {"sha256": flow["data"]["sha256"]},
            surface="telegram")

    def test_admin_only(self):
        bot = telegram.Telegram("fake", panel=self.panel)
        calls = []
        bot.call = lambda method, payload=None, timeout=30: \
            calls.append(method) or {}
        bot.handle_update({"message": {"from": {"id": 9},
                                       "chat": {"id": 1},
                                       "text": "/menu"}}, {7})
        self.assertEqual(calls, [])


class Web(Base):
    def setUp(self):
        super().setUp()
        self.session = {"username": "admin", "csrf": "csrf-token",
                        "flash": []}

    def handler(self):
        handler = object.__new__(web.PanelHandler)
        handler.result = []
        handler.redirect = lambda url, extra=(): \
            handler.result.append(("redirect", url))
        handler.send_html = lambda text, status=200, extra=(): \
            handler.result.append(("html", status, text))
        return handler

    def test_page_check_download_and_ignored_client_url(self):
        self.marker("1.0.0")
        html = web.system_tool_page(self.session, self.state,
                                    "update-script")
        self.assertIn("v1.0.0", html)
        self.assertIn("Check for update", html)
        self.assertIn("csrf-token", html)
        handler = self.handler()
        with serve(self.manifest, self.scripts) as urls:
            handler._system_action(self.session, "update-script",
                                   {"action": "check"})
            self.assertIn("Update to v1.1.0", handler.result[-1][2])
            handler._system_action(
                self.session, "update-script",
                {"action": "download", "version": "1.1.0",
                 "release_action": "update",
                 "url": "https://example.com/evil.sh",
                 "commit": "d" * 40, "ref": "main"})
        self.assertIn("Type RUN", handler.result[-1][2])
        self.assertTrue(urls[-1].endswith(
            f"/{commit_for('1.1.0')}/install.sh"))
        self.assertFalse(any("evil" in u for u in urls))

    def test_rollback_word_comes_from_metadata(self):
        self.marker("1.1.0")
        handler = self.handler()
        with serve(self.manifest, self.scripts):
            handler._system_action(self.session, "update-script",
                                   {"action": "previous"})
            self.assertIn("not a snapshot", handler.result[-1][2])
            handler._system_action(
                self.session, "update-script",
                {"action": "download", "version": "1.0.0",
                 "release_action": "rollback"})
        self.assertIn("Type ROLLBACK", handler.result[-1][2])
        digest = re.search(r'name="sha256" value="([0-9a-f]{64})"',
                           handler.result[-1][2]).group(1)
        with mock.patch.object(manage, "start_system_job",
                               return_value=JOB) as start:
            with self.assertRaises(ValueError):
                handler._system_action(
                    self.session, "update-script",
                    {"action": "run", "confirm": "RUN", "sha256": digest})
            start.assert_not_called()
            handler._system_action(
                self.session, "update-script",
                {"action": "run", "confirm": "ROLLBACK",
                 "sha256": digest})
        start.assert_called_once_with("update-script",
                                      {"sha256": digest}, surface="web")

    def test_csrf_and_auth(self):
        web.set_credentials("admin", "a-long-password")
        handler = self.handler()
        handler.path = "/system/tools/update-script"
        handler.current_session = lambda: ("t", dict(self.session))
        handler.read_form = lambda: {"csrf": "wrong", "action": "check"}
        handler.do_POST()
        self.assertEqual(handler.result[0][1], 403)
        handler = self.handler()
        handler.path = "/system/tools/update-script"
        handler.current_session = lambda: (
            "t", dict(self.session, username=None))
        handler.read_form = lambda: {"csrf": "csrf-token",
                                     "action": "check"}
        handler.do_POST()
        self.assertEqual(handler.result[0], ("redirect", "/login"))


class Installer(Base):
    def test_version_only_in_install_sh_and_after_verification(self):
        script = (ROOT / "install.sh").read_text()
        self.assertEqual(re.findall(r'(?m)^SCRIPT_VERSION="([^"]+)"$',
                                    script), ["1.0.10"])
        self.assertEqual(re.findall(r'(?m)^SCRIPT_EDITION="([^"]+)"$',
                                    script), ["unified-vps-panel"])
        for name in ("manage.py", "telegram_bot.py", "web_panel.py"):
            self.assertNotRegex((ROOT / name).read_text(),
                                r'SCRIPT_VERSION\s*=\s*"1\.')
        gate = script.index("verification failed above")
        call = script.index("\nwrite_version_marker\n")
        self.assertLess(gate, call)
        self.assertEqual(manage.SYSTEM_TOOLS[17][0], "update-script")
        self.assertEqual(len(manage.SYSTEM_TOOLS), 19)

    def test_component_pins_current(self):
        script = (ROOT / "install.sh").read_text()
        pins = {"MANAGE_SHA256": "manage.py", "WS_SHA256": "ssh_ws_proxy.py",
                "TELEGRAM_SHA256": "telegram_bot.py",
                "UDP53_SHA256": "udp53_mux.py",
                "PAYLOAD_SHA256": "ssh_payload_proxy.py",
                "SOCKS_SHA256": "socks5_proxy.py",
                "PANEL_SHA256": "web_panel.py"}
        for name, filename in pins.items():
            pinned = re.search(rf'(?m)^{name}="([0-9a-f]{{64}})"$',
                               script).group(1)
            self.assertEqual(
                pinned,
                hashlib.sha256((ROOT / filename).read_bytes()).hexdigest(),
                filename)

    def snippet(self, state_dir):
        script = (ROOT / "install.sh").read_text()
        start = script.index("_installer_sha256() {")
        end = script.index("\n}\n", script.index("write_version_marker() {"))
        return ("set -Eeuo pipefail\n"
                f'STATE_DIR="{state_dir}"\n'
                'SCRIPT_EDITION="unified-vps-panel"\n'
                'SCRIPT_VERSION="1.0.0"\n'
                + script[start:end + 3]
                + "write_version_marker\n")

    def test_marker_snippet_file_and_stdin(self):
        for via_stdin in (False, True):
            state_dir = tempfile.mkdtemp(dir=TMP)
            text = self.snippet(state_dir)
            if via_stdin:
                subprocess.run(["bash"], input=text, text=True, check=True)
            else:
                path = pathlib.Path(state_dir, "install.sh")
                path.write_text(text)
                subprocess.run(["bash", str(path)], check=True)
            marker = json.loads(
                pathlib.Path(state_dir, "version.json").read_text())
            self.assertEqual(marker["edition"], "unified-vps-panel")
            self.assertEqual(marker["version"], "1.0.0")
            self.assertRegex(marker["installed_at"],
                             r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
            self.assertEqual(stat.S_IMODE(os.stat(
                os.path.join(state_dir, "version.json")).st_mode), 0o600)
            if via_stdin:
                self.assertIsNone(marker["installer_sha256"])
            else:
                self.assertEqual(marker["installer_sha256"], hashlib.sha256(
                    text.encode()).hexdigest())


if __name__ == "__main__":
    unittest.main()
