#!/usr/bin/env python3
"""v1.0.4 download hardening: a bad download changes nothing.

The real fetch_component (and die) are cut out of install.sh and run
in bash, with a fake curl first on PATH that delivers whatever bytes
the test names -- truncated, wrong, partial-then-failure, empty, or
good. Nothing here touches the network or a server: every file lives
in a temp directory, and the "live" component is a small stand-in
whose bytes and mode must survive every failure exactly.
"""
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
INSTALL = (ROOT / "install.sh").read_text(encoding="utf-8")

OLD = b"#!/usr/bin/env python3\n# the working installed file\nVALUE = 'old'\n"
NEW = (b"#!/usr/bin/env python3\n# the new component, long enough to cut\n"
       b"VALUE = 'new'\n\n\ndef main():\n    return VALUE\n")
NAME = "manage.py"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def extracted(pattern, what):
    match = re.search(pattern, INSTALL, re.M | re.S)
    assert match, "could not extract %s from install.sh" % what
    return match.group(0)


class FetchComponent(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="download-hardening-")
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        self.script_dir = base / "script"
        self.lib_dir = base / "lib"
        self.bin_dir = base / "bin"
        for directory in (self.script_dir, self.lib_dir, self.bin_dir):
            directory.mkdir()
        self.dest = self.lib_dir / NAME
        self.dest.write_bytes(OLD)
        self.dest.chmod(0o755)
        # Fake curl: copies $FAKE_CURL_FILE to its -o target (if named),
        # then exits $FAKE_CURL_EXIT, like a real transfer that wrote
        # partial bytes before the network dropped.
        curl = self.bin_dir / "curl"
        curl.write_text(
            "#!/bin/sh\n"
            "out=''\n"
            "while [ $# -gt 0 ]; do\n"
            "    case \"$1\" in\n"
            "        -o) out=\"$2\"; shift 2 ;;\n"
            "        *) shift ;;\n"
            "    esac\n"
            "done\n"
            "if [ -n \"${FAKE_CURL_FILE:-}\" ]; then\n"
            "    cp \"$FAKE_CURL_FILE\" \"$out\"\n"
            "fi\n"
            "exit \"${FAKE_CURL_EXIT:-0}\"\n")
        curl.chmod(0o755)
        die = extracted(r"^die\(\)\s+\{[^\n]*\}$", "die")
        fetch = extracted(r"^fetch_component\(\) \{.*?^\}", "fetch_component")
        self.harness = self.script_dir / "harness.sh"
        self.harness.write_text(
            "#!/usr/bin/env bash\n"
            "set -Eeuo pipefail\n"
            "REPO_RAW=\"https://example.invalid/repo\"\n"
            + die + "\n" + fetch + "\n"
            "fetch_component \"$1\" \"$2\" \"$3\"\n")

    def run_fetch(self, expected, body=None, curl_exit=0):
        env = dict(os.environ)
        env["PATH"] = str(self.bin_dir) + os.pathsep + env["PATH"]
        env["FAKE_CURL_EXIT"] = str(curl_exit)
        if body is None:
            env.pop("FAKE_CURL_FILE", None)
        else:
            payload = Path(self.tmp.name) / "payload"
            payload.write_bytes(body)
            env["FAKE_CURL_FILE"] = str(payload)
        return subprocess.run(
            ["bash", str(self.harness), NAME, expected, str(self.dest)],
            capture_output=True, text=True, env=env)

    def assert_unchanged_and_clean(self):
        self.assertEqual(self.dest.read_bytes(), OLD)
        self.assertEqual(stat.S_IMODE(self.dest.stat().st_mode), 0o755)
        # No temp file, no __pycache__: the live file is all there is.
        self.assertEqual(sorted(p.name for p in self.lib_dir.iterdir()),
                         [NAME])

    def test_truncated_download_leaves_old_file_byte_identical(self):
        result = self.run_fetch(sha(NEW), body=NEW[:len(NEW) // 2])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("hash mismatch", result.stderr)
        self.assertIn("left unchanged", result.stderr)
        self.assert_unchanged_and_clean()

    def test_hash_mismatch_leaves_old_file_byte_identical(self):
        result = self.run_fetch(sha(NEW),
                                body=b"VALUE = 'someone else'\n")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("hash mismatch", result.stderr)
        self.assert_unchanged_and_clean()

    def test_curl_failure_with_partial_bytes_leaves_old_file(self):
        result = self.run_fetch(sha(NEW), body=NEW[:20], curl_exit=18)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("download failed", result.stderr)
        self.assertIn("left unchanged", result.stderr)
        self.assert_unchanged_and_clean()

    def test_empty_download_leaves_old_file(self):
        result = self.run_fetch(sha(NEW), body=b"")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("downloaded empty", result.stderr)
        self.assert_unchanged_and_clean()

    def test_compile_failure_leaves_old_file(self):
        # Pinned correctly, so only the Python check can refuse it.
        bad = b"def broken(:\n    pass\n"
        result = self.run_fetch(sha(bad), body=bad)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not valid Python", result.stderr)
        self.assert_unchanged_and_clean()

    def test_failure_with_no_installed_file_installs_nothing(self):
        self.dest.unlink()
        result = self.run_fetch(sha(NEW), body=NEW[:20])
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(list(self.lib_dir.iterdir()), [])

    def test_good_download_swaps_in_with_mode_755(self):
        self.dest.chmod(0o640)  # the new file brings its own mode
        result = self.run_fetch(sha(NEW), body=NEW)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.dest.read_bytes(), NEW)
        self.assertEqual(stat.S_IMODE(self.dest.stat().st_mode), 0o755)
        self.assertEqual(sorted(p.name for p in self.lib_dir.iterdir()),
                         [NAME])

    def test_local_copy_path_never_downloads(self):
        (self.script_dir / NAME).write_bytes(NEW)
        # A curl that would fail loudly proves the local copy was used.
        result = self.run_fetch(sha(NEW), body=b"junk\n", curl_exit=99)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.dest.read_bytes(), NEW)
        self.assertEqual(stat.S_IMODE(self.dest.stat().st_mode), 0o755)
        self.assertEqual(sorted(p.name for p in self.lib_dir.iterdir()),
                         [NAME])

    def test_bad_local_copy_leaves_old_file(self):
        (self.script_dir / NAME).write_bytes(NEW[:30])
        result = self.run_fetch(sha(NEW), curl_exit=99)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("hash mismatch", result.stderr)
        self.assert_unchanged_and_clean()


class XrayInstallerDownload(unittest.TestCase):
    def test_checked_before_it_runs_and_temp_always_removed(self):
        start = INSTALL.index('XRAY_INSTALLER="$(mktemp)"')
        block = INSTALL[start:INSTALL.index("/usr/local/bin/xray ]]", start)]
        # Downloaded to a temp file, non-empty and valid bash before the
        # one line that runs it; no invented pin on upstream's main.
        self.assertLess(block.index("curl -fsSL"),
                        block.index('bash -n "$XRAY_INSTALLER"'))
        self.assertLess(block.index('bash -n "$XRAY_INSTALLER"'),
                        block.index('bash "$XRAY_INSTALLER" install'))
        self.assertIn('! -s "$XRAY_INSTALLER"', block)
        # Download failure, empty, bad bash, installer failure, success.
        self.assertEqual(block.count('rm -f "$XRAY_INSTALLER"'), 5)


if __name__ == "__main__":
    unittest.main()
