"""Offline channel tests with synthetic binaries and service managers."""
import importlib.util
import io
import os
import json
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("updates", Path(__file__).with_name("auto-update.py"))
updates = importlib.util.module_from_spec(spec)
sys.dont_write_bytecode = True
spec.loader.exec_module(updates)
HEAD = "a" * 40
NEXT = "b" * 40
OLD = "c" * 40


def executable(path, version="1.0.0", schema=3, ipc=1):
    data = json.dumps(dict(version=version, schema=schema, ipc=ipc))
    path.write_text(f"#!/bin/sh\necho '{data}'\n")
    path.chmod(0o755)


class Schedule(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.home = Path(root.name)
        self.binary = self.home / updates.LOCAL
        self.binary.parent.mkdir(mode=0o755, parents=True)
        executable(self.binary)
        self.receipt = self.binary.with_name(".latch-release")
        self.root = self.home / ".local/share/latch"
        self.calls = []

    def manager(self, cmd, check):
        self.calls.append(cmd)
        if "bootout" in cmd:
            self.assertFalse(check)

    def enable(self, channel="edge", system="Linux", adopt=True):
        updates.enable(self.home, system, channel, updates.LOCAL, adopt, self.manager)

    def test_ownership(self):
        with self.assertRaises(SystemExit):
            self.enable(adopt=False)
        for receipt in ("v1.0.0 " + updates.digest(self.binary), "v1.0.0 bogus", "latest"):
            self.receipt.write_text(receipt)
            with self.assertRaises(SystemExit):
                self.enable()
        self.receipt.unlink()
        self.binary.rename(self.home / "other")
        self.binary.symlink_to(self.home / "other")
        with self.assertRaises(SystemExit):
            self.enable()
        self.assertFalse(self.calls)

    def test_adopt_replaced_binary(self):
        for channel, marker in (("edge", "edge:initial"), ("stable", "latest")):
            for receipt in ("latest", f"edge:{HEAD}"):
                with self.subTest(channel=channel, receipt=receipt):
                    self.receipt.write_text(f"{receipt} bogus\n")
                    before = self.receipt.read_bytes()
                    with self.assertRaisesRegex(SystemExit, "--adopt"):
                        updates.inspect(self.binary)
                    with self.assertRaises(SystemExit):
                        self.enable(channel, adopt=False)
                    self.assertEqual(self.receipt.read_bytes(), before)
                    self.enable(channel)
                    self.assertEqual(self.receipt.read_text(), f"{marker} {updates.digest(self.binary)}\n")
        self.receipt.write_text("latest bogus\n")
        self.binary.write_text("#!/bin/sh\nexit 1\n")
        with self.assertRaises(subprocess.CalledProcessError):
            self.enable()
        self.assertEqual(self.receipt.read_text(), "latest bogus\n")

    def test_native_updates(self):
        for system in ["Darwin", "Linux"]:
            with self.subTest(system=system):
                self.receipt.write_text("latest " + updates.digest(self.binary))
                self.enable("stable", system, False)
                self.assertEqual((self.root / "update.sh").read_bytes(),
                                 Path(__file__).with_name("install.sh").read_bytes())
                self.assertEqual((self.root / "auto-update.py").read_bytes(),
                                 Path(updates.__file__).read_bytes())
                if system == "Darwin":
                    agent = self.home / "Library/LaunchAgents/dev.latch.update.plist"
                    job = plistlib.loads(agent.read_bytes())
                    self.assertEqual(job["ProgramArguments"],
                                     ["/usr/bin/python3", str(self.root / "auto-update.py"), "run"])
                    self.assertIn("StartCalendarInterval", job)
                    self.assertEqual(self.calls[-1][1], "bootstrap")
                else:
                    agent = self.home / ".config/systemd/user/latch-update.timer"
                    self.assertIn("OnCalendar=daily", agent.read_text())
                    self.assertEqual(self.calls[-1][2], "enable")
                self.enable("edge", system, False)
                if system == "Darwin":
                    self.assertEqual(plistlib.loads(agent.read_bytes())["StartInterval"], 900)
                else:
                    self.assertIn("OnUnitInactiveSec=15min", agent.read_text())
                self.assertEqual(updates.inspect(self.binary)[0], "edge:initial")
                self.enable("stable", system, False)
                self.assertEqual(updates.inspect(self.binary)[0], "latest")
                updates.schedule(self.home, system, None, self.manager)
                self.assertFalse(agent.exists())
                self.assertFalse((self.root / "channel.json").exists())
                self.assertTrue(self.binary.exists())

    def test_stable_runner(self):
        self.enable("stable")
        # Run the scheduler entry point in a synthetic home. Stub only the
        # transport script, which has its own archive and promotion tests.
        (self.root / "update.sh").write_text(
            'set -eu\n'
            'test "$1" = --update\n'
            'test "$LATCH_INSTALL_DIR" = "$HOME/.local/bin"\n'
            'test -z "${HOST_SECRET:-}"\n'
            'echo stable\n'
        )
        with patch.dict(os.environ, {"HOME": str(self.home), "HOST_SECRET": "synthetic"}, clear=True), \
                patch.object(os, "getuid", return_value=1000), \
                patch.object(sys, "argv", ["auto-update.py", "run"]), \
                patch.object(subprocess, "run", wraps=subprocess.run) as run:
            updates.main()
            run.assert_called_once_with(["/bin/sh", self.root / "update.sh", "--update"], check=True)

    def test_lock_and_failed_build(self):
        self.enable()
        original = self.receipt.read_bytes()
        with updates.locked(self.root):
            with self.assertRaises(SystemExit):
                self.enable("stable")
        with self.assertRaises(subprocess.CalledProcessError):
            self.attempt(build=subprocess.CalledProcessError(1, "cargo"))
        self.assertEqual(self.receipt.read_bytes(), original)
        self.assertFalse(list(self.binary.parent.glob(".latch-stage.*")))

    def test_cargo_location(self):
        binary = self.home / updates.CARGO
        binary.parent.mkdir(mode=0o755, parents=True)
        executable(binary)
        updates.enable(self.home, "Darwin", "edge", updates.CARGO, True, self.manager)
        self.assertEqual(json.loads((self.root / "channel.json").read_bytes())["binary"], updates.CARGO)
        self.assertFalse(self.receipt.exists())

    def test_workflow_selection(self):
        run = dict(head_repository=dict(full_name=updates.REPO), head_sha=HEAD, head_branch="main",
                   event="push", path=".github/workflows/ci.yml", status="completed", conclusion="success")
        for change in [{}, dict(head_repository=dict(full_name="fork")), dict(head_sha=NEXT),
                       dict(head_branch="feature"), dict(event="pull_request"), dict(path="other"),
                       dict(status="queued"), dict(conclusion="failure"), dict(conclusion="cancelled")]:
            response = json.dumps({"workflow_runs": [{**run, **change}]}).encode()
            with self.subTest(change=change), \
                    patch.object(updates, "urlopen", return_value=io.BytesIO(response)) as opened:
                self.assertEqual(updates.green(HEAD), not change)
                self.assertIn(f"&head_sha={HEAD}&", opened.call_args[0][0].full_url)

    def newest(self, installed, *runs, **kwargs):
        """`runs` as (commit, status, conclusion), newest first."""
        listed = [dict(head_repository=dict(full_name=updates.REPO), head_sha=sha, head_branch="main",
                       event="push", path=".github/workflows/ci.yml", status=status,
                       conclusion=conclusion, run_number=len(runs) - at)
                  for at, (sha, status, conclusion) in enumerate(runs)]
        # The order GitHub lists them in does not matter.
        response = io.BytesIO(json.dumps({"workflow_runs": listed[::-1]}).encode())
        with patch.object(updates, "urlopen", return_value=response) as opened:
            chosen = updates.newest_green(installed, **kwargs)
        self.assertTrue(opened.call_args[0][0].full_url.endswith(
            "/ci.yml/runs?branch=main&event=push&per_page=30"))
        return chosen

    def test_newest_green_commit(self):
        good, waiting = ("completed", "success"), ("queued", None)
        failed, cancelled = ("completed", "failure"), ("completed", "cancelled")
        # A newer commit still waiting, failed or cancelled does not hold back one that passed.
        for state in [waiting, failed, cancelled]:
            self.assertEqual(self.newest(OLD, (NEXT, *state), (HEAD, *good), (OLD, *good)), HEAD)
        self.assertEqual(self.newest(OLD, (NEXT, *good), (HEAD, *good), (OLD, *good)), NEXT)
        # Never back to one older than the installed commit, whatever its own run says now.
        self.assertIsNone(self.newest(HEAD, (NEXT, *waiting), (HEAD, *good), (OLD, *good)))
        self.assertIsNone(self.newest(HEAD, (HEAD, *waiting), (OLD, *good)))
        self.assertIsNone(self.newest(HEAD, (NEXT, *failed)))
        self.assertIsNone(self.newest(HEAD))
        # An adopted build may be newer than any commit but the latest.
        self.assertIsNone(self.newest("initial", (NEXT, *waiting), (HEAD, *good)))
        self.assertEqual(self.newest("initial", (NEXT, *good), (HEAD, *good)), NEXT)
        # An interrupted update is done again, but not with an older commit.
        for state, chosen in [(good, HEAD), (waiting, None), (failed, None)]:
            runs = [(NEXT, *waiting), (HEAD, *state), (OLD, *good)]
            self.assertEqual(self.newest(HEAD, *runs, interrupted=True), chosen)
        self.assertEqual(self.newest(HEAD, (NEXT, *good), (HEAD, *good), interrupted=True), NEXT)
        self.assertIsNone(self.newest(OLD, ("--upload-pack=x", *good)))

    def attempt(self, head=HEAD, checks=(True,), build=None):
        def fake_build(cache, head, previous, stage):
            executable(stage)
            with stage.open("a") as f:
                f.write(f"# {head}\n")
        with patch.object(updates, "newest_green", return_value=head) as self.asked, \
                patch.object(updates, "green", side_effect=checks) as self.checked, \
                patch.object(updates, "build", side_effect=build or fake_build) as builder:
            updates.edge(self.binary, self.home / "cache")
            return builder

    def test_same_version_and_recovery(self):
        self.enable()
        old = updates.digest(self.binary)
        self.assertFalse(self.attempt(head=None).called)
        self.asked.assert_called_with("initial", interrupted=False)
        self.assertEqual(updates.digest(self.binary), old)
        self.receipt.write_text(f"edge:{HEAD} interrupted {old}\n")
        self.assertTrue(self.attempt().called)
        self.asked.assert_called_with(HEAD, interrupted=True)
        self.assertNotEqual(updates.digest(self.binary), old)
        self.enable()
        self.assertFalse(self.attempt(head=None).called)
        self.asked.assert_called_with(HEAD, interrupted=False)
        builder = self.attempt(head=NEXT)
        self.checked.assert_called_once_with(NEXT)
        self.assertEqual(builder.call_args[0][2], HEAD)
        self.assertEqual(updates.inspect(self.binary)[0], "edge:" + NEXT)

    def test_changed_ci_or_install(self):
        self.enable()
        old = self.binary.read_bytes()
        with self.assertRaises(SystemExit):
            self.attempt(checks=[False])
        self.assertEqual(self.binary.read_bytes(), old)

        def changed(cache, head, previous, stage):
            executable(stage)
            executable(self.binary, "8.0.0")
        with self.assertRaises(SystemExit):
            self.attempt(build=changed)
        self.assertEqual(updates.metadata(self.binary)["version"], "8.0.0")
        with self.assertRaises(SystemExit):
            self.attempt()

    def test_incompatible_builds(self):
        self.enable()
        for version, schema, ipc in [("0.9.0", 3, 1), ("1.0.1", 2, 1), ("1.0.0", 4, 2), ("1.0.1", True, 1)]:
            with self.assertRaises(SystemExit):
                self.attempt(build=lambda *args: executable(args[-1], version, schema, ipc))
        self.assertEqual(updates.inspect(self.binary)[0], "edge:initial")

    def test_build_is_of_the_commit_and_it_stays_on_main(self):
        cache, stage = self.home / "cache", self.home / "stage"

        def cargo(cmd, **kwargs):
            built = cache / "target/release/latch"
            built.parent.mkdir(parents=True, exist_ok=True)
            built.write_text("built")
        on_main = ("merge-base", "--is-ancestor", NEXT, "refs/remotes/origin/main")
        with patch.object(updates, "git") as git, patch.object(updates.subprocess, "run", side_effect=cargo):
            updates.build(cache, NEXT, HEAD, stage)
            calls = [call[0] for call in git.call_args_list]
            self.assertEqual(calls[1:4], [on_main, ("merge-base", "--is-ancestor", HEAD, NEXT),
                                          ("checkout", "--quiet", "--detach", NEXT)])
            self.assertEqual((calls[4][0], calls[5]), ("fetch", on_main))
            stage.unlink()
            # Dropped from main during the build.
            git.side_effect = ["", "", "", "", "", subprocess.CalledProcessError(1, "git")]
            with self.assertRaises(subprocess.CalledProcessError):
                updates.build(cache, NEXT, HEAD, stage)
            self.assertFalse(stage.exists())

    def test_non_descendant(self):
        refused = subprocess.CalledProcessError(1, "git")
        for before, pair in [([""], (NEXT, "refs/remotes/origin/main")), (["", ""], (HEAD, NEXT))]:
            with patch.object(updates, "git", side_effect=[*before, refused]) as git:
                with self.assertRaises(subprocess.CalledProcessError):
                    updates.build(self.home / "cache", NEXT, HEAD, self.home / "stage")
                self.assertEqual(git.call_args[0], ("merge-base", "--is-ancestor", *pair))


if __name__ == "__main__":
    unittest.main()
