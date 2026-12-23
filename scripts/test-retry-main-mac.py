"""Offline tests of when main's Apple Silicon gate is run again."""
import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


retry = load("retry", HERE / "ci/retry-main-mac.py")
updates = load("updates", HERE / "auto-update.py")
REPO = "owner/latch"
HEAD = "a" * 40
NEXT = "b" * 40


def job(name, conclusion="success", runner=7, **change):
    # As GitHub lists them: a job that got no machine has runner 0, no name and no steps.
    return dict(id=len(name), name=name, conclusion=conclusion, runner_id=runner,
                runner_name="GitHub Actions 7" if runner else "",
                steps=[dict(name="Set up job")] if runner else [], **change)


NO_MACHINE = job(retry.MAC, "cancelled", runner=0)
LINUX = job("gate (ubuntu-latest)")


def run(**change):
    return {**dict(path=".github/workflows/ci.yml", event="push", head_branch="main",
                   head_repository=dict(full_name=REPO), head_sha=HEAD, run_attempt=1,
                   status="completed", conclusion="failure", html_url="https://example/run"), **change}


class Decide(unittest.TestCase):
    def decide(self, jobs=(LINUX, NO_MACHINE), head=HEAD, attempt=1, **change):
        change.setdefault("run_attempt", attempt)
        return retry.decide(REPO, attempt, run(**change), list(jobs), lambda: head)[0]

    def test_no_machine_is_rerun(self):
        self.assertEqual(self.decide(), "rerun")
        self.assertEqual(self.decide(jobs=[LINUX, NO_MACHINE, job("extra", "skipped", 0)]), "rerun")

    def test_a_real_failure_is_never_rerun(self):
        for mac in [job(retry.MAC, "failure"), job(retry.MAC, "timed_out"),
                    # Cancelled after it got a machine, or failed before its first step.
                    job(retry.MAC, "cancelled"), job(retry.MAC, "failure", runner=0),
                    {**NO_MACHINE, "steps": [dict(name="Set up job")]},
                    {**NO_MACHINE, "runner_id": 7}, {**NO_MACHINE, "runner_name": "GitHub Actions 7"}]:
            with self.subTest(mac=mac):
                self.assertEqual(self.decide(jobs=[LINUX, mac]), "leave")
        # Another job failed too: the run stays red whatever the Mac says.
        failed = job("gate (ubuntu-latest)", "failure")
        self.assertEqual(self.decide(jobs=[failed, NO_MACHINE]), "leave")
        self.assertEqual(self.decide(jobs=[failed, job(retry.MAC)]), "leave")
        self.assertEqual(self.decide(jobs=[LINUX, job("deny", "cancelled", 0)]), "leave")

    def test_only_mains_newest_commit(self):
        self.assertEqual(self.decide(head=NEXT), "leave")
        self.assertEqual(self.decide(head=NEXT, attempt=retry.MOST_ATTEMPTS), "leave")

    def test_the_cap(self):
        self.assertEqual(self.decide(attempt=retry.MOST_ATTEMPTS - 1), "rerun")
        self.assertEqual(self.decide(attempt=retry.MOST_ATTEMPTS), "give up")
        self.assertEqual(self.decide(attempt=retry.MOST_ATTEMPTS + 1), "give up")

    def test_other_runs_are_left(self):
        for change in [dict(conclusion="cancelled"), dict(conclusion="success"),
                       dict(status="in_progress", conclusion=None), dict(run_attempt=2),
                       dict(event="pull_request"), dict(head_branch="feature"),
                       dict(path=".github/workflows/other.yml"),
                       dict(head_repository=dict(full_name="fork/latch"))]:
            with self.subTest(change=change):
                self.assertEqual(self.decide(**change), "leave")


class Main(unittest.TestCase):
    def main(self, attempt=1, head=HEAD, mac=NO_MACHINE):
        """The calls that change something, with GitHub's answers faked."""
        jobs, posted = [LINUX, mac], []

        def api(path, *args):
            if args:
                return posted.append((path, *args))
            if path.endswith("/commits/main"):
                return dict(sha=head)
            if "/jobs?" in path:
                return dict(jobs=jobs, total_count=len(jobs))
            return run(run_attempt=attempt)
        env = dict(GITHUB_REPOSITORY=REPO, RUN_ID="5", RUN_ATTEMPT=str(attempt))
        with patch.object(retry, "api", api), patch.dict(retry.os.environ, env), patch("builtins.print"):
            try:
                retry.main()
            finally:
                self.posted = posted
        return posted

    def test_only_the_mac_job_is_rerun(self):
        path = f"repos/{REPO}/actions/jobs/{NO_MACHINE['id']}/rerun"
        self.assertEqual(self.main(), [(path, "--method", "POST")])
        self.assertEqual(self.main(head=NEXT), [])
        self.assertEqual(self.main(mac=job(retry.MAC, "failure")), [])

    def test_the_cap_fails_the_workflow(self):
        with self.assertRaises(SystemExit) as stopped:
            self.main(attempt=retry.MOST_ATTEMPTS)
        self.assertIn("::error::", str(stopped.exception.code))
        self.assertEqual(self.posted, [])


class Fit(unittest.TestCase):
    def test_a_rerun_that_passes_is_green_for_the_updater(self):
        # GitHub lists a run once, as its latest attempt.
        self.assertFalse(updates.passed(run()))
        self.assertFalse(updates.passed(run(run_attempt=2, status="queued", conclusion=None)))
        self.assertTrue(updates.passed(run(run_attempt=2, conclusion="success")))

    def test_the_names_match_the_workflows(self):
        workflows = HERE.parent / ".github/workflows"
        ci = (workflows / "ci.yml").read_text()
        self.assertTrue(ci.startswith("name: CI\n"))
        self.assertIn("\n  gate:\n    strategy:", ci)
        self.assertIn("""|| '["ubuntu-latest", "macos-latest"]'""", ci)
        self.assertIn("workflows: [CI]", (workflows / "retry-main-mac.yml").read_text())


if __name__ == "__main__":
    unittest.main()
