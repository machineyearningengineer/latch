"""Reruns main's Apple Silicon gate when GitHub never found a machine for it.

A job that ran and failed is a real failure and is never retried."""
import json
import os
import subprocess
import sys

MAC = "gate (macos-latest)"
MOST_ATTEMPTS = 10


def never_started(job):
    return (job["conclusion"] == "cancelled" and not job["runner_id"]
            and not job["runner_name"] and not job["steps"])


def decide(repo, attempt, run, jobs, head):
    """What to do about attempt `attempt` of `run`: "rerun", "leave" or "give up", and why.
    `head()` is main's newest commit, asked for last so that it is current."""
    if (run["path"] != ".github/workflows/ci.yml" or run["event"] != "push"
            or run["head_branch"] != "main" or run["head_repository"]["full_name"] != repo):
        return "leave", "not a push run of CI on main"
    if run["run_attempt"] != attempt or run["status"] != "completed":
        return "leave", "it was already rerun"
    # A run that a person or a newer push cancelled ends as "cancelled".
    if run["conclusion"] != "failure":
        return "leave", f"it ended as {run['conclusion']}"
    unfinished = [job for job in jobs if job["conclusion"] not in ("success", "skipped")]
    if [job["name"] for job in unfinished] != [MAC]:
        return "leave", "not only the Mac gate is missing"
    if not never_started(unfinished[0]):
        return "leave", "the Mac gate ran and failed"
    if head() != run["head_sha"]:
        return "leave", "main has a newer commit, whose own run is next"
    if attempt >= MOST_ATTEMPTS:
        return "give up", f"no Mac machine in {attempt} attempts"
    return "rerun", f"no Mac machine in attempt {attempt}"


def api(path, *args):
    out = subprocess.run(["gh", "api", *args, path], check=True, text=True, stdout=subprocess.PIPE)
    return json.loads(out.stdout or "null")


def main():
    repo, run_id = os.environ["GITHUB_REPOSITORY"], int(os.environ["RUN_ID"])
    run = api(f"repos/{repo}/actions/runs/{run_id}")
    listed = api(f"repos/{repo}/actions/runs/{run_id}/jobs?per_page=100")
    jobs = listed["jobs"]
    if len(jobs) != listed["total_count"]:
        sys.exit("::error::CI has more jobs than one page lists")
    action, why = decide(repo, int(os.environ["RUN_ATTEMPT"]), run, jobs,
                         lambda: api(f"repos/{repo}/commits/main")["sha"])
    said = f"{action}: {why} ({run['html_url']})"
    if action == "give up":
        sys.exit(f"::error::{said}")
    print(said)
    if action == "rerun":
        [mac] = [job for job in jobs if job["name"] == MAC]
        api(f"repos/{repo}/actions/jobs/{mac['id']}/rerun", "--method", "POST")


if __name__ == "__main__":
    main()
