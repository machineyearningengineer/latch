#!/usr/bin/env python3
"""Per-user Stable (GitHub releases) and Edge (green main) updates."""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile
from urllib.request import Request, urlopen

REPO = "machineyearningengineer/latch"
URL = f"https://github.com/{REPO}.git"
SHA = r"[a-f0-9]{40}"
LOCAL = ".local/bin/latch"
CARGO = ".cargo/bin/latch"


def write_atomic(path, data):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(data)
    os.replace(f.name, path)


@contextmanager
def locked(directory):
    fd = os.open(directory, os.O_RDONLY)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            sys.exit("Another update is in progress")
        yield
    finally:
        os.close(fd)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def inspect(binary, adopt=False):
    receipt = binary.with_name(".latch-release")
    if (binary.parent.is_symlink() or binary.parent.stat().st_uid != os.getuid()
            or binary.parent.stat().st_mode & 0o022 or binary.is_symlink() or not binary.is_file() or receipt.is_symlink()
            or binary.stat().st_uid != os.getuid() or binary.stat().st_mode & 0o6022
            or not os.access(binary, os.X_OK)):
        sys.exit("Expected a user-owned, executable, regular Latch binary")
    current = digest(binary)
    if not receipt.exists():
        if adopt:
            metadata(binary)
            return "unmanaged", current, None
        sys.exit("Missing native receipt. Use --adopt only for your own source build")
    fields = receipt.read_text().split()
    if len(fields) not in (2, 3) or not re.fullmatch(f"latest|edge:(initial|{SHA})", fields[0]):
        sys.exit("Pinned or unrecognized installation")
    if current not in fields[1:]:
        if adopt:
            metadata(binary)
            return "unmanaged", current, None
        sys.exit("Another install replaced this Latch binary, so updates have stopped. "
                 "To keep it and resume updates, run enable again with --adopt")
    # During a swap the receipt covers both files. Only the new digest
    # represents the new commit. Retry if the binary rename never happened.
    return fields[0], current, fields[1]


def metadata(binary):
    raw = subprocess.check_output([binary, "--version", "--json"], timeout=10,
                                  env={"PATH": "/usr/bin:/bin"})
    value = json.loads(raw)
    if (not isinstance(value, dict)
            or not re.fullmatch(r"\d+\.\d+\.\d+", str(value.get("version")))
            or any(type(value.get(k)) is not int or value[k] < 1 for k in ("ipc", "schema"))):
        sys.exit("Invalid Latch build metadata")
    return value


def compatible(old, new):
    def version(build):
        return tuple(map(int, build["version"].split(".")))
    if (version(new) < version(old) or new["schema"] < old["schema"]
            or new["ipc"] != old["ipc"]):
        sys.exit("Refusing a downgrade or IPC change")


def git(*args, cwd=None, timeout=120):
    return subprocess.check_output(["git", *args], text=True, cwd=cwd, timeout=timeout).strip()


def push_runs(query):
    url = (f"https://api.github.com/repos/{REPO}/actions/workflows/ci.yml/runs"
           f"?branch=main&event=push&{query}")
    with urlopen(Request(url, headers={"User-Agent": "latch-edge"}), timeout=30) as response:
        runs = json.load(response)["workflow_runs"]
    return [run for run in runs if run["head_repository"]["full_name"] == REPO
            and run["path"] == ".github/workflows/ci.yml" and run["event"] == "push"
            and run["head_branch"] == "main" and re.fullmatch(SHA, run["head_sha"])]


def passed(run):
    return run["status"] == "completed" and run["conclusion"] == "success"


def green(head):
    return any(run["head_sha"] == head and passed(run)
               for run in push_runs(f"head_sha={head}&per_page=1"))


def newest_green(installed, interrupted=False):
    """The newest commit on main that passed push CI, or None if it is not newer than
    `installed`. An interrupted update may install the same commit again."""
    runs = sorted(push_runs("per_page=30"), key=lambda run: run["run_number"], reverse=True)
    # Where an adopted build stands on main is unknown. Only the latest commit is surely no older.
    for run in runs[:1] if installed == "initial" else runs:
        if run["head_sha"] == installed and not interrupted:
            break
        if passed(run):
            return run["head_sha"]
        if run["head_sha"] == installed:
            break
    if not runs or runs[0]["head_sha"] != installed or interrupted:
        print("Waiting for a newer commit on main to pass push CI")
    return None


def build(cache, head, previous, stage):
    cache.mkdir(mode=0o700, parents=True, exist_ok=True)
    target = cache / "target"
    with tempfile.TemporaryDirectory(dir=cache) as src:
        git("clone", "--quiet", "--no-checkout", "--single-branch", "--branch", "main", URL, src)
        on_main = ("merge-base", "--is-ancestor", head, "refs/remotes/origin/main")
        git(*on_main, cwd=src)
        if previous != "initial":
            git("merge-base", "--is-ancestor", previous, head, cwd=src)
        git("checkout", "--quiet", "--detach", head, cwd=src)
        subprocess.run(["cargo", "build", "--quiet", "--locked", "--release", "--bin", "latch",
                        "-j", "4", "--target-dir", target], cwd=src, check=True, timeout=3600)
        # Still, after a long build.
        git("fetch", "--quiet", "origin", "+refs/heads/main:refs/remotes/origin/main", cwd=src)
        git(*on_main, cwd=src)
        shutil.copyfile(target / "release/latch", stage)
        stage.chmod(0o755)


def edge(binary, cache):
    state = inspect(binary)
    channel, original, expected = state
    if not channel.startswith("edge:"):
        sys.exit("Installation is no longer on Edge")
    previous = channel.split(":")[1]
    head = newest_green(previous, interrupted=original != expected)
    if head is None:
        return
    old = metadata(binary)
    with tempfile.TemporaryDirectory(dir=binary.parent, prefix=".latch-stage.") as tmp:
        stage = Path(tmp) / "latch"
        build(cache, head, previous, stage)
        compatible(old, metadata(stage))
        updated = digest(stage)
        if not green(head):
            sys.exit("CI changed while building. Kept current install")
        with locked(binary.parent):
            if inspect(binary) != state:
                sys.exit("Installation changed during build")
            receipt = binary.with_name(".latch-release")
            write_atomic(receipt, f"edge:{head} {updated} {original}\n".encode())
            os.replace(stage, binary)
            write_atomic(receipt, f"edge:{head} {updated}\n".encode())
    print(f"Installed Edge {head} at {binary}")


def schedule(home, system, channel, run=subprocess.run):
    root = home / ".local/share/latch"
    runner = root / "auto-update.py"
    enable = channel is not None
    if system == "Darwin":
        label = "dev.latch.update"
        agent = home / f"Library/LaunchAgents/{label}.plist"
        domain = f"gui/{os.getuid()}"
        timing = ({"StartInterval": 900, "RunAtLoad": True} if channel == "edge" else
                  {"StartCalendarInterval": {"Hour": 10, "Minute": 17}})
        files = {agent: plistlib.dumps({
            "Label": label, "ProgramArguments": ["/usr/bin/python3", str(runner), "run"],
            "StandardErrorPath": str(root / "update.log"),
            "StandardOutPath": str(root / "update.log"), **timing,
        })}
        start = ["launchctl", "bootstrap", domain, str(agent)]
        stop = ["launchctl", "bootout", f"{domain}/{label}"]
    elif system == "Linux":
        units = home / ".config/systemd/user"
        timing = ("OnStartupSec=1min\nOnUnitInactiveSec=15min" if channel == "edge" else
                  "OnCalendar=daily\nRandomizedDelaySec=1h\nPersistent=true")
        files = {
            units / "latch-update.service": b"""[Unit]
Description=Update the native Latch executable

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 "%h/.local/share/latch/auto-update.py" run
""",
            units / "latch-update.timer": f"""[Unit]
Description=Check for Latch updates

[Timer]
{timing}

[Install]
WantedBy=timers.target
""".encode(),
        }
        start = ["systemctl", "--user", "enable", "--now", "latch-update.timer"]
        stop = ["systemctl", "--user", "disable", "--now", "latch-update.timer"]
    else:
        sys.exit("Requires macOS or Linux with a user service manager")

    if any(p.exists() for p in files):
        run(stop, check=system != "Darwin")
    if enable:
        if Path(__file__).resolve() != runner.resolve():
            write_atomic(root / "update.sh", Path(__file__).with_name("install.sh").read_bytes())
            write_atomic(runner, Path(__file__).read_bytes())
        for path, data in files.items():
            write_atomic(path, data)
    else:
        for path in [*files, runner, root / "update.sh", root / "channel.json"]:
            path.unlink(missing_ok=True)
    if system == "Linux":
        run(["systemctl", "--user", "daemon-reload"], check=True)
    if enable:
        run(start, check=True)


def enable(home, system, channel, location, adopt=False, run=subprocess.run):
    root = home / ".local/share/latch"
    binary = home / location
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    with locked(root), locked(binary.parent):
        current, checksum, _ = inspect(binary, adopt)
        marker = "latest" if channel == "stable" else "edge:initial"
        if channel != "edge" or not current.startswith("edge:"):
            write_atomic(binary.with_name(".latch-release"), f"{marker} {checksum}\n".encode())
        write_atomic(root / "channel.json", json.dumps(dict(channel=channel, binary=location)).encode())
    schedule(home, system, channel, run)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    setup = commands.add_parser("enable")
    setup.add_argument("--channel", choices=["stable", "edge"], default="stable")
    setup.add_argument("--bin", choices=[LOCAL, CARGO], default=LOCAL, help="Path relative to home")
    setup.add_argument("--adopt", action="store_true", help="Take over an unreceipted source build")
    for name in ("run", "status", "disable"):
        commands.add_parser(name)
    args = parser.parse_args()
    if os.getuid() == 0 or os.environ.get("LATCH_INSTALL_DIR") or os.environ.get("LATCH_VERSION"):
        sys.exit("Run as the installing user without install overrides")
    home = Path.home()
    root = home / ".local/share/latch"
    system = os.uname().sysname
    if args.action == "disable":
        if root.exists():
            with locked(root):
                schedule(home, system, None)
        return
    if args.action == "enable":
        enable(home, system, args.channel, args.bin, args.adopt)
        return
    config = root / "channel.json"
    if not config.exists():
        sys.exit("No Latch update channel configured")
    settings = json.loads(config.read_text())
    channel, location = settings["channel"], settings["binary"]
    if location not in (LOCAL, CARGO) or channel not in ("edge", "stable"):
        sys.exit("Invalid updater settings")
    binary = home / location
    if args.action == "status":
        marker, checksum, expected = inspect(binary)
        print(channel, binary, marker if expected == checksum else "interrupted update")
        return
    # Keep host credentials and shell overrides out of Git, Cargo and version probes.
    os.environ.clear()
    os.environ.update(HOME=str(home), GIT_TERMINAL_PROMPT="0", GIT_CONFIG_NOSYSTEM="1",
                      GIT_CONFIG_GLOBAL="/dev/null",
                      PATH=f"{home}/.cargo/bin:/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin")
    with locked(root):
        if json.loads(config.read_text()) != settings:
            sys.exit("Update settings changed")
        if channel == "edge":
            edge(binary, home / ".cache/latch/edge")
        else:
            os.environ["LATCH_INSTALL_DIR"] = str(binary.parent)
            subprocess.run(["/bin/sh", root / "update.sh", "--update"], check=True)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError) as err:
        sys.exit(f"Latch update failed: {err}")
