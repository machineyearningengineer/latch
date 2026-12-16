#!/usr/bin/env python3
"""Opt in to daily updates for the default native installation, per user."""
import argparse
import hashlib
import os
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile


def write_atomic(path, data):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(data)
    os.replace(f.name, path)


def schedule(home, system, enable, run=subprocess.run):
    updater = home / ".local/share/latch/update.sh"
    if system == "Darwin":
        label = "dev.latch.update"
        agent = home / f"Library/LaunchAgents/{label}.plist"
        domain = f"gui/{os.getuid()}"
        files = {agent: plistlib.dumps({
            "Label": label, "ProgramArguments": ["/bin/sh", str(updater), "--update"],
            "StartCalendarInterval": {"Hour": 10, "Minute": 17},
            "StandardErrorPath": str(updater.with_suffix(".log")),
        })}
        start = ["launchctl", "bootstrap", domain, str(agent)]
        stop = ["launchctl", "bootout", f"{domain}/{label}"]
    elif system == "Linux":
        units = home / ".config/systemd/user"
        files = {
            units / "latch-update.service": b"""[Unit]
Description=Update the native Latch executable

[Service]
Type=oneshot
ExecStart=/bin/sh "%h/.local/share/latch/update.sh" --update
""",
            units / "latch-update.timer": b"""[Unit]
Description=Check for Latch releases daily

[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
""",
        }
        start = ["systemctl", "--user", "enable", "--now", "latch-update.timer"]
        stop = ["systemctl", "--user", "disable", "--now", "latch-update.timer"]
    else:
        raise SystemExit("Requires macOS or Linux with a user service manager")

    if enable:
        binary = home / ".local/bin/latch"
        receipt = binary.with_name(".latch-release")
        if binary.is_symlink() or not binary.is_file() or not receipt.is_file():
            raise SystemExit("Install with scripts/install.sh in ~/.local/bin first")
        channel, *hashes = receipt.read_text().split()
        if channel != "latest" or hashlib.sha256(binary.read_bytes()).hexdigest() not in hashes:
            raise SystemExit("Pinned or externally modified installation")
        source = Path(__file__).with_name("install.sh").read_bytes()
        if system == "Darwin" and agent.exists():
            run(stop, check=False)
        write_atomic(updater, source)
        for path, data in files.items():
            write_atomic(path, data)
    else:
        if not any(p.exists() for p in files):
            return
        run(stop, check=system != "Darwin")
        for path in [*files, updater]:
            path.unlink(missing_ok=True)
    if system == "Linux":
        run(["systemctl", "--user", "daemon-reload"], check=True)
    if enable:
        run(start, check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["enable", "disable"])
    args = parser.parse_args()
    if os.getuid() == 0 or os.environ.get("LATCH_INSTALL_DIR") or os.environ.get("LATCH_VERSION"):
        sys.exit("Run as the installing user with default install settings")
    schedule(Path.home(), os.uname().sysname, args.action == "enable")
