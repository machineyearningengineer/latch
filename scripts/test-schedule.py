"""Exercise native scheduler setup with private paths and fake service managers."""
import hashlib
from pathlib import Path
import plistlib
import runpy
import tempfile
import unittest

schedule = runpy.run_path(str(Path(__file__).with_name("auto-update.py")))["schedule"]


class Schedule(unittest.TestCase):
    def test_native_updates(self):
        for system in ["Darwin", "Linux"]:
            with self.subTest(system=system), tempfile.TemporaryDirectory() as root:
                home = Path(root)
                binary = home / ".local/bin/latch"
                binary.parent.mkdir(parents=True)
                binary.write_bytes(b"synthetic")
                receipt = binary.with_name(".latch-release")
                receipt.write_text("v1.0.0 pinned")
                calls = []

                def run(cmd, check):
                    calls.append(cmd)
                    if "bootout" in cmd:
                        self.assertFalse(check)

                with self.assertRaises(SystemExit):
                    schedule(home, system, True, run)
                self.assertEqual(calls, [])
                receipt.write_text("latest " + hashlib.sha256(binary.read_bytes()).hexdigest())
                schedule(home, system, True, run)
                updater = home / ".local/share/latch/update.sh"
                self.assertEqual(updater.read_bytes(), Path(__file__).with_name("install.sh").read_bytes())
                if system == "Darwin":
                    agent = home / "Library/LaunchAgents/dev.latch.update.plist"
                    self.assertEqual(plistlib.loads(agent.read_bytes())["ProgramArguments"],
                                     ["/bin/sh", str(updater), "--update"])
                    self.assertEqual(calls[-1][1], "bootstrap")
                else:
                    agent = home / ".config/systemd/user/latch-update.timer"
                    self.assertIn("OnCalendar=daily", agent.read_text())
                    self.assertEqual(calls[-1][2], "enable")
                schedule(home, system, False, run)
                self.assertFalse(agent.exists())
                self.assertFalse(updater.exists())
                self.assertTrue(binary.exists())


if __name__ == "__main__":
    unittest.main()
