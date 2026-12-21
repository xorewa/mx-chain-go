"""The startup launcher refuses an unallocated classified native window."""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest


class NativeHistoryLauncherTest(unittest.TestCase):
    def test_original_and_persisted_record_guard(self):
        script = Path(__file__).resolve().parent / "include/config.sh"
        with tempfile.TemporaryDirectory() as root:
            record = Path(root) / "startup.toml"
            for mode in ("original", "persisted"):
                for history, expected in (("", 1), ("[Roles.NativeHistory]\nBytes = 0\nEntries = 1\n", 1),
                                          ("[Roles.NativeHistory]\nBytes = 1\nEntries = 1\n", 0),
                                          # EXT-6: the optional admitted ACK partition, as a pair only.
                                          ("[Roles.NativeHistory]\nBytes = 1\nEntries = 1\nAckBytes = 1\nAckEntries = 1\n", 0),
                                          ("[Roles.NativeHistory]\nBytes = 1\nEntries = 1\nAckBytes = 1\n", 1),
                                          ("[Roles.NativeHistory]\nBytes = 1\nEntries = 1\nAckBytes = 0\nAckEntries = 1\n", 1)):
                    record.write_text(f'Mode = "{mode}"\n[[Roles]]\nWorkingDirectory = "observer3"\n' + history)
                    env = dict(os.environ, NATIVE_DRWA_STARTUP_RECORD="a:1:" + str(record))
                    result = subprocess.run(["bash", "-c", f'source "{script}"; requireNativeDRWANativeHistory'],
                                            env=env, capture_output=True, text=True)
                    self.assertEqual(expected, result.returncode, result.stderr)
                    if expected:
                        self.assertIn("every role needs admitted NativeHistory", result.stderr)

    def test_unconfigured_ordinary_launcher_is_unchanged(self):
        script = Path(__file__).resolve().parent / "include/config.sh"
        env = os.environ.copy()
        env.pop("NATIVE_DRWA_STARTUP_RECORD", None)
        result = subprocess.run(["bash", "-c", f'source "{script}"; requireNativeDRWANativeHistory'],
                                env=env, capture_output=True, text=True)
        self.assertEqual(0, result.returncode, result.stderr)

    def test_one_missing_role_refuses_whole_start(self):
        script = Path(__file__).resolve().parent / "include/config.sh"
        with tempfile.TemporaryDirectory() as root:
            record = Path(root) / "startup.toml"
            record.write_text('Mode = "original"\n[[Roles]]\nWorkingDirectory = "validator0"\n'
                              '[Roles.NativeHistory]\nBytes = 1\nEntries = 1\n'
                              '[[Roles]]\nWorkingDirectory = "observer3"\n')
            env = dict(os.environ, NATIVE_DRWA_STARTUP_RECORD="a:1:" + str(record))
            result = subprocess.run(["bash", "-c", f'source "{script}"; requireNativeDRWANativeHistory'],
                                    env=env, capture_output=True, text=True)
            self.assertEqual(1, result.returncode)
            self.assertIn("every role needs admitted NativeHistory", result.stderr)


if __name__ == "__main__":
    unittest.main()
