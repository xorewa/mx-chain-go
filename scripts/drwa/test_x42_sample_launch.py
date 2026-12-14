"""X42's localnet launcher admission checks, against an installed X40 package."""
import importlib.util
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest


class SampleAdmissionTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        package = Path(os.environ['X42_SAMPLE_PACKAGE']).resolve()
        source = package / 'operator/launch.py'
        sys.path.insert(0, str(source.parent))
        spec = importlib.util.spec_from_file_location('x42_installed_launcher', source)
        cls.launcher = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.launcher)
        cls.sample = json.loads((package / 'manifest.json').read_text())
        cls.package = package

    def test_non_sample_refuses_injected_admission_time(self):
        non_sample = dict(self.sample, sample_only=False,
                          genesis_rule='genesis_unix_seconds = seal_time_unix_seconds + 200')
        with self.assertRaisesRegex(RuntimeError, 'sealed SAMPLE launch package'):
            self.launcher.launch_admission(non_sample, False,
                                           sample_admission_unix_seconds=self.sample['genesis_unix_seconds'] - 100)

    def test_sample_injection_is_only_outer_admission(self):
        genesis = self.sample['genesis_unix_seconds']
        self.assertIs(self.launcher.time.time, time.time)
        self.launcher.launch_admission(self.sample, False, sample_admission_unix_seconds=genesis - 100,
                                       clock=lambda: genesis + 1000)
        self.assertIs(self.launcher.time.time, time.time)
        with self.assertRaisesRegex(RuntimeError, '45–150 seconds ahead'):
            self.launcher.launch_admission(self.sample, False, clock=lambda: genesis + 1000)
        with self.assertRaisesRegex(RuntimeError, 'sealed SAMPLE launch package'):
            self.launcher.launch_admission(self.sample, True, sample_admission_unix_seconds=genesis - 100)

    def test_cli_rejects_sealed_non_sample_package(self):
        with tempfile.TemporaryDirectory(prefix='x42-non-sample-') as temporary:
            package = Path(temporary)
            operator = package / 'operator'
            operator.mkdir()
            for name in ('launch.py', 'launch_startup_view.py', 'capture.py'):
                shutil.copyfile(self.package / 'operator' / name, operator / name)
            non_sample = dict(self.sample, sample_only=False,
                              genesis_rule='genesis_unix_seconds = seal_time_unix_seconds + 200')
            (package / 'manifest.json').write_text(json.dumps(non_sample, sort_keys=True) + '\n')
            members = [package / 'manifest.json', *(operator / name for name in
                        ('launch.py', 'launch_startup_view.py', 'capture.py'))]
            sums = ''.join(f'{hashlib.sha256(path.read_bytes()).hexdigest()}  ./{path.relative_to(package)}\n'
                           for path in members)
            (package / 'SHA256SUMS').write_text(sums)
            seal = hashlib.sha256(sums.encode()).hexdigest()
            run = package / 'refused-run'
            command = ['taskset', '-c', '24-31', sys.executable, '-B', str(operator / 'launch.py'),
                       'launch', str(run), seal, '--sample-admission-unix-seconds',
                       str(self.sample['genesis_unix_seconds'] - 100)]
            result = subprocess.run(command, text=True, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('sample admission time requires sealed SAMPLE launch package', result.stderr)
            self.assertFalse(run.exists())


if __name__ == '__main__':
    unittest.main()
