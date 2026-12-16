"""The SP2-18 component comparator must not mutate the pinned reference."""

import json
from pathlib import Path
import subprocess
import tempfile
import unittest

import sp218_inprocess_pair as pair


class InProcessPairTests(unittest.TestCase):
    def test_comparator_does_not_create_untracked_bytecode_in_its_arm(self):
        self.assertTrue(pair.sys.dont_write_bytecode)

    def test_overlay_adds_only_portable_ordinary_tests_and_helper(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            candidate = root / "candidate"
            reference = root / "reference"
            for base in (candidate, reference):
                (base / "integrationTests/vm/txsFee").mkdir(parents=True)
            for name in pair.PORTABLE_TESTS:
                (candidate / "integrationTests/vm/txsFee" / name).write_text("package txsFee\n")
            overlay = pair.overlay(candidate, reference)
            self.assertEqual({str(reference / "integrationTests/vm/txsFee" / name)
                              for name in pair.PORTABLE_TESTS}, set(overlay["Replace"]))
            self.assertEqual({str(candidate / "integrationTests/vm/txsFee" / name)
                              for name in pair.PORTABLE_TESTS}, set(overlay["Replace"].values()))
            self.assertFalse(any((reference / "integrationTests/vm/txsFee" / name).exists()
                                 for name in pair.PORTABLE_TESTS))
            self.assertEqual(7, len(json.loads(json.dumps(overlay))["Replace"]))

    def test_native_route_projection_roster_is_complete(self):
        self.assertEqual({"guardian.json", "metadata.json", "metadata-cross.json",
                          "native.json", "nonce.json", "relay-cross.json", "async.json"},
                         set(pair.OUTPUTS))
        self.assertEqual(7, len(pair.SELECTED))

    def test_missing_or_changed_reference_outputs_cannot_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in pair.OUTPUTS:
                (root / name).write_bytes(b"{}")
            pair.require_outputs(root)
            (root / pair.OUTPUTS[1]).write_bytes(b"")
            with self.assertRaisesRegex(ValueError, "missing ordinary reference output"):
                pair.require_outputs(root)

    def test_unpinned_or_modified_portable_source_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in pair.PORTABLE_TESTS:
                (root / "integrationTests/vm/txsFee").mkdir(parents=True, exist_ok=True)
                (root / "integrationTests/vm/txsFee" / name).write_text("package txsFee\n")
            with self.assertRaisesRegex(ValueError, "portable source pin differs"):
                pair.require_sources(root, {name: "0" * 64 for name in pair.PORTABLE_TESTS})

    def test_each_ordinary_output_must_equal_upstream_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            reference, candidate = root / "reference", root / "candidate"
            reference.mkdir()
            candidate.mkdir()
            for name in pair.OUTPUTS:
                (reference / name).write_bytes(b'{"result":"ok"}\n')
                (candidate / name).write_bytes(b'{"result":"ok"}\n')
            pair.require_equal_outputs(pair.require_outputs(reference), pair.require_outputs(candidate))
            for name in pair.OUTPUTS:
                (candidate / name).write_bytes(b'{"result":"error"}\n')
                with self.assertRaisesRegex(ValueError, "ordinary component bytes differ"):
                    pair.require_equal_outputs(pair.require_outputs(reference), pair.require_outputs(candidate))
                (candidate / name).write_bytes(b'{"result":"ok"}\n')

    def test_untracked_test_source_cannot_enter_an_exact_arm(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            (root / "tracked.txt").write_text("pinned\n")
            subprocess.run(["git", "-C", str(root), "add", "tracked.txt"], check=True)
            subprocess.run(["git", "-C", str(root), "-c", "user.name=test",
                            "-c", "user.email=test@example.test", "commit", "-q",
                            "--no-gpg-sign", "-m", "pin"], check=True)
            pair.require_clean(root, "candidate")
            (root / "rogue_test.go").write_text("package fixture\n")
            with self.assertRaisesRegex(ValueError, "untracked or modified"):
                pair.require_clean(root, "candidate")


if __name__ == "__main__":
    unittest.main()
