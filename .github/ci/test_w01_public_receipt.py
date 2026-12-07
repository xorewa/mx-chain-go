"""Synthetic public receipt format and source-binding checks."""

import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

import w01_public_receipt as receiver


class PublicReceiptTests(unittest.TestCase):
    def setUp(self):
        self.static = {
            "selected_source_tuple": {
                "node": "a" * 40,
                "builder": "b" * 40,
                "proxy": "c" * 40,
                "runner_material": "d" * 40,
            },
            "manifest_sha256": "1" * 64,
            "native_identity": "2" * 64,
            "member_count": 3,
            "role_count": 2,
        }
        self.outcome = {
            "sources": {
                "node": "a" * 40,
                "builder": "b" * 40,
                "proxy": "c" * 40,
                "runner": "d" * 40,
            },
            "manifest_sha256": "1" * 64,
            "native_identity": "2" * 64,
            "issued_role_count": 2,
            "role_log_sha256": {"display-a": ["3" * 64], "display-b": ["4" * 64]},
            "phases": [
                {"name": "start", "exit": 0},
                {"name": "health", "exit": 1},
                {"name": "shutdown", "exit": 0},
            ],
            "health": {"samples": 5, "valid_samples": 2, "max_consecutive_valid": 2},
            "start_inside_window": True,
            "ports_after_exit": 0,
        }

    def test_partial_actual_only(self):
        result = receiver.receive(self.static, "s", self.outcome, "o")
        self.assertEqual(result["phase_exit"], {"start": 0, "health": 1, "shutdown": 0})
        self.assertEqual(result["actual_observed_public_startup_facts"]["published_role_count"], 2)
        self.assertEqual(result["actual_observed_public_startup_facts"]["health_samples"], 5)
        self.assertNotIn("display-a", json.dumps(result))
        self.assertTrue(all(v is None for v in result["remaining_required_evidence"].values()))
        self.assertIsNone(result["runtime_qualification"])

    def test_static_only_and_unknown_fields_are_not_observations(self):
        self.static["configured_example"] = 7
        self.outcome["configured_example"] = 8
        static = receiver.receive(self.static, "s")
        self.assertIsNone(static["actual_observed_public_startup_facts"])
        result = receiver.receive(self.static, "s", self.outcome, "o")
        self.assertNotIn("configured_example", json.dumps(result))
        self.assertIsNone(result["remaining_required_evidence"]["actual_effective_configuration_values_by_role"])

    def test_partial_role_count_is_retained_not_promoted(self):
        self.outcome["issued_role_count"] = 1
        self.outcome["role_log_sha256"].pop("display-b")
        result = receiver.receive(self.static, "s", self.outcome, "o")
        facts = result["actual_observed_public_startup_facts"]
        self.assertEqual(facts["published_role_count"], 1)
        self.assertEqual(facts["unobserved_role_count"], 1)
        self.assertIsNone(result["runtime_qualification"])

    def test_source_and_manifest_mismatch(self):
        for field in ("manifest_sha256", "native_identity"):
            with self.subTest(field=field):
                changed = dict(self.outcome, **{field: "f" * 64})
                with self.assertRaises(receiver.ReceiptError):
                    receiver.receive(self.static, "s", changed, "o")
        self.outcome["sources"]["node"] = "f" * 40
        with self.assertRaises(receiver.ReceiptError):
            receiver.receive(self.static, "s", self.outcome, "o")

    def test_existing_plural_role_receipt_schema(self):
        self.outcome["role_log_sha256"]["display-a"].append("5" * 64)
        result = receiver.receive(self.static, "s", self.outcome, "o")
        self.assertEqual(result["actual_observed_public_startup_facts"]["published_role_count"], 2)
        self.outcome["role_log_sha256"]["display-a"] = "3" * 64
        with self.assertRaises(receiver.ReceiptError):
            receiver.receive(self.static, "s", self.outcome, "o")

    def test_missing_role_and_inconsistent_samples(self):
        changed = dict(self.outcome, issued_role_count=1)
        with self.assertRaises(receiver.ReceiptError):
            receiver.receive(self.static, "s", changed, "o")
        changed = dict(self.outcome, health={"samples": 1, "valid_samples": 2,
                                            "max_consecutive_valid": 1})
        with self.assertRaises(receiver.ReceiptError):
            receiver.receive(self.static, "s", changed, "o")

    def test_linked_source_match_is_not_artifact_binding(self):
        linked = {"subject": "a" * 40, "artifact_sha256": "5" * 64,
                  "buildinfo_sha256": "6" * 64}
        result = receiver.receive(self.static, "s", linked=linked, linked_hash="l")
        self.assertEqual(result["linked_build_info_receipt"]["selected_source_roles"], ["node"])
        self.assertEqual(result["linked_build_info_receipt"]["disposition"],
                         "source_matched_artifact_unbound")
        self.assertIsNone(result["linked_build_info_receipt"]["selected_binary_binding"])
        self.assertIsNone(result["remaining_required_evidence"]["actual_effective_runtime_dependency_graph"])
        linked["subject"] = "f" * 40
        result = receiver.receive(self.static, "s", linked=linked, linked_hash="l")
        self.assertEqual(result["linked_build_info_receipt"]["disposition"], "source_mismatch")

    def test_receipt_hash_and_duplicate_input(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "toy.json"
            raw = json.dumps(self.static).encode()
            path.write_bytes(raw)
            self.assertEqual(receiver.read_receipt(path, receiver.digest(raw)), self.static)
            with self.assertRaises(receiver.ReceiptError):
                receiver.read_receipt(path, "f" * 64)
            raw = b'{"toy": 1, "toy": 2}'
            path.write_bytes(raw)
            with self.assertRaises(receiver.ReceiptError):
                receiver.read_receipt(path, receiver.digest(raw))

    def test_cli_explicit_missing_and_checked_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "toy.json"
            raw = json.dumps(self.static).encode()
            path.write_bytes(raw)
            stdout = io.StringIO()
            args = ["--static", str(path), "--static-sha256", receiver.digest(raw)]
            with contextlib.redirect_stdout(stdout):
                self.assertEqual(receiver.main(args), 0)
            self.assertIsNone(json.loads(stdout.getvalue())["outcome_receipt_sha256"])
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
                receiver.main(args + ["--outcome", str(path)])
            self.assertEqual(exc.exception.code, 1)


if __name__ == "__main__":
    unittest.main()
