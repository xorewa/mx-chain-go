"""Unit fixtures for offline native-loader receipt plumbing (not runtime roles)."""

import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

import w01_native_loader_receipt as native
import w01_public_receipt as receiver


class NativeLoaderReceiptTests(unittest.TestCase):
    def setUp(self):
        self.stage = {
            "node": "a" * 40,
            "builder": "b" * 40,
            "proxy": "c" * 40,
            "runner_material": "d" * 40,
            "manifest_sha256": "1" * 64,
            "native_identity": "2" * 64,
            "stage_record_sha256": "3" * 64,
            "role_count": 2,
            "member_count": 10,
        }
        self.outcome = {
            "sources": {"node": "a" * 40, "builder": "b" * 40, "proxy": "c" * 40, "runner": "d" * 40},
            "manifest_sha256": "1" * 64,
            "native_identity": "2" * 64,
            "issued_role_count": 2,
            "role_log_sha256": {"fixture-a": ["4" * 64], "fixture-b": ["5" * 64]},
            "phases": [{"name": "start", "exit": 0}, {"name": "health", "exit": 1}, {"name": "shutdown", "exit": 0}],
            "health": {"samples": 2, "valid_samples": 1, "max_consecutive_valid": 1},
            "start_inside_window": True,
            "ports_after_exit": 0,
        }

    def row(self, role, ordinary=""):
        identities = " ".join(name + "=" + str(index + 1) * 64
                              for index, name in enumerate(native.PUBLIC_IDENTITIES))
        # Other native fields deliberately not interpreted or emitted.
        return "    fixture_test.go:1: ROLE=" + role + " " + identities + " ignored=[a b c]" + ordinary

    def log(self, a="", b=""):
        return "\n".join([
            self.row("fixture-a", a),
            self.row("fixture-b", b),
            "--- PASS: " + native.ROOT + " (0.1s)",
            "    --- PASS: " + native.ROOT + "/fixture-a (0.1s)",
            "    --- PASS: " + native.ROOT + "/fixture-b (0.1s)",
            "PASS",
        ]) + "\n"

    def write_seal(self, directory, log=None):
        members = {
            "public-stage-summary.json": json.dumps(self.stage).encode(),
            "native-loader.log": (self.log() if log is None else log).encode(),
            "native-loader.exit": b"0\n",
        }
        for name, data in members.items():
            (directory / name).write_bytes(data)
        raw = "".join(native.digest(data) + "  " + name + "\n" for name, data in members.items()).encode()
        (directory / "SHA256SUMS").write_bytes(raw)
        return native.digest(raw)

    def projection(self, lookup):
        return (" ordinary_status_polling_interval_sec=2 ordinary_address_converter_length=32"
                " ordinary_validator_converter_length=96 ordinary_db_lookup_enabled=" + lookup)

    def generated_stage(self):
        return {
            "schema": "f4-sp213-offline-static-summary-v1",
            "status": "SEALED-ONLY-UNADMITTED",
            "completion_record": False,
            "lifecycle_runtime": False,
            "runtime_observations": None,
            "sources": {
                "node": {"commit": self.stage["node"], "tree": "e" * 40},
                "deploy": {"commit": self.stage["builder"], "tree": "f" * 40},
                "proxy": {"commit": self.stage["proxy"], "tree": "a" * 40},
                "material": {"commit": self.stage["runner_material"], "tree": "b" * 40},
            },
            **{name: self.stage[name] for name in ("manifest_sha256", "native_identity",
                                                   "stage_record_sha256", "role_count", "member_count")},
        }

    def generated_log(self, rotation=False):
        fields = {
            "manifest_sha256": self.stage["manifest_sha256"], "native_identity": self.stage["native_identity"],
            "source_commit": self.stage["node"], "source_tree": "e" * 40,
            "probe_sha256": "3" * 64, "projection_sha256": "4" * 64,
            "public_config_members_sha256": "5" * 64, "main_sha256": "6" * 64, "epoch_sha256": "7" * 64,
        }
        identities = " ".join(name + "=" + value for name, value in fields.items())
        lines = ["    fixture_test.go:1: W01_ORDINARY_ROLE=" + name + " " + identities + self.projection(value)
                 for name, value in (("fixture-a", "false"), ("fixture-b", "true"))]
        if rotation:
            lines[0] += " ordinary_log_rotation_seconds=86400 ordinary_log_rotation_megabytes=1024"
            lines[1] += " ordinary_log_rotation_seconds=3600 ordinary_log_rotation_megabytes=128"
        lines += ["--- PASS: " + native.PROBE_ROOT + " (0.1s)",
                  "    --- PASS: " + native.PROBE_ROOT + "/fixture-a (0.1s)",
                  "    --- PASS: " + native.PROBE_ROOT + "/fixture-b (0.1s)", "PASS"]
        return "\n".join(lines) + "\n"

    def write_generated_seal(self, directory, rotation=False):
        members = {
            "public-stage-summary.json": json.dumps(self.generated_stage()).encode(),
            "ordinary-role-loader.log": self.generated_log(rotation).encode(),
            "ordinary-role-loader.exit": b"0\n",
        }
        for name, data in members.items():
            (directory / name).write_bytes(data)
        raw = "".join(native.digest(data) + "  " + name + "\n" for name, data in members.items()).encode()
        (directory / "SHA256SUMS").write_bytes(raw)
        return native.digest(raw)

    def test_generated_source_bound_offline_component_is_distinct(self):
        stage = self.generated_stage()
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            seal = self.write_generated_seal(directory)
            loader = native.read_public_receipt(directory, seal, ordinary=True)
            result = receiver.receive(stage, "s", ordinary_receipt=loader)
        receipt = result["offline_generated_role_ordinary_receipt"]
        self.assertEqual(result["selected_source_tuple"]["node"], self.stage["node"])
        self.assertEqual(receipt["completed_offline_role_count"], 2)
        self.assertEqual(receipt["source_tree"], "e" * 40)
        self.assertEqual(receipt["projection_sha256"], "4" * 64)
        self.assertIsNone(receipt["published_role_set_matches"])
        self.assertIsNone(receipt["selected_binary_binding"])
        self.assertIsNone(receipt["startup_admission"])
        self.assertIsNone(receipt["runtime_qualification"])
        self.assertTrue(all(v is None for v in result["remaining_required_evidence"].values()))
        self.assertNotIn("fixture-a", json.dumps(result))
        values = {x["role_sha256"]: x["ordinary"] for x in receipt["ordinary_offline_role_observations"]}
        self.assertEqual(values[native.digest(b"fixture-a")]["ordinary_status_polling_interval_sec"], 2)
        self.assertTrue(values[native.digest(b"fixture-b")]["ordinary_db_lookup_enabled"])

    def test_generated_log_rotation_boundary_arguments(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            seal = self.write_generated_seal(directory, rotation=True)
            stage = self.generated_stage()
            loader = native.read_public_receipt(directory, seal, ordinary=True)
            result = receiver.receive(stage, "s", ordinary_receipt=loader)
        receipt = result["offline_generated_role_ordinary_receipt"]
        values = {x["role_sha256"]: x["ordinary"] for x in receipt["ordinary_offline_role_observations"]}
        self.assertEqual(values[native.digest(b"fixture-a")]["ordinary_log_rotation_seconds"], 86400)
        self.assertEqual(values[native.digest(b"fixture-a")]["ordinary_log_rotation_megabytes"], 1024)
        self.assertEqual(values[native.digest(b"fixture-b")]["ordinary_log_rotation_seconds"], 3600)
        self.assertEqual(values[native.digest(b"fixture-b")]["ordinary_log_rotation_megabytes"], 128)
        self.assertIsNone(receipt["selected_binary_binding"])
        self.assertIsNone(receipt["runtime_qualification"])

    def test_generated_log_must_match_exact_source_and_completion(self):
        base = self.generated_log()
        for changed in (
                base.replace("source_tree=" + "e" * 40, "source_tree=" + "f" * 40),
                base.replace("source_commit=" + "a" * 40, "source_commit=" + "b" * 40),
                base.replace("W01_ORDINARY_ROLE=fixture-b ", "W01_ORDINARY_ROLE=fixture-a "),
                base.replace("projection_sha256=" + "4" * 64, "projection_sha256=" + "5" * 64, 1),
                base.replace("ordinary_db_lookup_enabled=true", ""),
                base.replace("--- PASS: " + native.PROBE_ROOT + " (", "--- FAIL: " + native.PROBE_ROOT + " ("),
        ):
            with self.subTest(case=changed[:20]), self.assertRaises(native.NativeLoaderReceiptError):
                native.parse_ordinary_probe(changed, 2, self.stage["manifest_sha256"],
                                            self.stage["native_identity"], self.stage["node"], "e" * 40)

    def test_generated_cli_seal_consumes_existing_public_format(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            seal = self.write_generated_seal(directory)
            stage = directory / "public-stage-summary.json"
            args = ["--static", str(stage), "--static-sha256", native.digest(stage.read_bytes()),
                    "--ordinary-loader-public-dir", tmp, "--ordinary-loader-seal-sha256", seal]
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(receiver.main(args), 0)
            self.assertEqual(json.loads(out.getvalue())["offline_generated_role_ordinary_receipt"]
                             ["completed_offline_role_count"], 2)

    def test_legacy_completed_roles_remain_offline(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            seal = self.write_seal(directory)
            loader = native.read_public_receipt(directory, seal)
            result = receiver.receive(self.stage, "s", self.outcome, "o", loader_receipt=loader)
        received = result["offline_native_role_loader_receipt"]
        self.assertEqual(received["completed_offline_role_count"], 2)
        self.assertTrue(received["published_role_set_matches"])
        self.assertEqual(received["ordinary_offline_role_observation_count"], 0)
        self.assertIsNone(received["ordinary_offline_role_observations"])
        self.assertIsNone(received["selected_binary_binding"])
        self.assertIsNone(result["runtime_qualification"])
        self.assertTrue(all(v is None for v in result["remaining_required_evidence"].values()))
        self.assertEqual(result["phase_exit"]["health"], 1)
        self.assertNotIn("fixture-a", json.dumps(result))

    def test_allowlisted_ordinary_projection_is_offline_component_value(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            seal = self.write_seal(directory, self.log(self.projection("false"), self.projection("true")))
            loader = native.read_public_receipt(directory, seal)
            result = receiver.receive(self.stage, "s", loader_receipt=loader)
        received = result["offline_native_role_loader_receipt"]
        self.assertIsNone(received["published_role_set_matches"])
        self.assertEqual(received["ordinary_offline_role_observation_count"], 2)
        values = {x["role_sha256"]: x["ordinary"] for x in received["ordinary_offline_role_observations"]}
        self.assertFalse(values[native.digest(b"fixture-a")]["ordinary_db_lookup_enabled"])
        self.assertTrue(values[native.digest(b"fixture-b")]["ordinary_db_lookup_enabled"])
        self.assertEqual(values[native.digest(b"fixture-a")]["ordinary_validator_converter_length"], 96)
        self.assertNotIn("ignored", json.dumps(result))
        self.assertIsNone(result["runtime_qualification"])

    def test_missing_projection_is_explicit_per_observed_role(self):
        roles = native.parse_completed_roles(self.log(self.projection("true")), 2)
        self.assertIsNotNone(roles["fixture-a"]["ordinary"])
        self.assertIsNone(roles["fixture-b"]["ordinary"])

    def test_incomplete_or_repeated_public_role_rows_are_refused(self):
        for log in (
            self.log(" ordinary_address_converter_length=32"),
            self.log(" ordinary_address_converter_length="),
            self.log(self.projection("false") + " ordinary_db_lookup_enabled=true"),
            self.log(self.projection("maybe")),
            self.log().replace("/fixture-b (", "/fixture-a ("),
            self.log().replace("ROLE=fixture-b ", "ROLE=fixture-a "),
            self.log().replace("--- PASS: " + native.ROOT + " (", "--- FAIL: " + native.ROOT + " ("),
        ):
            with self.subTest(case=log[:20]), self.assertRaises(native.NativeLoaderReceiptError):
                native.parse_completed_roles(log, 2)

    def test_separate_seal_and_source_binding(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            seal = self.write_seal(directory)
            loader = native.read_public_receipt(directory, seal)
            for changed in (dict(self.stage, node="e" * 40),
                            dict(self.stage, member_count=11),
                            dict(self.stage, stage_record_sha256="4" * 64)):
                with self.assertRaises(native.NativeLoaderReceiptError):
                    receiver.receive(changed, "s", loader_receipt=loader)
            (directory / "native-loader.log").write_text("changed")
            with self.assertRaises(native.NativeLoaderReceiptError):
                native.read_public_receipt(directory, seal)

    def test_cli_public_seal_and_backward_compatible_static_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            seal = self.write_seal(directory)
            stage = directory / "public-stage-summary.json"
            args = ["--static", str(stage), "--static-sha256", native.digest(stage.read_bytes())]
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(receiver.main(args), 0)
            self.assertNotIn("offline_native_role_loader_receipt", json.loads(out.getvalue()))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(receiver.main(args + ["--native-loader-public-dir", tmp,
                                                       "--native-loader-seal-sha256", seal]), 0)
            self.assertEqual(json.loads(out.getvalue())["offline_native_role_loader_receipt"]["completed_offline_role_count"], 2)
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                receiver.main(args + ["--native-loader-public-dir", tmp])


if __name__ == "__main__":
    unittest.main()
