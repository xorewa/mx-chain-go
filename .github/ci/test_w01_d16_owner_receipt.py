"""Detached positive W01 intake fixtures, not native, transport or runtime evidence."""

import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

import w01_d16_owner_receipt as d16
import w01_public_receipt as receiver


def encode(value):
    return json.dumps(value, sort_keys=True).encode()


def digest(value):
    return receiver.digest(encode(value))


def declared(value):
    return {"availability": "observed", "count": value, "present": value != 0}


def unavailable():
    return {"availability": "unavailable", "count": None, "present": None,
            "reason": "detached_fixture_unavailable"}


class D16IntakeTests(unittest.TestCase):
    def setUp(self):
        self.members = {name: {"sha256": receiver.digest(name.encode()), "bytes": len(name)}
                        for name in ("node/config/drwa-startup-record.json", "node/node",
                                     "node/config/config_validator.toml", "node/config/config_observer.toml")}
        self.manifest = {"schema": d16.MANIFEST_SCHEMA, "node": {"commit": "a" * 40, "tree": "b" * 40},
                         "frozen_operator": {"canonical_deploy_commit": "c" * 40},
                         "native_package_identity": {"sha256": "d" * 64},
                         "roles": [{"id": "validator1"}, {"id": "observer2"}],
                         "members": self.members, "member_count": len(self.members)}
        self.static = {"selected_source_tuple": {"node": "a" * 40, "builder": "c" * 40,
                                                 "proxy": "e" * 40, "runner_material": "f" * 40},
                       "node_tree": "b" * 40, "manifest_sha256": digest(self.manifest),
                       "native_identity": "d" * 64, "member_count": len(self.members), "role_count": 2}
        self.outcome = {"sources": {"node": "a" * 40, "builder": "c" * 40,
                                    "proxy": "e" * 40, "runner": "f" * 40},
                        "manifest_sha256": digest(self.manifest), "native_identity": "d" * 64,
                        "issued_role_count": 1, "role_log_sha256": {"validator1": ["1" * 64, "2" * 64]},
                        "phases": [{"name": phase, "exit": 0} for phase in ("start", "health", "shutdown")],
                        "health": {"samples": 1, "valid_samples": 1, "max_consecutive_valid": 1},
                        "start_inside_window": True, "ports_after_exit": 0}

    def bound(self, role, phase, timestamp):
        main = "config_validator.toml" if role.startswith("validator") else "config_observer.toml"
        row = {"schema": d16.SCHEMA, "phase": phase, "observed_unix_ms": timestamp,
               "binding": {"role": role,
                           "startup_record_sha256": self.members["node/config/drwa-startup-record.json"]["sha256"],
                           "release_binary_sha256": self.members["node/node"]["sha256"],
                           "main_config_sha256": self.members["node/config/" + main]["sha256"]},
               "classes": {name: unavailable() for name in d16.CLASSES}}
        phase_count = d16.PHASES[phase]
        if phase_count:
            row[phase_count] = declared(0)
        if phase == "pre_genesis_account":
            row["account_root"] = {"hex": "", "encoding": "native_empty"}
        if phase == "canonical_genesis":
            row["canonical_genesis_hash"] = {"hex": "3" * 64, "encoding": "hex32"}
        return {"manifest_sha256": self.static["manifest_sha256"],
                "native_package_sha256": self.static["native_identity"], "node_commit": "a" * 40,
                "node_tree": "b" * 40, "deploy_commit": "c" * 40, "observation": row}

    def receive(self, rows, outcome=None):
        return receiver.receive(self.static, digest(self.static), outcome, digest(outcome) if outcome else None,
                                d16_receipt=(self.manifest, digest(self.manifest),
                                             [(row, digest(row)) for row in rows]))

    def test_all_four_native_phases_unqualified_count_only(self):
        phases = ("pre_genesis_original_store", "pre_genesis_account", "canonical_genesis", "post_startup")
        rows = [self.bound("validator1", phase, 100 + index) for index, phase in enumerate(phases)]
        # A later owner may supply an entitled count. The fixture never makes it actual.
        rows[-1]["observation"]["classes"]["intents"] = declared(7)
        rows[-1]["observation"]["classes"]["CEBs"] = declared(0)
        legacy = receiver.receive(self.static, digest(self.static))
        data = self.receive(rows)
        component = data.pop("offline_d16_owner_aggregate_intake")
        self.assertEqual(data, legacy)
        self.assertEqual(component["receipt_count"], 4)
        self.assertEqual(component["manifest_sha256"], digest(self.manifest))
        self.assertEqual(component["node_tree"], "b" * 40)
        self.assertEqual([row["phase"] for row in component["declarations"]], list(phases))
        first, second, third, fourth = component["declarations"]
        self.assertEqual(first["declared_phase_aggregates"]["original_directory_entries"]["declared_count"], 0)
        self.assertIsNone(first["declared_class_scopes"])
        self.assertEqual(second["declared_phase_aggregates"]["account_journal_entries"]["declared_present"], False)
        self.assertEqual(third["declared_phase_aggregates"], {})
        self.assertEqual(fourth["declared_class_counts"]["intents"]["declared_count"], 7)
        self.assertEqual(fourth["declared_class_counts"]["CEBs"]["declared_count"], 0)
        self.assertIsNone(fourth["declared_class_counts"]["ACKs"]["declared_count"])
        self.assertEqual(fourth["declared_class_counts"]["ACKs"]["availability"], "unavailable")
        self.assertIsNone(first["operator_public_role_receipt_present"])
        for key in ("authenticated_role_transport", "native_binder_execution", "qualification_build_execution",
                    "actual_owner_observations", "runtime_qualification", "source_admission"):
            self.assertIsNone(component[key])
        self.assertNotIn("validator1", json.dumps(component))
        self.assertNotIn("account_root", json.dumps(component))
        self.assertNotIn("canonical_genesis_hash", json.dumps(component))

    def test_additive_native_owner_scope_counts_remain_separate_from_class_totals(self):
        row = self.bound("observer2", "pre_genesis_account", 150)
        # Format of the additive native ClassScopeCount contract, detached fixture.
        row["observation"]["class_scopes"] = [
            {"class_id": "CEBs", "native_owner": "currentLocalDependencies",
             "scope": "native_local_CEB_bodies", "count_unit": "body_records", "shard_id": 1,
             "root_field": "account_root", "basis": "complete_empty_native_accounts_trie",
             "scope_complete": True, "observation": declared(0)},
            {"class_id": "pending_work", "native_owner": "pendingFinalRecords",
             "scope": "native_pending_final_heads", "count_unit": "head_records", "shard_id": 1,
             "root_field": "account_root", "basis": "complete_empty_native_accounts_trie",
             "scope_complete": True, "observation": declared(0)},
        ]
        component = self.receive([row])["offline_d16_owner_aggregate_intake"]
        output = component["declarations"][0]
        first, second = output["declared_class_scopes"]
        self.assertEqual(first["class_id"], "CEBs")
        self.assertEqual(first["declared_observation"]["declared_count"], 0)
        self.assertTrue(first["declared_scope_complete"])
        self.assertEqual(second["class_id"], "pending_work")
        self.assertIsNone(output["declared_class_counts"]["CEBs"]["declared_count"])
        self.assertIsNone(output["declared_class_counts"]["pending_work"]["declared_count"])
        self.assertIsNone(component["actual_owner_observations"])
        self.assertIsNone(component["runtime_qualification"])

    def test_existing_role_receipt_provenance_not_transport(self):
        rows = [self.bound("validator1", "post_startup", 200), self.bound("observer2", "post_startup", 200)]
        data = self.receive(rows, self.outcome)
        component = data["offline_d16_owner_aggregate_intake"]
        first, second = component["declarations"]
        self.assertEqual(first["operator_public_role_receipt_present"], True)
        self.assertEqual(first["operator_public_role_receipt_hashlist_sha256"],
                         d16.canonical_digest(self.outcome["role_log_sha256"]["validator1"]))
        self.assertEqual(second["operator_public_role_receipt_present"], False)
        self.assertIsNone(second["operator_public_role_receipt_hashlist_sha256"])
        self.assertNotEqual(first["role_binding_sha256"], second["role_binding_sha256"])
        self.assertNotEqual(first["main_config_sha256"], second["main_config_sha256"])
        self.assertEqual(component["operator_public_outcome_receipt_sha256"], digest(self.outcome))
        self.assertIsNone(component["authenticated_role_transport"])
        self.assertIsNone(data["runtime_qualification"])
        self.assertTrue(all(v is None for v in data["remaining_required_evidence"].values()))

    def test_exact_cli_detached_inputs_and_unchanged_legacy(self):
        with tempfile.TemporaryDirectory() as tmp:
            args = []
            rows = [self.bound("validator1", "pre_genesis_original_store", 300),
                    self.bound("observer2", "canonical_genesis", 301)]
            for index, (option, value) in enumerate((("static", self.static),
                    ("d16-manifest", self.manifest), ("d16-bound-observation", rows[0]),
                    ("d16-bound-observation", rows[1]))):
                path = Path(tmp) / str(index)
                path.write_bytes(encode(value))
                args.extend(["--" + option, str(path), "--" + option + "-sha256", digest(value)])
            with contextlib.redirect_stdout(io.StringIO()) as stdout:
                self.assertEqual(receiver.main(args), 0)
            result = json.loads(stdout.getvalue())
            self.assertEqual(result["offline_d16_owner_aggregate_intake"]["receipt_count"], 2)
            self.assertIsNone(result["actual_observed_public_startup_facts"])
            with contextlib.redirect_stdout(io.StringIO()) as stdout:
                self.assertEqual(receiver.main(args[:4]), 0)
            self.assertNotIn("offline_d16_owner_aggregate_intake", json.loads(stdout.getvalue()))
