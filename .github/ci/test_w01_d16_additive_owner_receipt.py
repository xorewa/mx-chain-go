"""Positive detached fixtures for the F4 additive native public fields."""

import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

import test_w01_d16_owner_receipt as fixtures
import test_w01_d16_operator_handoff as handoff_fixtures
import w01_public_receipt as receiver


class AdditiveOwnerReceiptTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.D16IntakeTests()
        self.fixture.setUp()
        self.minimum = {
            "profile_sha256": "1" * 64, "release_sha256": "2" * 64,
            "max_ever_regulated_tokens": 700, "registry_proof_bytes": 512,
            "public_operands_match": True,
            "action_class_count": 4, "action_classes_match": True,
            "reserved_manager_verified": True,
            "budget_limits": {"records": 20, "retained_bytes": 40,
                              "new_records_per_epoch": 3, "matches_selection": True}}
        # Inert representation fixtures, not actual configuration or a predicate calculation.
        self.activation = {
            "enforcement_epoch": 17, "supernova_epoch": 23, "supernova_round": 42,
            "relayed_v3_selected": True, "joint_predicate_at_coordinate": False,
            "consumer_accepts_coordinate": False, "processor_v1_supported": False,
            "sc_processor_v2_epoch": 19, "sc_processor_v2_at_enforcement": False,
            "header_time_owner_predicate": None,
            "relay_flags": [
                {"name": name + "Flag", "config_field": name + "EnableEpoch",
                 "activation_epoch": index, "enabled_at_enforcement": False}
                for index, name in enumerate(("RelayedTransactionsV3", "RelayedTransactionsV3FixESDTTransfer",
                                              "FixRelayedBaseCost", "FixRelayedMoveBalanceToNonPayableSC"))]}
        self.retention = {"hex": "3" * 64, "encoding": "hex32"}
        self.scope = {"class_id": "ACKs", "native_owner": "drwaFinalityEvidenceRetention",
                      "scope": "native_retained_registration_ACK_references",
                      "count_unit": "distinct_registration_references", "shard_id": 2,
                      "root_field": "retention_snapshot_sha256", "basis": "durable_native_retention_envelope",
                      "scope_complete": True, "observation": fixtures.declared(6)}

    def add(self, role, phase, timestamp, **declarations):
        row = self.fixture.bound(role, phase, timestamp)
        row["observation"].update(declarations)
        return row

    def test_three_phase_scoped_public_fields_and_unchanged_role_declarations(self):
        rows = [
            self.add("validator1", "canonical_genesis", 601, minimum_genesis=self.minimum),
            self.add("observer2", "pre_genesis_account", 602, effective_activation=self.activation),
            self.add("validator1", "post_startup", 603, retention_snapshot_sha256=self.retention,
                     class_scopes=[self.scope]),
            self.add("observer2", "canonical_genesis", 604)]
        legacy = self.fixture.receive([self.fixture.bound(
            row["observation"]["binding"]["role"], row["observation"]["phase"],
            row["observation"]["observed_unix_ms"]) for row in rows])
        result = self.fixture.receive(rows)
        component = result["offline_d16_owner_aggregate_intake"]
        first, second, third, missing = component["declarations"]
        self.assertEqual(first["declared_minimum_genesis"], self.minimum)
        self.assertEqual(second["declared_effective_activation"], self.activation)
        self.assertEqual(third["declared_retention_snapshot_sha256"], self.retention)
        self.assertEqual(third["declared_class_scopes"][0]["declared_observation"]["declared_count"], 6)
        self.assertIsNone(third["declared_class_counts"]["ACKs"]["declared_count"])
        self.assertNotEqual(first["role_binding_sha256"], second["role_binding_sha256"])
        self.assertEqual(first["role_binding_sha256"], third["role_binding_sha256"])
        self.assertEqual(missing, legacy["offline_d16_owner_aggregate_intake"]["declarations"][3])
        for row, key in ((first, "declared_effective_activation"),
                         (second, "declared_minimum_genesis"),
                         (third, "declared_minimum_genesis")):
            self.assertNotIn(key, row)
        for name in ("actual_owner_observations", "authenticated_role_transport", "runtime_qualification",
                     "native_binder_execution", "source_admission"):
            self.assertIsNone(component[name])
        self.assertIsNone(result["actual_observed_public_startup_facts"])
        self.assertNotIn("canonical_genesis_hash", json.dumps(first))
        self.assertNotIn("validator1", json.dumps(component))

    def test_installation_phase_declaration_is_separate_from_later_snapshot(self):
        import hashlib
        from w01_native_loader_receipt import NativeLoaderReceiptError
        phase = "finality_evidence_retention_installation"
        declaration = {"unit_kind": "DRWAFinalityEvidenceRetentionUnit",
                       "native_owner": "nativeFinalityEvidenceRetention",
                       "placement": "configured_original_database"}
        scope = {**self.scope, "observation": fixtures.declared(0)}
        snapshot = {"hex": hashlib.sha256(b"[]").hexdigest(), "encoding": "hex32"}
        row = self.add("validator1", phase, 610, retention_installation=declaration,
                       retention_snapshot_sha256=snapshot, class_scopes=[scope])
        projection, = self.fixture.receive([row])["offline_d16_owner_aggregate_intake"]["declarations"]
        self.assertEqual(projection["declared_retention_installation"], declaration)
        self.assertEqual(projection["declared_retention_snapshot_sha256"], snapshot)
        self.assertIsNone(projection["declared_class_counts"]["ACKs"]["declared_count"])
        for change in ({"phase": "post_startup"},
                       {"retention_installation": {**declaration, "native_owner": "nativeDataStorageFactory"}},
                       {"retention_installation": {**declaration, "placement": "external"}},
                       {"retention_installation": {**declaration, "unit_kind": "ReceiptsUnit"}}):
            malformed = {**row, "observation": {**row["observation"], **change}}
            with self.assertRaises(NativeLoaderReceiptError):
                self.fixture.receive([malformed])

    def test_nullable_minimum_genesis_and_optional_header_predicate(self):
        minimum = dict(self.minimum)
        minimum.pop("budget_limits")
        for name in ("action_class_count", "action_classes_match", "reserved_manager_verified"):
            minimum[name] = None
        activation = {**self.activation, "header_time_owner_predicate": False}
        rows = [self.add("observer2", "canonical_genesis", 605, minimum_genesis=minimum),
                self.add("observer2", "pre_genesis_account", 606, effective_activation=activation)]
        first, second = self.fixture.receive(rows)["offline_d16_owner_aggregate_intake"]["declarations"]
        self.assertEqual(first["declared_minimum_genesis"], {**minimum, "budget_limits": None})
        self.assertEqual(second["declared_effective_activation"], activation)

    def test_exact_w01_cli_joint_static_handoff_and_additive_binding(self):
        row = self.add("validator1", "canonical_genesis", 607, minimum_genesis=self.minimum)
        helper = handoff_fixtures.OperatorHandoffTests()
        helper.setUp()
        handoff = helper.handoff(row, helper.logs)
        items = (("static", self.fixture.static), ("d16-manifest", self.fixture.manifest),
                 ("d16-bound-observation", row), ("d16-operator-role-log-handoff", handoff),
                 ("d16-public-role-log-receipt", helper.logs))
        with tempfile.TemporaryDirectory() as tmp:
            args = []
            for index, (option, value) in enumerate(items):
                path = Path(tmp) / str(index)
                path.write_bytes(fixtures.encode(value))
                args.extend(["--" + option, str(path), "--" + option + "-sha256", fixtures.digest(value)])
            with contextlib.redirect_stdout(io.StringIO()) as stdout:
                self.assertEqual(receiver.main(args), 0)
            data = json.loads(stdout.getvalue())
        component = data["offline_d16_owner_aggregate_intake"]
        declaration, = component["declarations"]
        association, = component["operator_role_log_associations"]
        self.assertEqual(declaration["declared_minimum_genesis"], self.minimum)
        self.assertEqual(association["bound_observation_sha256"], declaration["receipt_sha256"])
        self.assertEqual(association["role_binding_sha256"], declaration["role_binding_sha256"])
        self.assertTrue(association["public_role_log_receipt_reconciled"])
        self.assertIsNone(association["native_public_observation_independently_verified"])
        self.assertFalse(association["aggregate_output_origin_established"])
        self.assertFalse(association["qualification_claim"])
        self.assertIsNone(data["runtime_qualification"])
