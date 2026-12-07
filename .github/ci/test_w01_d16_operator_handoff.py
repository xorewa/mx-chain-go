"""Positive detached fixtures for the F1 public-association-only W01 input."""

import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

import test_w01_d16_owner_receipt as fixtures
import w01_d16_operator_handoff as operator
import w01_public_receipt as receiver


class OperatorHandoffTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.D16IntakeTests()
        self.fixture.setUp()
        self.bounds = [self.fixture.bound("validator1", "post_startup", 500),
                       self.fixture.bound("observer2", "post_startup", 501)]
        self.logs = {key: self.fixture.outcome[key] for key in
                     ("manifest_sha256", "native_identity", "sources",
                      "issued_role_count", "role_log_sha256")}
        self.logs["issued_role_count"] = 2
        self.logs["role_log_sha256"] = {**self.logs["role_log_sha256"], "observer2": ["3" * 64]}

    def handoff(self, bound, logs):
        role = bound["observation"]["binding"]["role"]
        return {"schema": operator.SCHEMA, "scope": operator.SCOPE,
                **{name: bound[name] for name in operator.SUBJECT}, "role": role,
                "role_log_selection": {"sink": "native-role-file-logger",
                                       "selected_role_log_leaf": "node_working_dirs/" + role + "/logs"},
                "publisher_grant_sha256": "7" * 64,
                "public_role_log_receipt_sha256": fixtures.digest(logs),
                "declared_role_log_sha256": logs["role_log_sha256"][role][0],
                "native_public_observation_sha256": fixtures.digest(bound["observation"]),
                "bound_observation_sha256": fixtures.digest(bound),
                **{name: False for name in operator.DISPOSITIONS}}

    def receive(self, handoffs=None, logs=None, outcome=None):
        return receiver.receive(self.fixture.static, fixtures.digest(self.fixture.static),
                                outcome, fixtures.digest(outcome) if outcome else None,
                                d16_receipt=(self.fixture.manifest, fixtures.digest(self.fixture.manifest),
                                             [(row, fixtures.digest(row)) for row in self.bounds]),
                                d16_handoffs=([(row, fixtures.digest(row)) for row in handoffs],
                                              (logs, fixtures.digest(logs)) if logs else None)
                                if handoffs else None)

    def test_detached_association_without_inventory_stays_unknown(self):
        handoff = self.handoff(self.bounds[0], self.logs)
        legacy = self.receive()
        data = self.receive([handoff])
        component = data["offline_d16_owner_aggregate_intake"]
        association, = component.pop("operator_role_log_associations")
        self.assertEqual(data, legacy)
        self.assertEqual(association["handoff_sha256"], fixtures.digest(handoff))
        self.assertEqual(association["bound_observation_sha256"], fixtures.digest(self.bounds[0]))
        self.assertEqual(association["role_binding_sha256"], component["declarations"][0]["role_binding_sha256"])
        self.assertIsNone(association["public_role_log_receipt_reconciled"])
        self.assertIsNone(association["native_public_observation_independently_verified"])
        self.assertIsNone(association["authenticated_role_transport"])
        self.assertIsNone(association["actual_output"])
        for name in operator.DISPOSITIONS:
            self.assertIs(association[name], False)
        self.assertIsNone(component["runtime_qualification"])
        self.assertIsNone(component["actual_owner_observations"])
        self.assertIsNone(component["source_admission"])
        self.assertNotIn("validator1", json.dumps(association))
        self.assertNotIn("node_working_dirs", json.dumps(association))

    def test_exact_public_digest_inventory_associations_for_two_bound_roles(self):
        handoffs = [self.handoff(row, self.logs) for row in reversed(self.bounds)]
        component = self.receive(handoffs, self.logs)["offline_d16_owner_aggregate_intake"]
        associations = component["operator_role_log_associations"]
        self.assertEqual(len(associations), 2)
        for association, handoff, declaration in zip(associations, handoffs, reversed(component["declarations"])):
            self.assertTrue(association["public_role_log_receipt_reconciled"])
            self.assertEqual(association["role_binding_sha256"], declaration["role_binding_sha256"])
            for name in operator.DIGESTS:
                self.assertEqual(association[name], handoff[name])
            self.assertFalse(association["aggregate_output_origin_established"])
            self.assertIsNone(association["native_public_observation_independently_verified"])
        self.assertNotEqual(associations[0]["role_binding_sha256"], associations[1]["role_binding_sha256"])

    def test_existing_outcome_receipt_is_separate_from_association(self):
        outcome = self.fixture.outcome
        handoff = self.handoff(self.bounds[0], outcome)
        legacy = self.receive(outcome=outcome)
        data = self.receive([handoff], outcome=outcome)
        association, = data["offline_d16_owner_aggregate_intake"].pop("operator_role_log_associations")
        self.assertEqual(data, legacy)
        self.assertTrue(association["public_role_log_receipt_reconciled"])
        self.assertFalse(association["qualification_claim"])
        self.assertIsNone(data["runtime_qualification"])

    def test_cli_exact_independent_public_receipt_digests(self):
        handoffs = [self.handoff(row, self.logs) for row in self.bounds]
        inputs = [("static", self.fixture.static), ("d16-manifest", self.fixture.manifest)]
        inputs.extend(("d16-bound-observation", row) for row in self.bounds)
        inputs.extend(("d16-operator-role-log-handoff", row) for row in handoffs)
        inputs.append(("d16-public-role-log-receipt", self.logs))
        with tempfile.TemporaryDirectory() as tmp:
            args = []
            for index, (option, value) in enumerate(inputs):
                path = Path(tmp) / str(index)
                path.write_bytes(fixtures.encode(value))
                args.extend(["--" + option, str(path), "--" + option + "-sha256", fixtures.digest(value)])
            with contextlib.redirect_stdout(io.StringIO()) as stdout:
                self.assertEqual(receiver.main(args), 0)
            data = json.loads(stdout.getvalue())
            self.assertEqual(data, self.receive(handoffs, self.logs))
            self.assertIsNone(data["actual_observed_public_startup_facts"])
            with contextlib.redirect_stdout(io.StringIO()) as stdout:
                self.assertEqual(receiver.main(args[:-4]), 0)
            data = json.loads(stdout.getvalue())
            self.assertEqual(data, self.receive(handoffs))
