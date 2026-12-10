"""Positive detached checks for the existing native aggregate public association."""
import base64
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

import test_w01_d16_owner_receipt as fixtures
import test_w01_d16_operator_handoff as operator_fixtures
import w01_public_receipt as receiver
import w01_d16_native_aggregate as native_aggregate
from w01_native_loader_receipt import NativeLoaderReceiptError


class PublicByteFieldTests(unittest.TestCase):
    """TEST ONLY inert public text; no native receipt, source or scope claim."""

    def test_encoded_text_is_compared_by_exact_decoded_bytes(self):
        self.assertEqual(
            native_aggregate.supplied_digest("YQ=="),
            "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb",
        )
        # A truncated representation is not another byte value; the public
        # documentary checker reports its existing typed format error.
        with self.assertRaisesRegex(NativeLoaderReceiptError, "invalid D16 declared public bytes"):
            native_aggregate.supplied_digest("YQ")


class NativeAggregateTests(unittest.TestCase):
    def setUp(self):
        self.operator = operator_fixtures.OperatorHandoffTests()
        self.operator.setUp()
        self.fixture = self.operator.fixture
        self.logs = self.operator.logs
        phases = ("pre_genesis_original_store", "pre_genesis_account")
        self.bounds = [self.fixture.bound(role, phase, 100 + index)
                       for index, (role, phase) in enumerate(
                           (role["id"], phase) for role in self.fixture.manifest["roles"]
                           for phase in phases)]
        self.handoffs = [self.operator.handoff(row, self.logs) for row in self.bounds]
        self.request = {"operation": "fresh_ceb_disposition",
                        "expected_manifest_sha256": fixtures.digest(self.fixture.manifest),
                        "expected_native_identity": self.fixture.static["native_identity"],
                        "manifest_bytes_base64": self.encode(self.fixture.manifest),
                        "observations_bytes_base64": [self.encode(row["observation"]) for row in self.bounds]}
        self.result = {"manifest_sha256": self.request["expected_manifest_sha256"],
                       "native_package_sha256": self.request["expected_native_identity"],
                       "declared_canonical_versions": fixtures.declared(0),
                       "required_roles": 2, "canonical_owner_roles": 1, "replica_owner_roles": 1}

    @staticmethod
    def encode(value):
        return base64.b64encode(fixtures.encode(value)).decode("ascii")

    def input_pairs(self):
        return [(row, fixtures.digest(row)) for row in self.bounds]

    def handoff_pairs(self):
        return [(row, fixtures.digest(row)) for row in self.handoffs]

    def receive(self, aggregate=None):
        return receiver.receive(self.fixture.static, fixtures.digest(self.fixture.static),
                                d16_receipt=(self.fixture.manifest, fixtures.digest(self.fixture.manifest),
                                             self.input_pairs()),
                                d16_handoffs=(self.handoff_pairs(),
                                              (self.logs, fixtures.digest(self.logs))),
                                d16_native_aggregate=aggregate)

    def aggregate(self):
        return (self.request, fixtures.digest(self.request), self.result, fixtures.digest(self.result))

    def test_native_request_and_count_declaration_are_separate_unqualified_bytes(self):
        data = self.receive(self.aggregate())
        intake = data["offline_d16_owner_aggregate_intake"]
        aggregate, = intake.pop("native_aggregate_receipts")
        self.assertEqual(data, self.receive())
        self.assertEqual(aggregate["operation"], self.request["operation"])
        self.assertEqual(aggregate["request_sha256"], fixtures.digest(self.request))
        self.assertEqual(aggregate["result_sha256"], fixtures.digest(self.result))
        self.assertEqual(aggregate["public_role_log_receipt_sha256"], fixtures.digest(self.logs))
        self.assertEqual(aggregate["declared_input_count"], len(self.bounds))
        for binding, bound, handoff in zip(aggregate["declared_input_bindings"], self.bounds, self.handoffs):
            self.assertEqual(binding["bound_observation_sha256"], fixtures.digest(bound))
            self.assertEqual(binding["handoff_sha256"], fixtures.digest(handoff))
            self.assertEqual(binding["public_observation_sha256"], fixtures.digest(bound["observation"]))
            self.assertEqual(binding["phase"], bound["observation"]["phase"])
        self.assertEqual(aggregate["declared_canonical_versions"]["declared_count"], 0)
        self.assertEqual(aggregate["declared_required_roles"], 2)
        self.assertEqual(aggregate["declared_canonical_owner_roles"], 1)
        self.assertEqual(aggregate["declared_replica_owner_roles"], 1)
        self.assertIs(aggregate["qualification_claim"], False)
        for name in ("native_result_request_origin_established", "authenticated_role_transport",
                     "actual_owner_observations", "runtime_qualification", "source_admission"):
            self.assertIsNone(aggregate[name])
        text = json.dumps(aggregate)
        self.assertNotIn("validator1", text)
        self.assertNotIn("observer2", text)
        self.assertNotIn("observations_bytes_base64", text)

    def test_inventory_only_accepts_bound_optional_installation_phase(self):
        phase = native_aggregate.RETENTION_INSTALLATION_PHASE
        row = self.fixture.bound("validator1", phase, 201)
        self.bounds.append(row)
        self.handoffs.append(self.operator.handoff(row, self.logs))
        self.request["observations_bytes_base64"].append(self.encode(row["observation"]))
        intake = self.receive()["offline_d16_owner_aggregate_intake"]
        with self.assertRaises(NativeLoaderReceiptError):
            native_aggregate.request_binding(self.request, fixtures.digest(self.request),
                self.fixture.manifest, self.input_pairs(), intake, native_aggregate.FRESH_PHASES)
        joined = native_aggregate.request_binding(self.request, fixtures.digest(self.request),
            self.fixture.manifest, self.input_pairs(), intake, native_aggregate.FRESH_PHASES, (phase,))
        self.assertEqual(joined["declared_input_count"], 5)
        self.assertEqual(joined["declared_input_bindings"][-1]["phase"], phase)

    def test_unrelated_static_association_retains_its_separate_unknown_inventory(self):
        extra = self.fixture.bound("validator1", "post_startup", 200)
        association = self.operator.handoff(extra, self.logs)
        association["public_role_log_receipt_sha256"] = "8" * 64
        self.bounds.append(extra)
        self.handoffs.append(association)
        component = self.receive(self.aggregate())["offline_d16_owner_aggregate_intake"]
        self.assertIsNone(component["operator_role_log_associations"][-1]["public_role_log_receipt_reconciled"])
        aggregate, = component["native_aggregate_receipts"]
        self.assertEqual(aggregate["declared_input_count"], 4)
        self.assertIsNone(aggregate["actual_owner_observations"])

    def test_cli_supplied_pair_is_identical_to_direct_intake(self):
        self.assert_cli_matches_direct()

    def assert_cli_matches_direct(self):
        inputs = [("static", self.fixture.static), ("d16-manifest", self.fixture.manifest)]
        inputs.extend(("d16-bound-observation", row) for row in self.bounds)
        inputs.extend(("d16-operator-role-log-handoff", row) for row in self.handoffs)
        inputs.extend((("d16-public-role-log-receipt", self.logs),
                       ("d16-native-aggregate-request", self.request),
                       ("d16-native-aggregate-result", self.result)))
        with tempfile.TemporaryDirectory() as directory:
            args = []
            for index, (option, value) in enumerate(inputs):
                path = Path(directory) / str(index)
                path.write_bytes(fixtures.encode(value))
                args.extend(["--" + option, str(path), "--" + option + "-sha256", fixtures.digest(value)])
            with contextlib.redirect_stdout(io.StringIO()) as stdout:
                self.assertEqual(receiver.main(args), 0)
            self.assertEqual(json.loads(stdout.getvalue()), self.receive(self.aggregate()))


class StableInventoryTests(unittest.TestCase):
    """The stable native Count roster is retained as declarations only."""

    def setUp(self):
        self.base = NativeAggregateTests()
        self.base.setUp()
        self.base.request["operation"] = "fresh_inventory_disposition"
        self.declared = ("intents", "CEBs", "immutable_creation_properties", "restrictions", "ACKs")
        self.base.result = {
            "schema": native_aggregate.FRESH_INVENTORY_SCHEMA,
            **{name: self.base.bounds[0][name] for name in native_aggregate.SUBJECT},
            "required_roles": len(self.base.fixture.manifest["roles"]),
            "classes": {name: fixtures.declared(0) if name in self.declared else fixtures.unavailable()
                        for name in native_aggregate.CLASSES},
            "all_classes_declared": False,
        }

    def test_stable_native_roster_preserves_observed_zero_and_unknown(self):
        data = self.base.receive(self.base.aggregate())
        component = data["offline_d16_owner_aggregate_intake"]
        aggregate, = component.pop("native_aggregate_receipts")
        self.assertEqual(data, self.base.receive())
        self.assertEqual(aggregate["operation"], self.base.request["operation"])
        self.assertEqual(aggregate["schema"], self.base.result["schema"])
        self.assertEqual(aggregate["declared_input_count"], 4)
        self.assertEqual(aggregate["result_sha256"], fixtures.digest(self.base.result))
        self.assertEqual(set(aggregate["declared_class_counts"]), set(native_aggregate.CLASSES))
        for name, declaration in aggregate["declared_class_counts"].items():
            if name in self.declared:
                self.assertEqual(declaration["availability"], "observed")
                self.assertEqual(declaration["declared_count"], 0)
                self.assertIs(declaration["declared_present"], False)
            else:
                self.assertEqual(declaration["availability"], "unavailable")
                self.assertIsNone(declaration["declared_count"])
                self.assertIsNone(declaration["declared_present"])
                self.assertEqual(declaration["reason"], "detached_fixture_unavailable")
        self.assertIs(aggregate["all_classes_declared"], False)
        self.assertIs(aggregate["qualification_claim"], False)
        for name in ("native_result_request_origin_established", "authenticated_role_transport",
                     "actual_owner_observations", "runtime_qualification", "source_admission"):
            self.assertIsNone(aggregate[name])
        self.assertNotIn("observations_bytes_base64", json.dumps(aggregate))

    def test_stable_native_result_uses_unchanged_cli_receipt_pair(self):
        self.base.assert_cli_matches_direct()
