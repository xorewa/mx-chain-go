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
        # The real current native shape (FreshInventoryFromOwners): the
        # technical-root part is the class Count itself.
        self.base.result["authority_version_parts"] = {
            "programme_authority_versions": fixtures.declared(0),
            "technical_root_effectivity": json.loads(json.dumps(
                self.base.result["classes"]["authority_versions_and_threshold_effectivity"])),
            **{name: dict(value) for name, value in REAL_V2_PARTS.items() if name.endswith("_census")},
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


# The authority_version_parts objects below are copied byte-for-byte in value
# from real native results: V1 from the admitted 16 Dec D16 run
# (x59-sp210-r51-runtime-20261216/FRESH_INVENTORY.json, SHA-256 a94eee3e...,
# Node 5c38604c1955) and V2 from the eb36d3b7990 binder re-run
# (claude-d16-20261217/rerun/fresh-inventory-fix-binder.json).
REAL_V1_PARTS = {
    "programme_authority_versions": {"count": 0, "present": False, "availability": "observed"},
    "technical_root_effectivity": {"count": None, "present": None, "availability": "unavailable",
                                   "reason": "canonical_technical_root_effectivity_writer_unavailable"},
    "technical_root_writer_census": {
        "command": "git grep -n -E 'current_root_authority|RootAuthorityEffectivityFence|"
                   "ReadVerifiedRootEffectivity|ROOT_FENCE_ACK|ROOT_TARGET_READY_ACK|ROOT_CURRENT_ACK|"
                   "ROOT_FENCE_CLEAR_ACK' -- '*.go' ':!*_test.go' ':!process/drwa/d16qualification/*'",
        "output_sha256": "68c9ef9b5ef3975176c47c859ae88fb296e1bd395535173cb16186f0cff33d11",
        "result": "no writer", "due_row": "SP2-56"},
}
REAL_V2_PARTS = {
    "programme_authority_versions": {"count": 0, "present": False, "availability": "observed"},
    "technical_root_effectivity": {"count": None, "present": None, "availability": "unavailable",
                                   "reason": "canonical_technical_root_effectivity_writer_not_installed"},
    "technical_root_writer_code_census": {
        "command": "git grep -E 'SaveKeyValue\\(' -- 'process/drwa/root*.go' ':!*_test.go'",
        "output_sha256": "73a572cd94bb9ab0558c561ad42ea4eb8a346a84b17aa73a0248cd71d303c390",
        "result": "writer code present", "due_row": "SP2-56"},
    "technical_root_writer_installation_census": {
        "command": "git grep -E 'NewRoot(NativeWriter|NativeReplicaWriter|GasPhaseOwner|GasPhaseAckOutcome|"
                   "NativeAckCredit|PaidAckCarrier|NativeReplicaCarrier|StartFundingOwner)\\(|&Root(NativeWriter|"
                   "NativeReplicaWriter|GasPhaseOwner|GasPhaseAckOutcome|NativeAckCredit|PaidAckCarrier|"
                   "NativeReplicaCarrier|StartFundingOwner)\\{|InstallRoot[A-Za-z]*\\(|AttachDRWARoot[A-Za-z]*\\(|"
                   "installDRWARoot[A-Za-z]*\\(' -- '*.go' ':!*_test.go'",
        "output_sha256": "49fdacd11b526508b3d1c28f556166500917a34538f78d23d11f7e1e3a87c415",
        "result": "writer not installed; not reachable from a production path", "due_row": "SP2-56"},
}
V1 = "drwa-d16-fresh-inventory-disposition-v1"
V2 = "drwa-d16-fresh-inventory-disposition-v2"


class RealInventoryShapeTests(unittest.TestCase):
    """F4: the adapter accepts exactly the real native result shapes."""

    def setUp(self):
        self.stable = StableInventoryTests()
        self.stable.setUp()
        self.base = self.stable.base

    def real(self, schema, parts):
        self.setUp()
        parts = json.loads(json.dumps(parts))
        self.base.result["schema"] = schema
        self.base.result["classes"]["authority_versions_and_threshold_effectivity"] = \
            json.loads(json.dumps(parts["technical_root_effectivity"]))
        self.base.result["authority_version_parts"] = parts
        return parts

    def retained(self):
        component = self.base.receive(self.base.aggregate())["offline_d16_owner_aggregate_intake"]
        aggregate, = component["native_aggregate_receipts"]
        return aggregate

    def assert_parts(self, aggregate, parts, censuses):
        declared = aggregate["declared_authority_version_parts"]
        self.assertEqual(set(declared), {"programme_authority_versions", "technical_root_effectivity"} | set(censuses))
        programme = declared["programme_authority_versions"]
        self.assertEqual((programme["availability"], programme["declared_count"], programme["declared_present"]),
                         ("observed", 0, False))
        root = declared["technical_root_effectivity"]
        # Technical-root effectivity stays unknown; never a zero (entry 324).
        self.assertEqual((root["availability"], root["declared_count"], root["declared_present"]),
                         ("unavailable", None, None))
        self.assertEqual(root["reason"], parts["technical_root_effectivity"]["reason"])
        for name in censuses:
            self.assertEqual(declared[name], parts[name])
        self.assertIs(aggregate["qualification_claim"], False)
        for name in ("native_result_request_origin_established", "authenticated_role_transport",
                     "actual_owner_observations", "runtime_qualification", "source_admission"):
            self.assertIsNone(aggregate[name])

    def test_real_round29_v1_result_is_retained_as_declared(self):
        parts = self.real(V1, REAL_V1_PARTS)
        aggregate = self.retained()
        self.assertEqual(aggregate["schema"], V1)
        self.assert_parts(aggregate, parts, ("technical_root_writer_census",))
        self.base.assert_cli_matches_direct()

    def test_real_v2_result_is_retained_as_declared(self):
        parts = self.real(V2, REAL_V2_PARTS)
        aggregate = self.retained()
        self.assertEqual(aggregate["schema"], V2)
        self.assert_parts(aggregate, parts, ("technical_root_writer_code_census",
                                             "technical_root_writer_installation_census"))
        self.base.assert_cli_matches_direct()

    def test_round22_v1_result_without_parts_keeps_its_unchanged_projection(self):
        self.base.result["schema"] = V1
        del self.base.result["authority_version_parts"]
        aggregate = self.retained()
        self.assertEqual(aggregate["schema"], V1)
        self.assertNotIn("declared_authority_version_parts", aggregate)

    def rejected(self, message="."):
        with self.assertRaisesRegex(NativeLoaderReceiptError, message):
            self.base.receive(self.base.aggregate())

    def test_v2_without_parts_and_unknown_schemas_are_rejected(self):
        self.real(V2, REAL_V2_PARTS)
        del self.base.result["authority_version_parts"]
        self.rejected("invalid native fresh inventory result shape")
        for schema in ("drwa-d16-fresh-inventory-disposition-v3", "", None, 2):
            self.real(V2, REAL_V2_PARTS)
            self.base.result["schema"] = schema
            self.rejected()

    def test_parts_of_the_other_schema_are_rejected(self):
        self.real(V1, REAL_V2_PARTS)
        self.rejected("invalid native authority version parts shape")
        self.real(V2, REAL_V1_PARTS)
        self.rejected("invalid native authority version parts shape")

    def test_part_roster_is_exact(self):
        for schema, real in ((V1, REAL_V1_PARTS), (V2, REAL_V2_PARTS)):
            for name in real:
                parts = self.real(schema, real)
                del parts[name]
                self.rejected()
            parts = self.real(schema, real)
            parts["technical_root_writer_census_extra"] = parts[next(n for n in real if n.endswith("census"))]
            self.rejected("invalid native authority version parts shape")
            self.real(schema, real)
            self.base.result["authority_version_parts"] = []
            self.rejected("invalid D16 public aggregate field")
            self.real(schema, real)
            self.base.result["unexpected"] = True
            self.rejected("invalid native fresh inventory result shape")

    def test_writer_census_fields_are_exact_and_typed(self):
        name = "technical_root_writer_installation_census"
        for change in ({"extra": "x"}, {"result": None}, {"command": ""}, {"due_row": ""},
                       {"result": ""}, {"output_sha256": "A" * 64}, {"output_sha256": "a" * 63}):
            parts = self.real(V2, REAL_V2_PARTS)
            parts[name].update(change)
            self.rejected()
        parts = self.real(V2, REAL_V2_PARTS)
        del parts[name]["due_row"]
        self.rejected("invalid native writer census shape")
        parts = self.real(V2, REAL_V2_PARTS)
        parts[name] = "census"
        self.rejected("invalid native writer census shape")

    def test_part_counts_keep_the_native_count_rules(self):
        parts = self.real(V2, REAL_V2_PARTS)
        parts["programme_authority_versions"] = {"count": 0, "present": True, "availability": "observed"}
        self.rejected("invalid declared D16 count")
        parts = self.real(V2, REAL_V2_PARTS)
        parts["programme_authority_versions"]["extra"] = 1
        self.rejected("invalid native inventory Count shape")

    def test_technical_root_effectivity_must_equal_the_class_count(self):
        parts = self.real(V2, REAL_V2_PARTS)
        # A zero technical-root effectivity is not the native result.
        parts["technical_root_effectivity"] = {"count": 0, "present": False, "availability": "observed"}
        self.rejected("D16 technical-root effectivity part mismatch")
        self.real(V2, REAL_V2_PARTS)
        self.base.result["classes"]["authority_versions_and_threshold_effectivity"]["reason"] = "other_reason"
        self.rejected("D16 technical-root effectivity part mismatch")


class NativeSourceShapeTests(unittest.TestCase):
    """Repeat guard: the adapter's current shapes equal the native Go source."""

    ROOT = Path(__file__).resolve().parents[2] / "process" / "drwa" / "d16qualification"

    @classmethod
    def struct_tags(cls, file, name):
        import re
        source = (cls.ROOT / file).read_text()
        body = re.search(r"\ntype %s struct \{\n(.*?)\n\}" % name, source, re.S)
        assert body, name
        return [re.search(r'json:"([^",]+)', line).group(1)
                for line in body.group(1).splitlines() if "json:" in line]

    def test_current_fresh_inventory_shape_is_the_native_struct(self):
        import re
        source = (self.ROOT / "freshInventory.go").read_text()
        schema, = re.findall(r'const FreshInventorySchema = "([^"]+)"', source)
        self.assertEqual(schema, native_aggregate.FRESH_INVENTORY_SCHEMA)
        top = set(self.struct_tags("freshInventory.go", "FreshInventoryDisposition"))
        self.assertEqual(top, set(native_aggregate.SUBJECT) | {"schema", "required_roles", "classes",
                                                               "authority_version_parts", "all_classes_declared"})
        parts = self.struct_tags("freshInventory.go", "AuthorityVersionParts")
        self.assertEqual(parts, list(native_aggregate.AUTHORITY_COUNTS) +
                         list(native_aggregate.FRESH_INVENTORY_SHAPES[(schema, True)]))
        self.assertEqual(self.struct_tags("freshInventory.go", "WriterCensus"),
                         list(native_aggregate.WRITER_CENSUS_FIELDS))
        self.assertEqual(set(self.struct_tags("observation.go", "Classes")), set(native_aggregate.CLASSES))

    def test_fresh_ceb_shape_is_the_native_struct(self):
        self.assertEqual(self.struct_tags("freshCEB.go", "FreshCEBDisposition"),
                         list(native_aggregate.FRESH_CEB_FIELDS))
