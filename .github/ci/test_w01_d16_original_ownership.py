"""Positive public-type fixtures for original native ownership declarations."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

import test_w01_d16_owner_receipt as fixtures
import w01_d16_owner_receipt as owner
import w01_public_receipt as receiver
from w01_native_loader_receipt import NativeLoaderReceiptError


class OriginalOwnershipTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.D16IntakeTests()
        self.fixture.setUp()
        # Detached type fixture; the source-backed native contract is tested
        # separately with the exact supplied producer/transport artifacts.
        self.original = {
            "shard_id": 4294967295,
            "original_store_observed_empty": True,
            "account_root_observed_empty": True,
            "native_storage_roster_observed": True,
            "origins": [
                {"unit_kind": "NativeAccountRoot", "native_owner": "nativeOriginalAccountOwner",
                 "applicability": "observed_owner", "disposition": "observed_empty_native_account_scope",
                 "class_ids": ["intents"], "class_relationship_disposition": "source_mapped_scopes"},
                {"unit_kind": "ReceiptsUnit", "native_owner": "nativeDataStorageFactory",
                 "applicability": "configured_original_database", "disposition": "observed_empty_original_store_scope",
                 "class_ids": ["pending_work", "replay"], "class_relationship_disposition": "source_mapped_scopes"},
                {"unit_kind": "TrieEpochRootHashUnit", "native_owner": "nativeDataStorageFactory",
                 "applicability": "not_applicable", "disposition": "source_explicit_not_applicable",
                 "class_ids": [], "class_relationship_disposition": "unknown"},
                {"unit_kind": "unknown type 31", "native_owner": "nativeDataStorageFactory",
                 "applicability": "constructed_storage", "disposition": "unknown",
                 "class_ids": [], "class_relationship_disposition": "unknown"},
                {"unit_kind": "NativeReceiptAllocation", "native_owner": "nativeReceiptJournalInputs",
                 "applicability": "configured_owner", "disposition": "unknown",
                 "class_ids": ["pending_work", "replay"], "class_relationship_disposition": "source_mapped_scopes"},
                {"unit_kind": "DRWAFinalityEvidenceRetentionUnit", "native_owner": "nativeFinalityEvidenceRetention",
                 "applicability": "unknown", "disposition": "unknown",
                 "class_ids": ["ACKs"], "class_relationship_disposition": "source_mapped_scopes"},
            ],
            "classes": [
                {"class_id": name,
                 "source_kinds": [],
                 "disposition": "unknown", "reason": "detached_fixture_unavailable"}
                for name in owner.CLASSES
            ],
        }
        for row in self.original["classes"]:
            row["source_kinds"] = [origin["unit_kind"] for origin in self.original["origins"]
                                   if row["class_id"] in origin["class_ids"]]
        first = self.original["classes"][0]
        first["disposition"] = "existing_native_empty_class_declaration"
        del first["reason"]

    def bound(self, role, timestamp):
        row = self.fixture.bound(role, "pre_genesis_account", timestamp)
        row["observation"]["classes"]["intents"] = fixtures.declared(0)
        return row

    def test_individual_origin_and_class_declarations_never_become_additional_counts(self):
        row = self.bound("validator1", 700)
        before = self.fixture.receive([row])
        row["observation"]["original_ownership"] = self.original
        legacy = self.bound("observer2", 701)
        result = self.fixture.receive([row, legacy])
        component = result["offline_d16_owner_aggregate_intake"]
        first, second = component["declarations"]
        self.assertEqual(first["declared_original_ownership"], self.original)
        baseline = before["offline_d16_owner_aggregate_intake"]["declarations"][0].copy()
        actual = first.copy()
        actual.pop("declared_original_ownership")
        self.assertNotEqual(actual.pop("receipt_sha256"), baseline.pop("receipt_sha256"))
        self.assertEqual(actual, baseline)
        self.assertEqual(second, self.fixture.receive([legacy])["offline_d16_owner_aggregate_intake"]["declarations"][0])
        self.assertEqual(first["declared_class_counts"]["intents"]["declared_count"], 0)
        self.assertIsNone(first["declared_class_counts"]["pending_work"]["declared_count"])
        self.assertIsNone(first["declared_class_counts"]["ACKs"]["declared_present"])
        for name in ("actual_owner_observations", "authenticated_role_transport",
                     "runtime_qualification", "native_binder_execution", "source_admission"):
            self.assertIsNone(component[name])
        self.assertIsNone(result["actual_observed_public_startup_facts"])
        self.assertIsNone(result["runtime_qualification"])

    def test_distinct_declared_false_fields_and_cli_exact_receipt(self):
        row = self.bound("observer2", 703)
        self.original.update(shard_id=2, original_store_observed_empty=False,
                             account_root_observed_empty=False, native_storage_roster_observed=False)
        row["observation"]["original_ownership"] = self.original
        expected = self.fixture.receive([row])
        declaration, = expected["offline_d16_owner_aggregate_intake"]["declarations"]
        self.assertEqual(declaration["declared_original_ownership"], self.original)
        items = (("static", self.fixture.static), ("d16-manifest", self.fixture.manifest),
                 ("d16-bound-observation", row))
        with tempfile.TemporaryDirectory() as tmp:
            args = []
            for index, (option, value) in enumerate(items):
                path = Path(tmp) / str(index)
                path.write_bytes(fixtures.encode(value))
                args.extend(["--" + option, str(path), "--" + option + "-sha256", fixtures.digest(value)])
            with contextlib.redirect_stdout(io.StringIO()) as stdout:
                self.assertEqual(receiver.main(args), 0)
        self.assertEqual(json.loads(stdout.getvalue()), expected)


class ReplayArchiveOriginTests(unittest.TestCase):
    """F4 sweep: the real Round 50+ DRWAReplayHistory origin rows are accepted
    exactly as the native owner emits them, and nowhere else."""

    # Verbatim origin row of the admitted 16 Dec D16 run (12 role observations,
    # x59-sp210-r51-runtime-20261216/NATIVE_D16_AGGREGATE.json).
    REAL = {"unit_kind": "DRWAReplayHistory", "native_owner": "nativeDRWAReplayHistory",
            "applicability": "observed_owner", "disposition": "observed_empty_replay_archive_scope",
            "class_ids": ["pending_work", "replay"], "class_relationship_disposition": "source_mapped_scopes"}

    def setUp(self):
        self.base = OriginalOwnershipTests()
        self.base.setUp()

    def declare(self, **change):
        original = json.loads(json.dumps(self.base.original))
        original["origins"].append({**self.REAL, **change})
        for row in original["classes"]:
            row["source_kinds"] = [origin["unit_kind"] for origin in original["origins"]
                                   if row["class_id"] in origin["class_ids"]]
        return owner.original_ownership(original)

    def test_native_replay_archive_dispositions_are_retained(self):
        for disposition in ("observed_empty_replay_archive_scope", "observed_nonempty_replay_archive_scope"):
            row = self.declare(disposition=disposition)["origins"][-1]
            self.assertEqual(row, {**self.REAL, "disposition": disposition})
        # The installed archive that could not be read, and the uninstalled one.
        for applicability in ("configured_owner", "unknown"):
            row = self.declare(applicability=applicability, disposition="unknown")["origins"][-1]
            self.assertEqual((row["applicability"], row["disposition"]), (applicability, "unknown"))

    def test_replay_archive_disposition_is_refused_outside_the_native_archive_owner(self):
        for change in ({"applicability": "configured_owner"}, {"applicability": "unknown"},
                       {"native_owner": "nativeDataStorageFactory"}, {"unit_kind": "ReceiptsUnit"},
                       {"disposition": "observed_partial_replay_archive_scope"}):
            for disposition in ("observed_empty_replay_archive_scope", "observed_nonempty_replay_archive_scope"):
                with self.assertRaisesRegex(NativeLoaderReceiptError, "invalid D16 original origin declaration"):
                    self.declare(**{"disposition": disposition, **change})
