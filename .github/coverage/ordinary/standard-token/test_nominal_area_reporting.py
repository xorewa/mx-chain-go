"""Inert contract for the six complete-function nominal scope additions."""
import json
from pathlib import Path
import tempfile
import unittest

import attribution as a
from test_esdt_selector_provenance import d, ORDINARY


class NominalAreaReportingTests(unittest.TestCase):
    def test_full_weights_and_exact_anchor_roundtrip(self):
        manifest = json.loads((ORDINARY / "node-direct-race/selectors-r28.json").read_bytes())
        functions = json.loads((ORDINARY / "node-direct-r25.json").read_bytes())["functions"]
        roster = json.loads((ORDINARY / "standard-token/roster.json").read_bytes())
        expected = {
            "factory/processing": (10, "TestQualSP218Z2OrdinaryReportHolders"),
            "process/coordinator": (5, "TestSortedMiniBlockMapKeys"),
            "process/factory/shard": (2, "TestQualSP218Z2OrdinaryVersionTableOrder"),
            "process/smartContract": (8, "TestQualSP218Z2OrdinaryTextAdapter"),
            "process/smartContract/processorV2": (12, "TestQualSP218Z2OrdinaryDiagnosticDisplay"),
            "process/transaction": (2, "TestQualSP218Z2OrdinaryMetadataDisplay"),
        }
        self.assertEqual(d.NOMINAL_AREA_REVIEWS, a.NOMINAL_AREA_REVIEWS)
        self.assertEqual(d.NOMINAL_AREA_REVIEWS, manifest["nominal_area_reviews"])
        self.assertEqual(11, len(functions[378:389]))
        self.assertEqual(4746, sum(a.report.census(functions[:378], roster["node"]).values()))
        self.assertEqual(4823, sum(a.report.census(functions[:393], roster["node"]).values()))
        for pkg, (weight, name) in expected.items():
            with self.subTest(package=pkg):
                added = [f for f in functions[378:389] if str(Path(f["source"]).parent) == pkg]
                self.assertEqual(weight, sum(b["statements"] for f in added for b in f["blocks"]))
                names = [name] + (["TestQualSP218Z2OrdinaryOptionalReportHolders"] if pkg == "factory/processing" else [])
                self.assertEqual(names, manifest["nominal_area_reviews"][pkg]["roots"])
        self.assertEqual(4785, sum(a.report.census(functions[:389], roster["node"]).values()))
        self.assertEqual(4, len(functions[389:393]))
        new_expected = {
            "facade": (34, ["TestQualSP218Z2OrdinaryLogProjection", "TestQualSP218OrdinaryBlockInfoDisplay",
                            "TestQualSP218OrdinaryBlockInfoOptionalDisplay", "TestQualSP218Z2OrdinaryOutputAccountDisplay"]),
            "genesis/process": (4, ["TestQualSP218Z2OrdinaryIndexMetadata"]),
        }
        for pkg, (weight, names) in new_expected.items():
            added = [f for f in functions[389:393] if str(Path(f["source"]).parent) == pkg]
            self.assertEqual(weight, sum(b["statements"] for f in added for b in f["blocks"]))
            self.assertEqual(names, manifest["nominal_area_reviews"][pkg]["roots"])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "sample.go"
            source.write_text("package sample\n")
            manifest["files"] = {"sample.go": d.digest(source.read_bytes())}
            census = root / ".github/coverage/ordinary/node-direct-r25.json"
            census.parent.mkdir(parents=True)
            census.write_text("{}\n")
            manifest["census_sha256"] = d.digest(census.read_bytes())
            calls = {}

            def runner(_root, _raw, package, roots, subtests=None):
                calls.setdefault(package, []).append((roots, subtests))
                return {d.MODULE + "/" + package + "/sample.go:1.1,2.1": (1, 1)}

            d.produce(root, root / "output", manifest, "e" * 40, runner)
            manifest["census_sha256"] = a.NODE_CENSUS
            roots, verified = a.selector_lock(root, manifest)
            self.assertTrue(verified)
            self.assertEqual(31, len(calls))
            self.assertEqual(32, sum(map(len, calls.values())))
            for pkg, (_, name) in expected.items():
                names = [name] + (["TestQualSP218Z2OrdinaryOptionalReportHolders"] if pkg == "factory/processing" else [])
                self.assertEqual([(names, None)], calls[pkg])
                self.assertEqual(names, roots[a.report.NODE + "/" + pkg])
            for pkg, (_, names) in new_expected.items():
                entry = next(p for p in manifest["packages"] if p["package"] == pkg)
                expected_names = names + entry.get("ordinary_error_roots", [])
                self.assertEqual([(expected_names, None)], calls[pkg])
                self.assertEqual(expected_names, roots[a.report.NODE + "/" + pkg])

    def test_formatting_only_source_rebind_is_retained(self):
        raw = (ORDINARY / "node-direct-race/selectors-r28.json").read_bytes()
        manifest = json.loads(raw)
        functions = json.loads((ORDINARY / "node-direct-r25.json").read_bytes())["functions"]
        receipt, latest = manifest["source_rebinds"]
        source = receipt["source"]
        fn, = [f for f in functions if f["source"] == source and f["name"] == receipt["function"]]
        self.assertEqual([3214, 1, 3234, 2], receipt["old_span"])
        self.assertEqual([3216, 1, 3236, 2], receipt["new_span"])
        self.assertEqual(receipt["new_span"], fn["span"])
        self.assertEqual(12, sum(b["statements"] for b in fn["blocks"]))
        self.assertEqual(receipt["new_source_sha256"], latest["old_source_sha256"])
        self.assertEqual(receipt["new_span"], latest["old_span"])
        self.assertEqual(latest["old_span"], latest["new_span"])
        self.assertEqual(latest["new_span"], fn["span"])
        self.assertEqual(receipt["unchanged_function_sha256"], latest["unchanged_function_sha256"])
        self.assertEqual(12, latest["statement_weights"])
        self.assertNotEqual(latest["old_source_sha256"], latest["new_source_sha256"])
        self.assertEqual(latest["new_source_sha256"], manifest["files"][source])
        self.assertEqual(latest["new_source_sha256"], fn["source_sha256"])
        self.assertFalse(latest["new_compiler_profile_observed"])
        self.assertNotEqual(receipt["old_source_sha256"], receipt["new_source_sha256"])
        self.assertFalse(receipt["new_compiler_profile_observed"])


    def test_facade_positive_extension_preserves_prior_roots(self):
        raw = (ORDINARY / "node-direct-race/selectors-r28.json").read_bytes()
        manifest = json.loads(raw)
        extension, = [r for r in manifest["nominal_root_extensions"] if r["package"] == "facade"]
        roots = manifest["nominal_area_reviews"]["facade"]["roots"]
        self.assertEqual(extension["prior_review"]["roots"] + [extension["new_root"]], roots)
        self.assertEqual("TestQualSP218Z2OrdinaryOutputAccountDisplay", extension["new_root"])
        self.assertEqual(manifest["nominal_area_reviews"]["facade"]["review_sha256"],
                         extension["normal_evidence_sha256"])
        self.assertEqual("not_run_reserved", extension["race"])


    def test_optional_holder_extension_preserves_prior_root(self):
        manifest = json.loads((ORDINARY / "node-direct-race/selectors-r28.json").read_bytes())
        extension, = [r for r in manifest["nominal_root_extensions"] if r["package"] == "factory/processing"]
        roots = manifest["nominal_area_reviews"]["factory/processing"]["roots"]
        self.assertEqual(["TestQualSP218Z2OrdinaryReportHolders", "TestQualSP218Z2OrdinaryOptionalReportHolders"], roots)
        self.assertEqual(extension["prior_review"]["roots"] + [extension["new_root"]], roots)
        self.assertEqual(manifest["nominal_area_reviews"]["factory/processing"]["review_sha256"],
                         extension["normal_evidence_sha256"])
        self.assertEqual("not_run_reserved", extension["race"])
