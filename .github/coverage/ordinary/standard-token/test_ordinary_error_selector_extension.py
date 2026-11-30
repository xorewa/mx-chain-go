"""Preserve reviewed nominal selection and exact benign error extension."""
import copy
import json
import tempfile
from pathlib import Path
import unittest

import attribution as a
from test_esdt_selector_provenance import d, ORDINARY


class OrdinaryErrorSelectorTests(unittest.TestCase):
    def test_producer_and_reader_agree_on_exact_extension(self):
        manifest = json.loads((ORDINARY / "node-direct-race/selectors-r28.json").read_bytes())
        manifest.pop("z4_ordinary_successor_review")  # Preserve the exact historical selector assertion.
        manifest.pop("z4_ordinary_review", None)  # Historical selector projection; full extension tested separately.
        self.assertEqual(d.ORDINARY_ERROR_REVIEW, a.ORDINARY_ERROR_REVIEW)
        review = manifest["ordinary_error_review"]
        self.assertEqual(d.ORDINARY_ERROR_REVIEW, review)
        self.assertEqual(24, sum(map(len, review["roots"].values())))
        common = next(x for x in manifest["packages"] if x["package"] == "common")
        self.assertEqual(d.PARSER_SUBTESTS + [review["parser_child"]],
                         d.selection_groups(manifest, common)[0][1])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture = root / "sample.go"
            fixture.write_text("package sample\n")
            manifest["files"] = {"sample.go": d.digest(fixture.read_bytes())}
            roots, valid = a.selector_lock(root, manifest)
            self.assertTrue(valid)
            for package, added in review["roots"].items():
                selected = next(x for x in manifest["packages"] if x["package"] == package)
                suffix = added + selected.get("ordinary_config_report_roots", [])
                self.assertEqual(suffix, d.selection_groups(manifest, selected)[-1][0][-len(suffix):])
                self.assertEqual(suffix, roots[a.report.NODE + "/" + package][-len(suffix):])
            altered = copy.deepcopy(manifest)
            selected = next(x for x in altered["packages"] if x["package"] == "common")
            selected["ordinary_error_roots"] = []
            self.assertEqual(({}, False), a.selector_lock(root, altered))
            with self.assertRaises(ValueError):
                d.selection_groups(altered, selected)
