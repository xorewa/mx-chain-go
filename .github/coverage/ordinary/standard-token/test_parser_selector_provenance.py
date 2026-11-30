"""The selector ledger retains exact child attribution, not a whole-root claim."""
import copy
from pathlib import Path
import tempfile
import unittest

import attribution as a
import report


class ParserSelectorProvenanceTests(unittest.TestCase):
    def test_common_metadata_child_provenance_matches_locked_census(self):
        root = Path(a.__file__).resolve().parent.parent
        census = a.locked_json(root, "common-direct/census.json", a.COMMON_CENSUS)
        groups = census["supplemental_review"]["groups"]
        children = [name for group in groups[:-1] for name in group["names"] if "/" in name]
        self.assertEqual(a.COMMON_ROOTS, ["TestComputeTokenIdentifier", "TestExtractTokenAndNonce"] + children + groups[-1]["names"])
        self.assertEqual(sum(1 for name in children if name.endswith("/ESDTModifyCreator")), 1)

    def test_supplemental_review_binds_exact_child_provenance(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "toy.go"
            source.write_bytes(b"package toy\n")
            selectors = {"review_sha256": a.RACE_REVIEW, "census_sha256": a.NODE_CENSUS,
                         "parser_review_sha256": a.PARSER_REVIEW, "parser_review_subject": a.PARSER_SUBJECT,
                         "files": {"toy.go": report.sha(source.read_bytes())},
                         "packages": [{"package": "common", "roots": [a.PARSER_ROOT],
                                       "subtests": a.PARSER_SUBTESTS.copy()}]}
            expected = {report.NODE + "/common": [a.PARSER_ROOT + "/" + v for v in a.PARSER_SUBTESTS]}
            self.assertEqual((expected, True), a.selector_lock(root, selectors))
            self.assertEqual("reviewed_nominal_selector",
                             a.scope_status("node", "race", report.NODE + "/common", expected, True, True))
            for change in ("missing_review", "missing_children", "extra_child"):
                altered = copy.deepcopy(selectors)
                if change == "missing_review":
                    del altered["parser_review_sha256"]
                elif change == "missing_children":
                    del altered["packages"][0]["subtests"]
                else:
                    altered["packages"][0]["subtests"].append("toy")
                with self.subTest(change=change):
                    self.assertEqual(({}, False), a.selector_lock(root, altered))


if __name__ == "__main__":
    unittest.main()
