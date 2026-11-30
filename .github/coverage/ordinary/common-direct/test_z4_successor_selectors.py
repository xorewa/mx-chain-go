"""Future Common exact selector extension; no archive or Go execution."""
import copy
import hashlib
import json
from pathlib import Path
import re
import unittest

from test_diagnostic import d

FILES = {'builtInFunctions/qual_sp218_z4_65f_ordinary_metadata_readback_test.go': '916fe0e1252fd7286a4a22ef6699fc0ec500a8a28da43dfd84a0dc0a13a4de85', 'qual_sp218_z4_65f_ordinary_optional_update_metadata_test.go': '85423ac74290c8c93ef1d2e96e9fc255b37591e3f8b83438a7684e62bf70e6b7', 'qual_sp218_z4_65f_ordinary_output_metadata_test.go': '666faf2df6f817168550aaff41e15351fe7c0931b85545937d794a0dacf45a34', 'qual_sp218_z4_65f_ordinary_return_and_log_display_test.go': '84af79fb30267f2585060b8f4172f8a6e940f12bd14455fd29979585b6a84c4a'}
ROOTS = {'.': ['TestQualSP218Z4Common65fOrdinaryLogDataDisplay', 'TestQualSP218Z4Common65fOrdinaryOptionalUpdateMetadata', 'TestQualSP218Z4Common65fOrdinaryOutputMetadata', 'TestQualSP218Z4Common65fOrdinaryReturnCodeDisplay'], 'builtInFunctions': ['TestQualSP218Z4Common65fOrdinaryMetadataReadback']}

class CommonSuccessorSelectors(unittest.TestCase):
    def test_prior_census_and_every_old_selector_preserved(self):
        raw = (d.HERE / "census.json").read_bytes()
        self.assertEqual(d.CENSUS_HASH, hashlib.sha256(raw).hexdigest())
        current = json.loads(raw)
        self.assertEqual(ROOTS, current["z4_ordinary_successor_review"]["roots"])
        previous = copy.deepcopy(current)
        previous.pop("z4_ordinary_successor_review")
        # The selected module identity is rebound separately by the coordinator.
        previous["common_commit"] = "65fdfdd8ff11f6b98489b60efd35e9c682979dd0"
        for row in previous["package_reviews"]:
            package = row["package"].removeprefix(d.ORIGINAL).lstrip("/") or "."
            extra = ROOTS.get(package, [])
            if not extra:
                continue
            suffix = "|" + "|".join(extra) + ")$"
            self.assertTrue(row["selector"].endswith(suffix))
            row["selector"] = row["selector"][:-len(suffix)] + ")$"
            self.assertEqual(extra, row["names"][-len(extra):])
            del row["names"][-len(extra):]
            for f, digest in FILES.items():
                if Path(f).parent.as_posix() == package:
                    self.assertEqual(digest, row["source_hashes"].pop(f))
        self.assertEqual("eeebf50dd650b54993afa1cf02d746d0c99fdadfd47c3ae27106a52c29c52ce2", hashlib.sha256((json.dumps(previous, indent=2) + "\n").encode()).hexdigest())
        self.assertEqual(4086, sum(b["statements"] for fn in current["functions"] for b in fn["blocks"]))
        for row in current["package_reviews"]:
            package = row["package"].removeprefix(d.ORIGINAL).lstrip("/") or "."
            for root in ROOTS.get(package, []):
                self.assertIsNotNone(re.fullmatch(row["selector"], root))
            for mode in ("normal", "race"):
                args = d.test_args(mode, Path("unused.cover"), row["selector"], row["package"])
                self.assertEqual(mode == "race", "-race" in args)

    def test_current_selected_module_and_lock_consistent(self):
        root = d.HERE.parents[3]
        census = json.loads((d.HERE / "census.json").read_bytes())
        self.assertEqual("f15e7a9fce708a937ffbff92749ac22b7cb61e12", census["common_commit"])
        self.assertEqual("v0.0.0-20261130171718-f15e7a9fce70", d.VERSION)
        self.assertEqual("h1:8x+Vz+xNuki97gWgvZTVDUJQAnK2gbjGxDOlvKwZ3L4=", d.ARCHIVE_SUM)
        self.assertIn(f"replace {d.ORIGINAL} => {d.REPLACEMENT} {d.VERSION}", (root / "go.mod").read_text().splitlines())
        sums = (root / "go.sum").read_text().splitlines()
        self.assertIn(f"{d.REPLACEMENT} {d.VERSION} {d.ARCHIVE_SUM}", sums)
        self.assertIn(f"{d.REPLACEMENT} {d.VERSION}/go.mod {d.MOD_SUM}", sums)
