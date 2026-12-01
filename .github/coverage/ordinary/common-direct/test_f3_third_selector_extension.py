"""Verify the third F3 Common fixture is additive and independently pinned."""
import hashlib
import json
from pathlib import Path
import re
import unittest

from test_diagnostic import d
from test_f4_selector_extension import report


class F3ThirdCommonSelector(unittest.TestCase):
    def test_additive_exact_roots(self):
        root = d.HERE.parents[3]
        prior = d.f3_second_selector("f3-r39")
        extension = d.f3_third_selector("f3-r43")
        self.assertEqual(prior, d.f3_second_selector("f3-r43"))
        self.assertEqual(d.F3_SECOND_SELECTOR_HASH, extension["predecessor_sha256"])
        self.assertEqual(prior, report.common_f3_second_selector(root, "f3-r43")["selection"])
        self.assertEqual(extension, report.common_f3_third_selector(root, "f3-r43")["selection"])
        self.assertEqual(d.F3_THIRD_SELECTOR_HASH, report.F3_THIRD_COMMON_SELECTOR)
        for version in ("base", "f4-r1", "f3-r33", "f3-r39"):
            self.assertIsNone(d.f3_third_selector(version))
            self.assertIsNone(report.common_f3_third_selector(root, version))
        fixture = d.HERE / extension["fixture"]["path"]
        self.assertEqual(extension["fixture"]["sha256"], hashlib.sha256(fixture.read_bytes()).hexdigest())
        self.assertEqual([n for n in extension["names"] if "/" not in n], re.findall(r"^func (TestQualF3Std\w+)\(", fixture.read_text(), re.M))
        self.assertFalse(set(prior["names"]) & set(extension["names"]))
        self.assertFalse(set(d.f3_selector("f3-r33")["names"]) & set(extension["names"]))
        self.assertFalse(set(d.f4_selector("f4-r1")["names"]) & set(extension["names"]))
        census = json.loads((d.HERE / 'census.json').read_bytes())
        group = next(r for r in census["package_reviews"] if r["package"] == extension["package"])
        self.assertFalse(set(group["names"]) & set(extension["names"]))
        for mode in ("normal", "race"):
            with self.assertRaises(ValueError):
                d.test_args(mode, Path("unused.cover"), extension["selector"], extension["package"])
            args = d.test_args(mode, Path("unused.cover"), extension["selector"], extension["package"], extension)
            self.assertEqual(mode == "race", "-race" in args)
            self.assertEqual([extension["selector"], extension["package"]], args[-2:])
