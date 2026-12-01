"""Additive F3 overlay protects the pinned Common census and all F4 selections."""
import hashlib
import json
from pathlib import Path
import re
import unittest

from test_diagnostic import d
from test_f4_selector_extension import report


class F3CommonSelector(unittest.TestCase):
    def test_additive_exact_new_roots(self):
        root = d.HERE.parents[3]
        previous = d.f4_selector("f4-r1")
        extension = d.f3_selector("f3-r33")
        self.assertEqual(d.F4_SELECTOR_HASH, extension["predecessor_sha256"])
        self.assertEqual(previous, report.common_selector(root, "f3-r33")["selection"])
        self.assertEqual(extension, report.common_f3_selector(root, "f3-r33")["selection"])
        self.assertEqual(d.F3_SELECTOR_HASH, report.F3_COMMON_SELECTOR)
        self.assertIsNone(d.f3_selector("base"))
        self.assertIsNone(d.f3_selector("f4-r1"))
        fixture = d.HERE / extension["fixture"]["path"]
        self.assertEqual(extension["fixture"]["sha256"], hashlib.sha256(fixture.read_bytes()).hexdigest())
        self.assertEqual([n for n in extension["names"] if "/" not in n], re.findall(r"^func (TestQualF3Std\w+)\(", fixture.read_text(), re.M))
        self.assertFalse(set(previous["names"]) & set(extension["names"]))
        census = json.loads((d.HERE / 'census.json').read_bytes())
        group = next(r for r in census["package_reviews"] if r["package"] == extension["package"])
        self.assertFalse(set(group["names"]) & set(extension["names"]))
        for mode in ("normal", "race"):
            with self.assertRaises(ValueError):
                d.test_args(mode, Path("unused.cover"), extension["selector"], extension["package"])
            args = d.test_args(mode, Path("unused.cover"), extension["selector"], extension["package"], extension)
            self.assertEqual(mode == "race", "-race" in args)
            self.assertEqual([extension["selector"], extension["package"]], args[-2:])
