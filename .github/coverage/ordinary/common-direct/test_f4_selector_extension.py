"""F4's test-only overlay leaves the pinned Common census and selections intact."""
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import unittest

from test_diagnostic import d

REPORT = d.HERE.parent / 'standard-token/report.py'
spec = importlib.util.spec_from_file_location('f4_report', REPORT)
report = importlib.util.module_from_spec(spec)
spec.loader.exec_module(report)


class F4CommonSelector(unittest.TestCase):
    def test_exact_additive_roots_and_fixture(self):
        root = d.HERE.parents[3]
        census_raw = (d.HERE / 'census.json').read_bytes()
        self.assertEqual(d.CENSUS_HASH, hashlib.sha256(census_raw).hexdigest())
        old = json.loads(census_raw)
        extension = d.f4_selector('f4-r1')
        self.assertEqual(extension, report.common_selector(root, 'f4-r1')['selection'])
        self.assertEqual(d.F4_SELECTOR_HASH, report.F4_COMMON_SELECTOR)
        self.assertIsNone(d.f4_selector('base'))
        self.assertIsNone(report.common_selector(root, 'base'))
        fixture = (d.HERE / extension['fixture']['path']).read_text()
        self.assertEqual(extension['names'], re.findall(r'^func (TestQualF4Std\w+)\(', fixture, re.M))
        group = next(r for r in old['package_reviews'] if r['package'] == extension['package'])
        self.assertFalse(set(group['names']) & set(extension['names']))
        self.assertTrue(all(re.fullmatch(extension['selector'], n) for n in extension['names']))
        for mode in ('normal', 'race'):
            with self.assertRaises(ValueError):
                d.test_args(mode, Path('unused.cover'), extension['selector'], extension['package'])
            args = d.test_args(mode, Path('unused.cover'), extension['selector'], extension['package'], extension)
            self.assertEqual(mode == 'race', '-race' in args)
            self.assertEqual(extension['selector'], args[-2])
            self.assertEqual(extension['package'], args[-1])
        self.assertEqual(4086, sum(b['statements'] for fn in old['functions'] for b in fn['blocks']))
