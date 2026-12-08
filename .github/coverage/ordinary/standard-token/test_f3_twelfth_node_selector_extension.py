"""Check the additive F3 selector and the retained historical fixture."""
import hashlib
import importlib.util
import json
import re
import unittest
from historical_selector_fixture import historical_checkout
from pathlib import Path

ORDINARY = Path(__file__).resolve().parents[1]
ROOT = ORDINARY.parents[2]

def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

d = load('f3_direct', ORDINARY / 'node-direct-race/diagnostic.py')
a = load('f3_attribution', ORDINARY / 'standard-token/attribution.py')

class F3TwelfthNodeSelectorExtension(unittest.TestCase):
    def test_additive_exact_root_selection(self):
        oldraw = (ORDINARY / 'node-direct-race/selectors-r45.json').read_bytes()
        newraw = (ORDINARY / 'node-direct-race/selectors-r46.json').read_bytes()
        self.assertEqual(d.F3_ELEVENTH_NODE_SELECTORS, hashlib.sha256(oldraw).hexdigest())
        self.assertEqual(d.F3_TWELFTH_NODE_SELECTORS, hashlib.sha256(newraw).hexdigest())
        self.assertEqual(d.F3_TWELFTH_NODE_SELECTORS, a.F3_TWELFTH_NODE_RACE_SELECTORS)
        old, new = json.loads(oldraw), json.loads(newraw)
        extension = new['f3_twelfth_node_extension']
        self.assertEqual(extension, d.F3_TWELFTH_NODE_EXTENSION)
        self.assertEqual(extension, a.F3_TWELFTH_NODE_EXTENSION)
        self.assertEqual(new['packages'], old['packages'])
        self.assertEqual(2406, sum(len(roots) for p in new['packages'] for roots, _ in d.selection_groups(new,p)))
        root = historical_checkout(self, ROOT, new['files'])
        d.validate_files(root, new['files'])
        old_roots, old_valid = a.selector_lock(root,old)
        roots, valid = a.selector_lock(root,new)
        self.assertTrue(old_valid and valid)
        for pkg, selected in old_roots.items():
            self.assertEqual(selected + extension['roots'].get(pkg.removeprefix(d.MODULE+'/'),[]), roots[pkg])
        source_roots = {'vm/systemSmartContracts/qual_f3_sp218_ordinary_read_models_test.go': ['TestQualF3StdOrdinaryDetachedBalanceSnapshots', 'TestQualF3StdOrdinaryTypeLabelProfiles'], 'vm/systemSmartContracts/qual_drwa_lane_d_ordinary_balance_read_test.go': ['TestQualOrdinaryPersistedBalanceRead'], 'outport/process/transactionsfee/qual_ordinary_token_fee_report_test.go': ['TestQualOrdinaryTokenFeeReportMetadata'], 'outport/process/transactionsfee/qual_sp218_wide_fee_display_test.go': ['TestQualSP218OrdinaryWideFeeDisplay'], 'outport/process/transactionsfee/qual_sp218_z2_ordinary_fee_report_holder_test.go': ['TestQualSP218Z2OrdinaryFeeReportHolder']}
        for path, digest in old['files'].items():
            self.assertEqual(digest, new['files'][path])
        self.assertEqual(set(new['files']), set(old['files']) | set(source_roots))
        discovered = {}
        for path, names in source_roots.items():
            source = (root/path).read_bytes()
            self.assertEqual(new['files'][path], hashlib.sha256(source).hexdigest())
            present = set(re.findall(r'^func (Test\w+)\(', source.decode(), re.M))
            self.assertTrue(set(names) <= present)
            discovered.setdefault(str(Path(path).parent), []).extend(names)
        self.assertEqual(extension['roots'], {p:sorted(names) for p,names in discovered.items()})
        del new['f3_twelfth_node_extension']
        new['files'] = old['files']
        self.assertEqual(old,new)
