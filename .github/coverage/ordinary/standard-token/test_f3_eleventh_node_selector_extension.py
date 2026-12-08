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

class F3EleventhNodeSelectorExtension(unittest.TestCase):
    def test_additive_exact_root_selection(self):
        oldraw = (ORDINARY / 'node-direct-race/selectors-r44.json').read_bytes()
        newraw = (ORDINARY / 'node-direct-race/selectors-r45.json').read_bytes()
        self.assertEqual(d.F3_TENTH_NODE_SELECTORS, hashlib.sha256(oldraw).hexdigest())
        self.assertEqual(d.F3_ELEVENTH_NODE_SELECTORS, hashlib.sha256(newraw).hexdigest())
        self.assertEqual(d.F3_ELEVENTH_NODE_SELECTORS, a.F3_ELEVENTH_NODE_RACE_SELECTORS)
        old, new = json.loads(oldraw), json.loads(newraw)
        extension = new['f3_eleventh_node_extension']
        self.assertEqual(extension, d.F3_ELEVENTH_NODE_EXTENSION)
        self.assertEqual(extension, a.F3_ELEVENTH_NODE_EXTENSION)
        self.assertEqual(new['packages'], old['packages'])
        self.assertEqual(2400, sum(len(roots) for p in new['packages'] for roots, _ in d.selection_groups(new,p)))
        root = historical_checkout(self, ROOT, new['files'])
        d.validate_files(root, new['files'])
        old_roots, old_valid = a.selector_lock(root,old)
        roots, valid = a.selector_lock(root,new)
        self.assertTrue(old_valid and valid)
        for pkg, selected in old_roots.items():
            self.assertEqual(selected + extension['roots'].get(pkg.removeprefix(d.MODULE+'/'),[]), roots[pkg])
        discovered = {}
        for path, digest in new['files'].items():
            if path in old['files']:
                self.assertEqual(old['files'][path],digest)
                continue
            source = (root/path).read_bytes()
            self.assertEqual(digest,hashlib.sha256(source).hexdigest())
            discovered.setdefault(str(Path(path).parent),[]).extend(re.findall(r'^func (TestQualF3Std\w+)\(',source.decode(),re.M))
        self.assertEqual(extension['roots'], {p:sorted(names) for p,names in discovered.items()})
        del new['f3_eleventh_node_extension']
        new['files'] = old['files']
        self.assertEqual(old,new)
