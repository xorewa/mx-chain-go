"""Exact additive successor selections; no Go tests or services executed here."""
import copy
import hashlib
import json
from pathlib import Path
import re
import unittest
from historical_selector_fixture import historical_checkout

import attribution as a
from round16_source_rebind import SOURCE, OLD_HASH, ROUND16B_OLD_HASHES
from test_esdt_selector_provenance import d, ORDINARY

FILES = {'factory/processing/qual_sp218_z4_993a_ordinary_factory_readback_test.go': '2b4234d9c47c738ffd84396a520135600a9e943fa3dfb933fabc5838ef38cb18', 'factory/processing/qual_sp218_z4_broad6_ordinary_component_config_test.go': '1635a210cb6c7e361776c188406accbc9e87b6e083d4871eade3dcc6f8cd3833', 'genesis/process/qual_sp218_z4_993a_ordinary_config_readback_test.go': '1d3b18c8b12faf45215e846041faf031200b5bca942e4d9003d868de2d843040', 'node/qual_sp218_z4_broad6_ordinary_empty_token_views_test.go': 'e0dcbecff19a513c72089f4c7447019699cfb0e70ca8b23b10a5da4048b68aea', 'outport/process/alteredaccounts/qual_sp218_z4_ordinary_indexer_history_test.go': '657793e0cc98e0e79c7a981b436c963bea3f22bbe8e58ff89be8ee5ad94beeee', 'process/coordinator/qual_sp218_z4_broad5_ordinary_collection_test.go': 'bab4866a1ac89998ac1c8f042c5da5bddb2a566efeddad64a236bd76ab101180', 'process/smartContract/processorV2/qual_sp218_z4_broad5_ordinary_deploy_display_test.go': 'ce5614c88406a0f8308e288846ef461fdbaebe5fcfc621b8f38f521bb4c14012', 'process/sync/qual_sp218_z4_993a_ordinary_cache_readback_test.go': '8e1543ef1cd004f5f0e65d4f655d224f170f6ba4261194c4949f56f1a6830a01', 'process/sync/qual_sp218_z4_993a_ordinary_header_readback_test.go': '1345971b3442f45bd1c46dbd9fa2d29d4222f53052a82edd6711a917f9c3ee32'}
ROOTS = {'factory/processing': ['TestQualSP218Z4Broad6OrdinaryClockAndEpochConfigurationDiagnostics', 'TestQualSP218Z4Pin993aOrdinaryFactoryReportReadback'], 'genesis/process': ['TestQualSP218Z4Pin993aOrdinaryConfiguredGenesisReadback'], 'node': ['TestQualSP218Z4Broad6OrdinaryEmptyTokenViews'], 'outport/process/alteredaccounts': ['TestQualSP218Z4OrdinaryIndexerHistoryTemplates', 'TestQualSP218Z4OrdinaryOutportIndexerHistory'], 'process/coordinator': ['TestQualSP218Z4Broad5OrdinaryInterimReportReadback'], 'process/smartContract/processorV2': ['TestQualSP218Z4Broad5OrdinaryDeploymentDisplayReadback'], 'process/sync': ['TestQualSP218Z4Pin993aOrdinaryGenesisHashReadback', 'TestQualSP218Z4Pin993aOrdinaryHeaderReadback', 'TestQualSP218Z4Pin993aOrdinaryLocalCacheReadback']}

class Z4SuccessorSelectors(unittest.TestCase):
    def test_exact_successor_preserves_every_old_selector_and_file(self):
        raw = (ORDINARY / "node-direct-race/selectors-r28.json").read_bytes()
        self.assertEqual(d.SELECTORS, hashlib.sha256(raw).hexdigest())
        self.assertEqual(d.SELECTORS, a.RACE_SELECTORS)
        current = json.loads(raw)
        root = historical_checkout(self, ORDINARY.parents[2], current["files"])
        previous = copy.deepcopy(current)
        current_locks = {name: current["files"][name] for name in ("go.mod", "go.sum", SOURCE, *ROUND16B_OLD_HASHES)}
        previous["files"].update({SOURCE: OLD_HASH, **ROUND16B_OLD_HASHES, 'go.mod': 'af742013b828d9b62ccf5cccaa0f75e57504ded97657583d12be5fb9237109d2', 'go.sum': '6a465b12ce343d58fcc31b95e13a8839c0ac89e3e08ec5f40e2f06e609b8397a'})
        self.assertEqual("8458e83c57398e7ca6e4f1aa25f5235035d3aae5dd8386780d629c41660b67f1", hashlib.sha256((json.dumps(previous, indent=2) + "\n").encode()).hexdigest())
        review = previous.pop("z4_ordinary_successor_review")
        self.assertEqual(d.Z4_ORDINARY_SUCCESSOR_REVIEW, a.Z4_ORDINARY_SUCCESSOR_REVIEW)
        self.assertEqual(d.Z4_ORDINARY_SUCCESSOR_REVIEW, review)
        self.assertEqual(ROOTS, review["roots"])
        discovered = {}
        for f, digest in FILES.items():
            self.assertEqual(digest, previous["files"].pop(f))
            raw_file = (root / f).read_bytes()
            self.assertEqual(digest, hashlib.sha256(raw_file).hexdigest())
            discovered.setdefault(str(Path(f).parent), []).extend(re.findall(r"^func (Test\w+)\(", raw_file.decode(), re.M))
        self.assertEqual(ROOTS, {pkg: sorted(roots) for pkg, roots in discovered.items()})
        self.assertEqual("112c88f850a681a724843d238ff50fac6ebb61979f46e8fd9e3cb9c12c887cd1", hashlib.sha256((json.dumps(previous, indent=2) + "\n").encode()).hexdigest())
        previous["files"].update(current_locks)
        d.validate_files(root, current["files"])
        old_roots, old_ok = a.selector_lock(root, previous)
        new_roots, new_ok = a.selector_lock(root, current)
        self.assertTrue(old_ok and new_ok)
        for row in current["packages"]:
            package = row["package"]
            extra = ROOTS.get(package, [])
            before = d.selection_groups(previous, row)
            after = d.selection_groups(current, row)
            self.assertEqual(before + ([(extra, None)] if extra else []), after)
            key = a.report.NODE + "/" + package
            self.assertEqual(old_roots[key] + extra, new_roots[key])
            if extra:
                for mode in ("normal", "race"):
                    args = d.selector_args(package, extra, Path("unused.cover"), mode=mode)
                    selector = args[args.index("-run")+1]
                    self.assertEqual(set(extra), {r for r in new_roots[key] if re.fullmatch(selector, r)})
                    self.assertEqual(mode == "race", "-race" in args)
        self.assertEqual(2340, sum(len(roots) for row in previous["packages"] for roots, _ in d.selection_groups(previous, row)))
        self.assertEqual(2351, sum(len(roots) for row in current["packages"] for roots, _ in d.selection_groups(current, row)))
        self.assertEqual(35, len(new_roots))
        bad = copy.deepcopy(current)
        bad["z4_ordinary_successor_review"]["roots"]["node"].append("TestExtra")
        row = next(r for r in bad["packages"] if r["package"] == "node")
        with self.assertRaises(ValueError):
            d.selection_groups(bad, row)
        self.assertEqual(({}, False), a.selector_lock(root, bad))
