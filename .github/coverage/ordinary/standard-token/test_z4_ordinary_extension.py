"""The additive Z4 ordinary roots preserve every prior selector and source lock."""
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


class Z4OrdinaryExtensionTests(unittest.TestCase):
    def test_exact_extension_and_prior_manifest(self):
        manifest = json.loads((ORDINARY / "node-direct-race/selectors-r28.json").read_bytes())
        current_locks = {name: manifest["files"][name] for name in ("go.mod", "go.sum", SOURCE, *ROUND16B_OLD_HASHES)}
        manifest["files"].update({SOURCE: OLD_HASH, **ROUND16B_OLD_HASHES, 'go.mod': 'af742013b828d9b62ccf5cccaa0f75e57504ded97657583d12be5fb9237109d2', 'go.sum': '6a465b12ce343d58fcc31b95e13a8839c0ac89e3e08ec5f40e2f06e609b8397a'})
        successor = manifest.pop("z4_ordinary_successor_review")
        for name in ['factory/processing/qual_sp218_z4_993a_ordinary_factory_readback_test.go', 'factory/processing/qual_sp218_z4_broad6_ordinary_component_config_test.go', 'genesis/process/qual_sp218_z4_993a_ordinary_config_readback_test.go', 'node/qual_sp218_z4_broad6_ordinary_empty_token_views_test.go', 'outport/process/alteredaccounts/qual_sp218_z4_ordinary_indexer_history_test.go', 'process/coordinator/qual_sp218_z4_broad5_ordinary_collection_test.go', 'process/smartContract/processorV2/qual_sp218_z4_broad5_ordinary_deploy_display_test.go', 'process/sync/qual_sp218_z4_993a_ordinary_cache_readback_test.go', 'process/sync/qual_sp218_z4_993a_ordinary_header_readback_test.go']:
            manifest["files"].pop(name)
        self.assertEqual("112c88f850a681a724843d238ff50fac6ebb61979f46e8fd9e3cb9c12c887cd1", hashlib.sha256((json.dumps(manifest, indent=2) + "\n").encode()).hexdigest())
        self.assertEqual(d.Z4_ORDINARY_SUCCESSOR_REVIEW, successor)
        root = historical_checkout(self, ORDINARY.parents[2], {**manifest["files"], **current_locks})
        review = manifest["z4_ordinary_review"]
        self.assertEqual(d.Z4_ORDINARY_REVIEW, a.Z4_ORDINARY_REVIEW)
        self.assertEqual(d.Z4_ORDINARY_REVIEW, review)
        self.assertEqual(13, len(review["roots"]))
        self.assertEqual(33, sum(map(len, review["roots"].values())))
        previous = copy.deepcopy(manifest)
        previous.pop("z4_ordinary_review")
        files = ['api/groups/qual_sp218_z4_broad4_ordinary_routes_test.go', 'dblookupext/qual_sp218_z4_broad2_ordinary_index_test.go', 'factory/processing/qual_sp218_z4_broad_ordinary_genesis_test.go', 'node/external/transactionAPI/qual_sp218_z4_broad3_ordinary_history_test.go', 'node/external/transactionAPI/qual_sp218_z4_broad_ordinary_readback_test.go', 'node/qual_sp218_z4_broad_ordinary_node_test.go', 'outport/process/alteredaccounts/qual_sp218_z4_broad2_ordinary_empty_test.go', 'process/block/preprocess/qual_sp218_z4_broad_ordinary_preprocess_test.go', 'process/economics/qual_sp218_z4_broad_ordinary_economics_test.go', 'process/smartContract/processorV2/qual_sp218_z4_broad2_ordinary_adapter_test.go', 'process/smartContract/processorV2/qual_sp218_z4_cont_ordinary_diagnostics_test.go', 'process/smartContract/processorV2/qual_sp218_z4_cont_ordinary_gas_test.go', 'process/smartContract/processorV2/qual_sp218_z4_cont_ordinary_rewards_test.go', 'process/smartContract/processorV2/qual_sp218_z4_r39_ordinary_code_lifecycle_test.go', 'process/smartContract/processorV2/qual_sp218_z4_r39_ordinary_transfer_data_test.go', 'process/smartContract/qual_sp218_z4_broad2_ordinary_adapter_test.go', 'process/smartContract/qual_sp218_z4_cont_ordinary_diagnostics_test.go', 'process/smartContract/qual_sp218_z4_cont_ordinary_gas_test.go', 'process/smartContract/qual_sp218_z4_cont_ordinary_query_test.go', 'process/smartContract/qual_sp218_z4_r39_ordinary_code_lifecycle_test.go', 'process/smartContract/qual_sp218_z4_r39_ordinary_querycache_test.go', 'process/smartContract/qual_sp218_z4_r39_ordinary_rewards_test.go', 'process/smartContract/qual_sp218_z4_r39_ordinary_transfer_data_test.go', 'process/sync/qual_sp218_z4_broad3_ordinary_metadata_test.go', 'vm/factory/qual_sp218_z4_broad4_ordinary_schedule_test.go', 'vm/systemSmartContracts/qual_sp218_z4_broad3_ordinary_output_test.go']
        self.assertEqual(26, len(files))
        actual_roots = {}
        for name in files:
            raw = (root / name).read_bytes()
            self.assertEqual(previous["files"].pop(name), hashlib.sha256(raw).hexdigest())
            package = str(Path(name).parent)
            actual_roots.setdefault(package, []).extend(
                re.findall(r"^func (Test\w+)\(", raw.decode(), re.M))
        self.assertEqual(review["roots"], {p: sorted(r) for p, r in actual_roots.items()})
        self.assertEqual("03ba4b35425bcf2079e723b4b5d92db8116dab94fc5eb3dccb6a420351a9f275",
                         hashlib.sha256((json.dumps(previous, indent=2) + "\n").encode()).hexdigest())
        manifest["files"].update(current_locks)
        previous["files"].update(current_locks)
        d.validate_files(root, manifest["files"])
        old_roots, old_valid = a.selector_lock(root, previous)
        new_roots, new_valid = a.selector_lock(root, manifest)
        self.assertTrue(old_valid and new_valid)
        for p in manifest["packages"]:
            name = p["package"]
            extra = review["roots"].get(name, [])
            self.assertEqual(d.selection_groups(previous, p) + ([(extra, None)] if extra else []),
                             d.selection_groups(manifest, p))
            key = a.report.NODE + "/" + name
            self.assertEqual(old_roots[key] + extra, new_roots[key])
        self.assertEqual(2340, sum(len(roots) for p in manifest["packages"]
                                   for roots, _ in d.selection_groups(manifest, p)))
        self.assertEqual(35, len(new_roots))
