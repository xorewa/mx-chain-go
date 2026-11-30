"""Preserve existing scope and require all reviewed functions in the ten additional areas."""
import json
from pathlib import Path
import unittest
import attribution as a
from test_esdt_selector_provenance import d, ORDINARY

class NewPackageReviewScopeTests(unittest.TestCase):
    def test_full_function_weight_and_selection(self):
        expected = {"vm/factory": (3, 25, 3), "vm/process": (4, 10, 2),
                    "process/factory/metachain": (1, 34, 10), "process/smartContract/hooks": (3, 3, 1),
                    "process/block/preprocess": (4, 43, 4), "dblookupext/factory": (2, 42, 4),
                    "process/sync/trieIterators": (1, 5, 1), "outport/process/factory": (2, 48, 4),
                    "process/smartContract/hooks/counters": (1, 4, 1), "process/sync": (1, 5, 2)}
        manifest = json.loads((ORDINARY / "node-direct-race/selectors-r28.json").read_bytes())
        manifest.pop("z4_ordinary_successor_review")  # Preserve the exact historical selector assertion.
        manifest.pop("z4_ordinary_review", None)  # Historical selector projection; full extension tested separately.
        funcs = json.loads((ORDINARY / "node-direct-r25.json").read_bytes())["functions"]
        self.assertEqual((393, 4823), (len(funcs[:393]), sum(b["statements"] for f in funcs[:393] for b in f["blocks"])))
        self.assertEqual((415, 5042), (len(funcs[:415]), sum(b["statements"] for f in funcs[:415] for b in f["blocks"])))
        self.assertEqual(set(expected), {str(Path(f["source"]).parent) for f in funcs[393:415]})
        self.assertEqual(d.NOMINAL_AREA_REVIEWS, a.NOMINAL_AREA_REVIEWS)
        self.assertEqual(d.NOMINAL_AREA_REVIEWS, manifest["nominal_area_reviews"])
        for pkg, (count, weights, roots) in expected.items():
            with self.subTest(package=pkg):
                fs = [f for f in funcs[393:415] if str(Path(f["source"]).parent) == pkg]
                self.assertEqual((count, weights), (len(fs), sum(b["statements"] for f in fs for b in f["blocks"])))
                row = next(p for p in manifest["packages"] if p["package"] == pkg)
                self.assertEqual(roots + {"vm/factory": 9, "vm/process": 5}.get(pkg, 0), len(row["roots"]))
                extra = ["TestNewTrieAccountsIterator", "TestTokensSuppliesProcessor_HandleTrieAccountIteration",
                         "TestTokensSuppliesProcessor_SaveSupplies", "TestTrieAccountsIterator_Process"] if pkg == "process/sync/trieIterators" else []
                extra += {"vm/factory": ["TestNewSystemSCFactory_NilSystemEI"],
                          "process/factory/metachain": ["TestNewVMContainerFactory_NilValidatorAccountsDB",
                              "TestNewVMContainerFactory_NilUserAccountsDB", "TestNewVMContainerFactory_NilChanceComputer",
                              "TestNewVMContainerFactory_NilBlockChainHookFails", "TestNewVMContainerFactory_NilEnableEpochsHandler"]}.get(pkg, [])
                supplement = d.CONFIG_REPORT_REVIEW.get(pkg, {}).get("roots", [])
                expected_groups = [(list(dict.fromkeys(row["roots"] + extra + supplement)), None)]
                if pkg == d.HEALTHY_SYNC_REVIEW["package"]:
                    expected_groups += [(g["roots"], g["subtests"]) for g in d.HEALTHY_SYNC_REVIEW["groups"]]
                self.assertEqual(expected_groups, d.selection_groups(manifest, row))
                self.assertTrue(all(manifest["files"][f["source"]] == f["source_sha256"] for f in fs))
        selections = [p for p in manifest["packages"] if p["package"] in expected]
        self.assertEqual(32+14, sum(len(p["roots"]) for p in selections))

    def test_new_full_component_scope_preserves_all_unobserved_blocks(self):
        manifest = json.loads((ORDINARY / "node-direct-race/selectors-r28.json").read_bytes())
        manifest.pop("z4_ordinary_successor_review")  # Preserve the exact historical selector assertion.
        manifest.pop("z4_ordinary_review", None)  # Historical selector projection; full extension tested separately.
        functions = json.loads((ORDINARY / "node-direct-r25.json").read_bytes())["functions"]
        expected = {
            ("state/trackableDataTrie/trackableDataTrie.go", "NewTrackableDataTrie"): 12,
            ("state/trackableDataTrie/trackableDataTrie.go", "DataTrie"): 1,
            ("state/trackableDataTrie/trackableDataTrie.go", "SetDataTrie"): 1,
            ("state/trackableDataTrie/trackableDataTrie.go", "IsInterfaceNil"): 1,
            ("vm/factory/systemSCFactory.go", "NewSystemSCFactory"): 29,
            ("vm/process/systemVM.go", "NewSystemVM"): 17,
        }
        self.assertEqual(expected, {(f["source"], f["name"]): sum(
            b["statements"] for b in f["blocks"]) for f in functions[415:421]})
        self.assertEqual(5103, sum(b["statements"] for f in functions[:421] for b in f["blocks"]))
        rows = {p["package"]: p for p in manifest["packages"]}
        self.assertEqual(["TestNewTrackableDataTrie", "TestTrackableDataTrie_SetAndGetDataTrie"],
                         rows["state/trackableDataTrie"]["roots"])
        self.assertEqual(12, len(rows["vm/factory"]["roots"]))
        self.assertEqual(7, len(rows["vm/process"]["roots"]))
        self.assertEqual(2307, sum(len(roots) for p in manifest["packages"]
                                 for roots, _ in d.selection_groups(manifest, p)))
