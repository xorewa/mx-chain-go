import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import diagnostic as d


def events(package, roots):
    package = d.MODULE + "/" + package
    rows = []
    for root in roots:
        rows.extend([{"Action": "run", "Package": package, "Test": root},
                     {"Action": "run", "Package": package, "Test": root + "/toy"},
                     {"Action": "pass", "Package": package, "Test": root + "/toy"},
                     {"Action": "pass", "Package": package, "Test": root}])
    rows.append({"Action": "pass", "Package": package})
    return b"\n".join(json.dumps(row).encode() for row in rows)


def profile(package, line="2.3,3.4 1 1"):
    return ("mode: atomic\n" + d.MODULE + "/" + package + "/toy.go:" + line + "\n").encode()


class DiagnosticTest(unittest.TestCase):
    def test_exact_selector(self):
        args = d.selector_args("toy/alpha", ["TestBeta", "TestAlpha"], Path("one.cover"))
        self.assertEqual(args, ["go", "test", "-json", "-count=1", "-race", "-covermode=atomic",
                                "-coverprofile=one.cover", "-run", "^(TestAlpha|TestBeta)$", "./toy/alpha"])
        for roots in [["Test.*"], ["TestAlpha", "TestAlpha"], []]:
            with self.assertRaises(ValueError):
                d.selector_args("toy/alpha", roots, Path("one.cover"))

    def test_normal_exact_selector_and_receipt(self):
        args = d.selector_args("toy/alpha", ["TestAlpha"], Path("one.cover"), mode="normal")
        self.assertEqual(args, ["go", "test", "-json", "-count=1", "-covermode=atomic",
                                "-coverprofile=one.cover", "-run", "^(TestAlpha)$", "./toy/alpha"])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = self.fixture(root)
            def runner(_, __, package, ___):
                return d.profile_blocks(profile(package), package)
            d.produce(root, root / "input", manifest, "b" * 40, runner, mode="normal")
            self.assertEqual(json.loads((root / "input/provenance.json").read_text())["run_mode"], "normal")
            with self.assertRaises(ValueError):
                d.produce(root, root / "bad", manifest, "b" * 40, runner, mode="unknown")

    def test_root_events_are_exact(self):
        d.verify_events(events("toy/alpha", ["TestAlpha"]), "toy/alpha", ["TestAlpha"])
        for raw in [events("toy/alpha", ["TestOther"]), events("toy/beta", ["TestAlpha"]),
                    events("toy/alpha", ["TestAlpha"]).replace(b'"pass"', b'"fail"', 1),
                    events("toy/alpha", ["TestAlpha"]).rsplit(b"\n", 1)[0]]:
            with self.assertRaises(ValueError):
                d.verify_events(raw, "toy/alpha", ["TestAlpha"])

    def test_profile_coordinates_and_package(self):
        self.assertEqual(len(d.profile_blocks(profile("toy/alpha"), "toy/alpha")), 1)
        self.assertEqual(len(d.profile_blocks(profile("toy/alpha", "2.3,2.3 0 0"), "toy/alpha")), 1)
        for raw in [profile("toy/beta"), profile("toy/alpha", "3.4,2.3 1 0"),
                    profile("toy/alpha", "0.3,2.4 1 0"), profile("toy/alpha").replace(b"atomic", b"set")]:
            with self.assertRaises(ValueError):
                d.profile_blocks(raw, "toy/alpha")

    def test_duplicate_blocks_use_consistent_weights(self):
        raw = profile("toy/alpha")
        line = raw.splitlines()[1]
        self.assertEqual(next(iter(d.profile_blocks(raw + line + b"\n", "toy/alpha").values())), (1, 2))
        with self.assertRaises(ValueError):
            d.profile_blocks(raw + line.replace(b" 1 1", b" 2 1") + b"\n", "toy/alpha")

    def fixture(self, root):
        (root / "toy.go").write_text("package toy\n")
        census = root / ".github/coverage/ordinary/node-direct-r25.json"
        census.parent.mkdir(parents=True)
        census.write_text("{}\n")
        return {"files": {"toy.go": d.digest((root / "toy.go").read_bytes())},
                "census_sha256": d.digest(census.read_bytes()), "review_sha256": "a" * 64,
                "packages": [{"package": "toy/alpha", "roots": ["TestAlpha"]},
                             {"package": "toy/beta", "roots": ["TestBeta"]}]}

    def test_produce_combines_only_separate_packages(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = self.fixture(root)
            calls = []

            def runner(_, raw_dir, package, roots):
                self.assertTrue(raw_dir.is_dir())
                calls.append((package, roots))
                return d.profile_blocks(profile(package), package)

            output = root / "input"
            d.produce(root, output, manifest, "b" * 40, runner)
            self.assertEqual(calls, [("toy/alpha", ["TestAlpha"]), ("toy/beta", ["TestBeta"])])
            receipt = json.loads((output / "provenance.json").read_text())
            raw = (output / "coverage.out").read_bytes()
            self.assertEqual(len(raw.splitlines()), 3)
            self.assertEqual(receipt["profile_sha256"], d.digest(raw))
            self.assertEqual(receipt["run_mode"], "race")
            self.assertEqual(receipt["test_exit"], 0)

    def test_additional_paired_ordinary_cross_package_roster(self):
        manifest = json.loads((d.HERE / "selectors-r28.json").read_text())
        expected = [{'package': 'integrationTests/chainSimulator/vm/esdtImprovementsSet1', 'roots': ['TestChainSimulator_CheckTokensMetadata_TransferTokens', 'TestChainSimulator_CreateTokensAfterActivation', 'TestChainSimulator_ESDTSetNewURIs', 'TestChainSimulator_ESDTModifyRoyalties']}, {'package': 'integrationTests/chainSimulator/vm/esdtImprovementsSet2', 'roots': ['TestChainSimulator_metaESDT_mergeMetaDataFromMultipleUpdates', 'TestChainSimulator_dynamicNFT_changeMetaDataForOneNFTShouldNotChangeOtherNonces']}, {'package': 'integrationTests/chainSimulator/relayedTx', 'roots': ['TestSupernovaRelayedV3Txs']}, {'package': 'integrationTests/chainSimulator/vm/esdtTokens', 'roots': ['TestChainSimulator_Api_NFTToken', 'TestChainSimulator_Api_TokenType']}, {'package': 'integrationTests/state/stateTrie', 'roots': ['TestAccountsDB_CommitAccountDataShouldWork', 'TestAccountsDB_CommitAnEmptyStateShouldWork', 'TestAccountsDB_CommitTwoOkAccountsShouldWork', 'TestAccountsDB_CommitTwoOkAccountsWithRecreationFromStorageShouldWork', 'TestAccountsDB_ExecBalanceTxExecution', 'TestAccountsDB_GetJournalizedAccountReturnExistingAccntShouldWork', 'TestAccountsDB_PutCodeWithSomeValuesShouldWork', 'TestAccountsDB_SaveAccountStateWithSomeValues_ShouldWork', 'TestTrieDB_RecreateFromStorageShouldWork']}, {'package': 'integrationTests/state/stateTrieClose', 'roots': ['TestPatriciaMerkleTrie_Close', 'TestTrieStorageManager_Close']}, {'package': 'integrationTests/vm/txsFee', 'roots': ['TestESDTMetaDataRecreate', 'TestESDTMetaDataUpdate', 'TestESDTModifyCreator', 'TestESDTModifyRoyalties', 'TestESDTSetNewURIs']}]
        additions = {'integrationTests/chainSimulator/vm/esdtImprovementsSet1': ['TestChainSimulator_NFT_RegisterDynamic', 'TestChainSimulator_MetaESDT_RegisterDynamic'], 'integrationTests/chainSimulator/vm/esdtImprovementsSet2': ['TestChainSimulator_NFTcreatedBeforeSaveToSystemAccountEnabled', 'TestChainSimulator_SFTcreatedBeforeSaveToSystemAccountEnabled', 'TestChainSimulator_MetaESDTCreatedBeforeSaveToSystemAccountEnabled']}
        exact = [{'package': g['package'], 'roots': g['roots'] + additions.get(g['package'], [])} for g in expected]
        self.assertEqual(exact, manifest["cross_package_review"]["groups"])
        self.assertEqual(exact, d.CROSS_PACKAGE_REVIEW["groups"])
        self.assertEqual(30, sum(len(group["roots"]) for group in exact))
        for before, after in zip(expected, exact):
            self.assertEqual(before['package'], after['package'])
            self.assertEqual(before['roots'], after['roots'][:len(before['roots'])])
        self.assertEqual(25, sum(len(group["roots"]) for group in expected))
        for path, digest in {'integrationTests/chainSimulator/relayedTx/relayedTx_test.go': '734b417d9539526cd8abf0943e72929cbedda5a0df84f8748fc40f7d0d324cd9', 'integrationTests/chainSimulator/vm/esdtTokens/esdtTokens_test.go': 'f905e9477b96c795ed32ab9374f2c7a611b0612470762a56ea77a911c7f1e60b', 'integrationTests/state/stateTrie/stateTrie_test.go': 'f5659a01a67514de1991b4ab061bea13148c90e3a54cb3704a5514760bcb511f', 'integrationTests/state/stateTrieClose/stateTrieClose_test.go': 'd1458b3c576bb9e4818682d3da602b36db55038165dc6693c7caf39ca7fa28e1', 'integrationTests/vm/txsFee/esdtMetaDataRecreate_test.go': 'bea15ead53764947a474c5fa9cff92729e848d35592ede83420fffde77d859ca', 'integrationTests/vm/txsFee/esdtMetaDataUpdate_test.go': '92f6a27f2f513e2f7594a3eb38ef2f5fa78e46bc1107e2645d12ee3475c6a7a5', 'integrationTests/vm/txsFee/esdtSetNewURIs_test.go': 'af16c9c25bb5da041db51259efd566656682b8af3169720ea7c0b58ea8746a9b', 'integrationTests/vm/txsFee/esdtModifyRoyalties_test.go': '1237d66943e4bae9381ce2bb37478a13aa7673d156942e321faa274193f4ea3d', 'integrationTests/vm/txsFee/esdtModifyCreator_test.go': '4b489331787b69fcfafc13fa2e7b6cc4447b61d75a50fdf8d84d7d5353a9fca4', 'integrationTests/testInitializer.go': '8c7e9628d8a2f3d811e9c3850f745a10dd35d8b143cf620e9aa7a1f96c90a1ce'}.items():
            self.assertEqual(digest, manifest["files"][path])

    def test_healthy_sync_exact_children(self):
        manifest = json.loads((d.HERE / "selectors-r28.json").read_text())
        manifest.pop("z4_ordinary_successor_review")  # Historical group positions.
        manifest.pop("z4_ordinary_review")
        self.assertEqual(d.HEALTHY_SYNC_REVIEW, manifest["healthy_sync_review"])
        pkg = d.HEALTHY_SYNC_REVIEW["package"]
        row = next(p for p in manifest["packages"] if p["package"] == pkg)
        groups = d.HEALTHY_SYNC_REVIEW["groups"]
        self.assertEqual([(g["roots"], g["subtests"]) for g in groups], d.selection_groups(manifest, row)[-2:])
        for group in groups:
            args = d.selector_args(pkg, group["roots"], Path("unused.cover"), group["subtests"])
            self.assertTrue(args[args.index("-run") + 1].endswith(")$"))
            with self.assertRaises(ValueError):
                d.selector_args(pkg, group["roots"], Path("unused.cover"), group["subtests"] + ["other_case"])
        self.assertEqual('3c51658a74e4de0dabf7add2fe4550331046bcb1dba0c1b6d9a0e0fd15a564a4', manifest["files"]["process/sync/shardblock_test.go"])

    def test_changed_source_prevents_any_execution(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = self.fixture(root)
            (root / "toy.go").write_text("package changed\n")
            with patch.object(d, "run_package") as runner, self.assertRaises(ValueError):
                d.produce(root, root / "input", manifest, "b" * 40, runner)
            runner.assert_not_called()
            self.assertFalse((root / "input").exists())

    def test_failed_package_never_publishes_combined_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = self.fixture(root)

            def runner(_, __, package, ___):
                if package == "toy/beta":
                    raise ValueError("toy failure")
                return d.profile_blocks(profile(package), package)

            output = root / "input"
            with self.assertRaises(ValueError):
                d.produce(root, output, manifest, "b" * 40, runner)
            self.assertFalse((output / "coverage.out").exists())
            self.assertFalse((output / "provenance.json").exists())

    def test_cross_package_profile_is_strict_and_preserves_direct_shape(self):
        first = profile("toy/alpha", "2.3,3.4 1 0")
        second = profile("toy/beta", "4.5,5.6 2 3")
        raw = first + second.split(b"\n", 1)[1]
        cross = d.cross_profile_blocks(raw, ["toy/alpha", "toy/beta"])
        direct = dict(d.profile_blocks(first, "toy/alpha"))
        direct.update(d.profile_blocks(profile("toy/beta", "4.5,5.6 2 0"), "toy/beta"))
        joined = d.join_cross_package_profile(direct, cross)
        self.assertEqual(direct.keys(), joined.keys())
        self.assertEqual(sorted(joined.values()), [(1, 0), (2, 3)])
        self.assertEqual(sorted(direct.values()), [(1, 0), (2, 0)])
        with self.assertRaises(ValueError):
            d.cross_profile_blocks(raw, ["toy/alpha"])
        with self.assertRaises(ValueError):
            d.join_cross_package_profile(direct, d.cross_profile_blocks(
                raw.replace(b" 2 3", b" 3 3"), ["toy/alpha", "toy/beta"]))
        with self.assertRaises(ValueError):
            d.join_cross_package_profile(direct, d.cross_profile_blocks(
                raw.replace(b"4.5,5.6", b"4.5,5.7"), ["toy/alpha", "toy/beta"]))

    def test_cross_produce_receipt_requires_all_exact_groups(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = self.fixture(root)
            group = {"package": "toy/integration", "roots": ["TestIntegrated"]}
            coverage = ["toy/alpha", "toy/beta"]
            review = {"groups": [group], "coverage_packages": coverage}
            manifest["cross_package_review"] = review
            def runner(_, __, package, ___):
                return d.profile_blocks(profile(package, "2.3,3.4 1 0"), package)
            def cross(_, raw_dir, actual_group, actual_coverage, mode):
                self.assertTrue(raw_dir.is_dir())
                self.assertEqual((actual_group, actual_coverage, mode), (group, coverage, "normal"))
                return d.cross_profile_blocks(profile("toy/beta"), coverage)
            with patch.object(d, "CROSS_PACKAGE_REVIEW", review):
                output = root / "input"
                d.produce(root, output, manifest, "b" * 40, runner, mode="normal", cross_runner=cross)
                raw = (output / "coverage.out").read_bytes()
                self.assertEqual(sorted(d.cross_profile_blocks(raw, coverage).values()), [(1, 0), (1, 1)])
                self.assertEqual(json.loads((output / "provenance.json").read_text())["profile_sha256"], d.digest(raw))
                with patch.object(d, "run_cross_package", side_effect=ValueError("integration failure")):
                    bad = root / "bad"
                    with self.assertRaises(ValueError):
                        d.produce(root, bad, manifest, "b" * 40, runner)
                    self.assertFalse((bad / "provenance.json").exists())
                manifest["cross_package_review"] = {**review, "coverage_packages": ["toy/alpha"]}
                with self.assertRaises(ValueError):
                    d.produce(root, root / "bad_roster", manifest, "b" * 40, runner)
                self.assertFalse((root / "bad_roster").exists())

    def test_cross_runner_binds_package_list_and_actual_child_events(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            group = {"package": "toy/integration", "roots": ["TestIntegrated"]}
            coverage = ["toy/alpha", "toy/beta"]
            def fake_run(args, **kwargs):
                expected = d.selector_args(group["package"], group["roots"],
                                          root / "toy_integration.cover", mode="normal")
                expected[3:3] = ["-timeout=30m", "-coverpkg=" + ",".join(d.MODULE + "/" + p for p in coverage)]
                self.assertEqual(args, expected)
                self.assertEqual(kwargs["env"]["GOPROXY"], "off")
                (root / "toy_integration.cover").write_bytes(profile("toy/beta"))
                return d.subprocess.CompletedProcess(args, 0, events(group["package"], group["roots"]), b"")
            with patch.object(d.subprocess, "run", side_effect=fake_run) as runner:
                self.assertEqual(len(d.run_cross_package(root, root, group, coverage, mode="normal")), 1)
                runner.assert_called_once()

    def test_offline_env(self):
        env = d.offline_env()
        self.assertEqual([env[k] for k in ("GOPROXY", "GONOPROXY", "GOSUMDB", "GOVCS")],
                         ["off", "none", "off", "*:off"])
        self.assertIn("-mod=readonly", env["GOFLAGS"])

    def test_run_package_uses_only_mocked_exact_race_command(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            raw = root / "raw"
            raw.mkdir()

            def fake_run(args, **kwargs):
                self.assertEqual(args, d.selector_args("toy/alpha", ["TestAlpha"], raw / "toy_alpha.cover"))
                self.assertEqual(kwargs["cwd"], root)
                self.assertEqual(kwargs["env"]["GOPROXY"], "off")
                (raw / "toy_alpha.cover").write_bytes(profile("toy/alpha"))
                return d.subprocess.CompletedProcess(args, 0, events("toy/alpha", ["TestAlpha"]), b"")

            with patch.object(d.subprocess, "run", side_effect=fake_run) as runner:
                self.assertEqual(len(d.run_package(root, raw, "toy/alpha", ["TestAlpha"])), 1)
            runner.assert_called_once()


if __name__ == "__main__":
    unittest.main()
