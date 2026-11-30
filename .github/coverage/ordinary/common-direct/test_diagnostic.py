import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import diagnostic as d


class DiagnosticTests(unittest.TestCase):
    def test_selector_modes_are_exact(self):
        for mode in ("normal", "race"):
            argv = d.test_args(mode, Path("toy.cover"))
            self.assertEqual(argv[-3:], ["-run", d.SELECTOR, d.PACKAGE])
            self.assertEqual("-race" in argv, mode == "race")
            self.assertIn("-covermode=atomic", argv)
        self.assertEqual(d.offline_env()["GOPROXY"], "off")
        self.assertEqual(d.offline_env()["GOWORK"], "off")

    def test_metadata_display_child_extension_is_exact_and_keeps_prior_child(self):
        group = next(x for x in d.SUPPLEMENTAL_GROUPS if x["label"] == "metadata-display")
        self.assertEqual(group["selector"],
                         "^TestParseBlockingOperationESDT$/^(ESDTMetadataUpdate|ESDTModifyCreator)$")
        self.assertEqual(group["names"], ["TestParseBlockingOperationESDT",
                         "TestParseBlockingOperationESDT/ESDTMetadataUpdate",
                         "TestParseBlockingOperationESDT/ESDTModifyCreator"])
        census = json.loads((d.HERE / "census.json").read_bytes())
        review = census["supplemental_review"]
        self.assertEqual(review["groups"], d.SUPPLEMENTAL_GROUPS)
        self.assertEqual(review["metadata_display_extension"]["previous_selection"]["names"],
                         group["names"][:-1])
        self.assertEqual(sum(block["statements"] for fn in census["functions"][:14]
                             for block in fn["blocks"]), 93)
        for mode in ("normal", "race"):
            argv = d.test_args(mode, Path("toy.cover"), group["selector"])
            self.assertEqual(argv[-3:], ["-run", group["selector"], d.PACKAGE])

    def test_benign_error_extension_preserves_pinned_scope_and_prior_selections(self):
        census = json.loads((d.HERE / "census.json").read_bytes())
        extension = census["supplemental_review"]["benign_error_extension"]
        for old, new in zip(extension["previous_groups"], d.SUPPLEMENTAL_GROUPS):
            self.assertEqual(old["label"], new["label"])
            self.assertEqual(old["names"], new["names"][:len(old["names"])])
        for review in d.package_reviews():
            old = extension["previous_package_selections"].get(review["label"])
            if old:
                self.assertEqual(old["names"], review["names"][:len(old["names"])])
        self.assertEqual(93, sum(b["statements"] for f in census["functions"][:14] for b in f["blocks"]))

    def test_exact_event_roster(self):
        events = [{"Action": action, "Test": root, "Package": d.PACKAGE}
                  for root in d.ROOTS for action in ("run", "pass")]
        events.append({"Action": "pass", "Package": d.PACKAGE})
        def encode(rows):
            return b"\n".join(json.dumps(row).encode() for row in rows)
        d.verify_events(encode(events))
        with self.assertRaises(ValueError):
            d.verify_events(encode(events[:-1]))

    def test_missing_module_is_unavailable_not_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            with patch.object(d, "verify_module", side_effect=ValueError("missing module")):
                self.assertEqual(d.diagnostic(out, out), 1)
            result = json.loads((out / "result.json").read_text())
            for mode in ("normal", "race"):
                self.assertEqual(result[mode]["status"], "unavailable")
                self.assertIsNone(result[mode]["statements"])

    def test_missing_reporter_does_not_run_tests(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            with patch.object(d, "verify_module", return_value=out), \
                 patch.object(d, "run_phase", side_effect=ValueError("missing helper")) as run:
                self.assertEqual(d.diagnostic(out, out), 1)
                self.assertEqual(run.call_count, 1)
                self.assertEqual(run.call_args.args[2], "reporter-build")
            result = json.loads((out / "result.json").read_text())
            self.assertTrue(all(result[m]["statements"] is None for m in ("normal", "race")))

    def test_separate_profile_reports_with_toy_events(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            seen = []
            module = out / "module"
            (module / "builtInFunctions").mkdir(parents=True)
            (out / "go.mod").write_text(f"replace {d.ORIGINAL} => {d.REPLACEMENT} {d.VERSION}\n")
            (out / "go.sum").write_text("fixture checksum\n")
            def fake_run(root, out, label, argv):
                if label == "reporter-build":
                    return b""
                mode = label.split("-", 1)[0]
                profile = out / f"{mode}.cover"
                if label.endswith("-test"):
                    selector = argv[-2]
                    group = next((g for g in d.SUPPLEMENTAL_GROUPS + d.package_reviews() if g["selector"] == selector), None)
                    package = argv[-1]
                    filename = "utils.go" if package == d.PACKAGE else group["profile_files"][0]
                    names = d.ROOTS if group is None else group["names"]
                    self.assertEqual(selector, d.SELECTOR if group is None else group["selector"])
                    selected_path = Path(next(a.split("=", 1)[1] for a in argv if a.startswith("-coverprofile=")))
                    selected_path.write_text("mode: atomic\n" + package + "/" + filename + ":1.1,2.1 1 1\n")
                    self.assertEqual("-race" in argv, mode == "race")
                    seen.append((mode, selector))
                    events = [{"Action": action, "Test": name, "Package": package}
                              for name in names for action in ("run", "pass")]
                    events.append({"Action": "pass", "Package": package})
                    return b"\n".join(json.dumps(row).encode() for row in events)
                return json.dumps({"profile_sha256": d.sha(profile.read_bytes()),
                                   "profile_mode": "atomic", "expected_statements": d.EXPECTED_STATEMENTS,
                                   "aggregate_statements": None}).encode()
            with patch.object(d, "verify_module", return_value=module), \
                 patch.object(d, "run_phase", side_effect=fake_run):
                self.assertEqual(d.diagnostic(out, out), 1)
            result = json.loads((out / "result.json").read_text())
            for mode in ("normal", "race"):
                self.assertEqual(result[mode]["status"], "partial")
                self.assertIsNone(result[mode]["statements"])
                self.assertTrue((out / f"{mode}.manifest.json").is_file())
            self.assertEqual([(m, selector) for m in ("normal", "race")
                              for selector in [d.SELECTOR] + [g["selector"] for g in d.SUPPLEMENTAL_GROUPS + d.package_reviews()]], seen)

    @staticmethod
    def combined_fixture():
        return "mode: atomic\n" + d.PACKAGE + "/utils.go:1.1,2.1 1 1\n" + "".join(
            r["package"] + "/" + r["profile_files"][0] + ":1.1,2.1 1 0\n"
            for r in d.package_reviews())

    def portable_fixture(self, out, mode, profile):
        census = json.loads((d.HERE / "census.json").read_text())
        raw = profile.encode()
        (out / f"{mode}.cover").write_bytes(raw)
        manifest = d.census_manifest(census, out / f"{mode}.cover")
        d.write_json(out / f"{mode}.manifest.json", manifest)
        functions = []
        for spec in census["functions"]:
            expected = sum(b["statements"] for b in spec["blocks"])
            functions.append({**spec, "status": "measured", "expected_statements": expected,
                              "observed_statements": {"covered": expected - 1, "total": expected},
                              "statements": {"covered": expected - 1, "total": expected},
                              "missing_blocks": [], "unwanted": "/toy/private/local"})
        aggregate = {"covered": d.EXPECTED_STATEMENTS - 5, "total": d.EXPECTED_STATEMENTS}
        d.write_json(out / f"{mode}.report.json", {
            "profile_sha256": d.sha(raw), "profile_mode": "atomic", "expected_statements": d.EXPECTED_STATEMENTS,
            "profile_status": "present",
            "manifest_sha256": d.sha((out / f"{mode}.manifest.json").read_bytes()),
            "aggregate_statements": aggregate, "observed_statements": aggregate,
            "functions": functions, "extra": "/toy/private/local",
        })
        d.write_json(out / f"{mode}-test.execution.json", {
            "exit": 0, "argv": ["/toy/private/local"], "stderr_sha256": "ignored",
        })
        for group in d.SUPPLEMENTAL_GROUPS + d.package_reviews():
            d.write_json(out / f"{mode}-{group['label']}-test.execution.json", {"exit": 0})
        return {"status": "measured", "statements": aggregate, "profile_sha256": d.sha(raw)}

    def test_portable_artifact_roster_and_counts(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            profile = self.combined_fixture()
            result = {m: self.portable_fixture(out, m, profile) for m in ("normal", "race")}
            (out / "ordinary-reporter").write_bytes(b"binary with /toy/private/local")
            (out / "module-download.stdout").write_text("/toy/private/local")
            self.assertTrue(d.publish_portable(out, result))
            portable = out / "portable"
            self.assertEqual({p.name for p in portable.iterdir()}, {
                "summary.json", "normal.cover", "race.cover", "normal.report.json",
                "race.report.json", "normal.manifest.json", "race.manifest.json",
            })
            for p in portable.iterdir():
                self.assertNotIn(b"/toy/private/local", p.read_bytes())
            self.assertEqual((portable / "normal.cover").read_bytes(), profile.encode())
            self.assertEqual((portable / "race.cover").read_bytes(), profile.encode())
            summary = json.loads((portable / "summary.json").read_text())
            for m in ("normal", "race"):
                self.assertEqual(summary[m]["statements"], result[m]["statements"])
                self.assertEqual(summary[m]["test_exit"], 0)
            self.assertTrue((out / "ordinary-reporter").is_file())
            self.assertTrue((out / "module-download.stdout").is_file())

    def test_nonportable_profile_and_raw_error_not_exported(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            profile = "mode: atomic\n/toy/private/local.go:1.1,2.1 1 1\n"
            normal = self.portable_fixture(out, "normal", profile)
            race = {"status": "unavailable", "statements": None, "reason": "/toy/private/local"}
            self.assertFalse(d.publish_portable(out, {"normal": normal, "race": race}))
            self.assertEqual({p.name for p in (out / "portable").iterdir()}, {"summary.json"})
            raw = (out / "portable" / "summary.json").read_bytes()
            self.assertNotIn(b"/toy/private/local", raw)
            self.assertEqual(json.loads(raw)["normal"]["status"], "unavailable")
            self.assertEqual(json.loads(raw)["normal"]["test_exit"], 0)
            self.assertIsNone(json.loads(raw)["normal"]["statements"])

    def test_selected_group_union_preserves_observed_zero_and_exact_shape(self):
        row1 = d.PACKAGE + "/utils.go:1.1,2.1"
        row2 = d.PACKAGE + "/parser.go:3.1,4.1"
        first = f"mode: atomic\n{row1} 2 0\n{row2} 3 0\n".encode()
        second = f"mode: atomic\n{row1} 2 1\n{row2} 3 0\n".encode()
        joined = d.joined_profiles([first, second])
        self.assertIn(f"{row1} 2 1".encode(), joined)
        self.assertIn(f"{row2} 3 0".encode(), joined)
        self.assertEqual(3, len(joined.splitlines()))

    def test_exact_supplemental_group_receipt_retained(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            raw = self.combined_fixture()
            normal = self.portable_fixture(out, "normal", raw)
            race = self.portable_fixture(out, "race", raw)
            self.assertTrue(d.publish_portable(out, {"normal": normal, "race": race}))
            summary = json.loads((out / "portable/summary.json").read_text())
            self.assertEqual(d.SUPPLEMENTAL_GROUPS, summary["selected_groups"])
            for mode in ("normal", "race"):
                self.assertEqual({g["label"]: 0 for g in d.SUPPLEMENTAL_GROUPS},
                                 summary[mode]["group_test_exits"])

    def test_partial_supplemental_receipt_keeps_other_mode_independent(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            raw = self.combined_fixture()
            normal = self.portable_fixture(out, "normal", raw)
            race = self.portable_fixture(out, "race", raw)
            (out / f"normal-{d.SUPPLEMENTAL_GROUPS[0]['label']}-test.execution.json").unlink()
            self.assertFalse(d.publish_portable(out, {"normal": normal, "race": race}))
            portable = out / "portable"
            summary = json.loads((portable / "summary.json").read_text())
            self.assertIsNone(summary["normal"]["statements"])
            self.assertFalse((portable / "normal.cover").exists())
            self.assertEqual(race["statements"], summary["race"]["statements"])
            self.assertTrue((portable / "race.cover").exists())

    def test_distinct_package_selection_and_combined_profile(self):
        reviews = d.package_reviews()
        profiles = {d.PACKAGE: ("mode: atomic\n" + d.PACKAGE + "/utils.go:1.1,2.1 1 1\n").encode()}
        for review in reviews:
            package = review["package"]
            argv = d.test_args("race", Path("toy.cover"), review["selector"], package)
            self.assertEqual(argv[-3:], ["-run", review["selector"], package])
            profiles[package] = ("mode: atomic\n" + package + "/" + review["profile_files"][0]
                                 + ":1.1,2.1 1 0\n").encode()
        combined = d.combined_package_profiles(profiles)
        self.assertEqual(len(combined.splitlines()), 6)
        self.assertEqual(sum(line.endswith(b" 0") for line in combined.splitlines()), 4)

    def test_distinct_package_receipt_per_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            result = {m: self.portable_fixture(out, m, self.combined_fixture()) for m in ("normal", "race")}
            review = d.package_reviews()[0]
            (out / f"normal-{review['label']}-test.execution.json").unlink()
            self.assertFalse(d.publish_portable(out, result))
            summary = json.loads((out / "portable/summary.json").read_text())
            self.assertEqual(summary["selected_packages"], d.selected_packages(d.package_reviews()))
            self.assertIsNone(summary["normal"]["package_test_exits"][review["label"]])
            self.assertIsNone(summary["normal"]["statements"])
            self.assertEqual(summary["race"]["statements"], result["race"]["statements"])

    def test_full_detached_migration_holder_scope(self):
        census = json.loads((d.HERE / "census.json").read_bytes())
        self.assertEqual(91, sum(b["statements"] for f in census["functions"][:12] for b in f["blocks"]))
        new = census["functions"][12:14]
        self.assertEqual(["NewDataTrieMigrator", "IsInterfaceNil"], [f["name"] for f in new])
        self.assertEqual([1, 1], [sum(b["statements"] for b in f["blocks"]) for f in new])
        review = d.package_reviews()[-1]
        self.assertEqual("^TestNewDataTrieMigrator$", review["selector"])
        self.assertEqual(["TestNewDataTrieMigrator"], review["names"])
        self.assertTrue(all(f["source_sha256"] == review["source_hashes"][f["source"]] for f in new))

    def test_full_inherited_unchanged_esdt_provider_scope(self):
        census = json.loads((d.HERE / "census.json").read_text())
        review = census["native_esdt_review"]
        functions = census["functions"][14:193]
        self.assertEqual((126, 1482), (len(functions[:126]), sum(b["statements"] for f in functions[:126] for b in f["blocks"])))
        self.assertEqual((53, 446), (len(functions[126:]), sum(b["statements"] for f in functions[126:] for b in f["blocks"])))
        self.assertEqual(16, len(review["source_files"]))
        self.assertEqual(set(review["source_files"]), {Path(f["source"]).name for f in functions[:126]})
        self.assertEqual(set(review["unchanged_declarations_in_eight_changed_files"]["files"]), {f["source"] for f in functions[126:]})
        selected = next(r for r in d.package_reviews() if r["package"].endswith("/builtInFunctions"))
        self.assertEqual(review["previous_package_selection"]["names"], selected["names"][:1])
        self.assertEqual(427, len(selected["names"][:427]))
        self.assertEqual(['TestNewBuiltInFunctionContainer_ShouldWork', 'TestBuiltInFunctionContainer_AddAlreadyExistingShouldErr', 'TestBuiltInFunctionContainer_AddNilShouldErr', 'TestBuiltInFunctionContainer_AddShouldWork', 'TestBuiltInFunctionContainer_GetNotFoundShouldErr', 'TestBuiltInFunctionContainer_GetShouldWork', 'TestBuiltInFunctionContainer_ReplaceNilValueShouldErrAndNotModify', 'TestBuiltInFunctionContainer_ReplaceShouldWork', 'TestBuiltInFunctionContainer_RemoveShouldWork', 'TestBuiltInFunctionContainer_LenShouldWork', 'TestBuiltInFuncCreator_IsInterfaceNil', 'TestCreateBuiltInContainer_GasScheduleChange', 'TestCreateBuiltInContainer_Create', 'TestCreateBuiltInFunctionContainer_Errors', 'TestNewPayableCheckFunc'], selected["names"][427:])
        self.assertEqual(235, len([name for name in selected["names"][:427] if "/" not in name]))
        self.assertTrue(all(name.startswith("TestQualSP218OrdinaryNative") for name in selected["names"][418:427]))
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            module = directory / "module"
            (module / "builtInFunctions").mkdir(parents=True)
            (module / "builtInFunctions" / "source.go").write_text("package builtInFunctions")
            (directory / "go.mod").write_text(f"replace {d.ORIGINAL} => {d.REPLACEMENT} {d.VERSION}\n")
            (directory / "go.sum").write_text("fixture checksum\n")
            argv = d.selected_test_args("normal", directory / "toy.cover", selected, module, directory, directory)
            self.assertTrue(argv[2].startswith("-modfile="))
            modfile = Path(argv[2].split("=", 1)[1])
            self.assertEqual((directory / "go.sum").read_bytes(), modfile.with_suffix(".sum").read_bytes())
            staged = directory / "normal-verified-common"
            self.assertEqual((d.HERE / selected["overlay"]["path"]).read_bytes(),
                             (staged / selected["overlay"]["virtual"]).read_bytes())
            self.assertFalse((module / selected["overlay"]["virtual"]).exists())
            self.assertEqual((module / "builtInFunctions/source.go").read_bytes(),
                             (staged / "builtInFunctions/source.go").read_bytes())
            bad = dict(selected, overlay=dict(selected["overlay"], sha256="0" * 64))
            with self.assertRaises(ValueError):
                d.selected_test_args("normal", directory / "toy.cover", bad, module, directory, directory)
        self.assertTrue(all(f["source_sha256"] == selected["source_hashes"][f["source"]] for f in functions))
        self.assertEqual(2021, sum(b["statements"] for f in census["functions"][:193] for b in f["blocks"]))
        extra=census["functions"][193:]
        self.assertEqual((21, 388), (len(extra),sum(b["statements"] for f in extra for b in f["blocks"])))
        self.assertEqual([('builtInFunctions/container.go', 'Add', 8), ('builtInFunctions/container.go', 'Get', 7), ('builtInFunctions/container.go', 'IsInterfaceNil', 1), ('builtInFunctions/container.go', 'Keys', 7), ('builtInFunctions/container.go', 'Len', 1), ('builtInFunctions/container.go', 'NewBuiltInFunctionContainer', 1), ('builtInFunctions/container.go', 'Remove', 1), ('builtInFunctions/container.go', 'Replace', 6), ('builtInFunctions/creator.go', 'BuiltInFunctionContainer', 1), ('builtInFunctions/creator.go', 'CreateBuiltInFunctionContainer', 268), ('builtInFunctions/creator.go', 'ESDTGlobalSettingsHandler', 1), ('builtInFunctions/creator.go', 'GasScheduleChange', 9), ('builtInFunctions/creator.go', 'IsInterfaceNil', 1), ('builtInFunctions/creator.go', 'NFTStorageHandler', 1), ('builtInFunctions/creator.go', 'NewBuiltInFunctionsCreator', 23), ('builtInFunctions/creator.go', 'SetBlockchainHook', 14), ('builtInFunctions/creator.go', 'SetPayableHandler', 15), ('builtInFunctions/creator.go', 'createBaseAccountGuarderArgs', 1), ('builtInFunctions/creator.go', 'createGasConfig', 16), ('builtInFunctions/creator.go', 'createGuardAccountArgs', 1), ('builtInFunctions/payable.go', 'NewPayableCheckFunc', 5)], sorted((f["source"],f["name"],sum(b["statements"] for b in f["blocks"])) for f in extra))
        self.assertEqual(2409,d.EXPECTED_STATEMENTS)

    def test_static_census_bound_to_profile_digest(self):
        census = json.loads((d.HERE / "census.json").read_text())
        self.assertEqual(d.sha((d.HERE / "census.json").read_bytes()), d.CENSUS_HASH)
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "toy.cover"
            p.write_text("mode: atomic\n")
            manifest = d.census_manifest(census, p)
            self.assertEqual(manifest["profile_sha256"], d.sha(p.read_bytes()))
            self.assertEqual([f["name"] for f in manifest["functions"]],
                             list(d.FUNCTIONS))
            p.write_text("mode: count\n")
            with self.assertRaises(ValueError):
                d.census_manifest(census, p)


if __name__ == "__main__":
    unittest.main()
