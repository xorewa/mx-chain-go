"""Inert contract checks for the separately reviewed nominal parser children."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "ordinary_parser_selection", Path(__file__).resolve().parents[1] /
    "coverage/ordinary/node-direct-race/diagnostic.py")
d = importlib.util.module_from_spec(spec)
spec.loader.exec_module(d)


def parser_events(children):
    pkg = d.MODULE + "/common"
    root = d.PARSER_ROOT
    events = [{"Action": "run", "Package": pkg, "Test": root}]
    for child in children:
        events.extend({"Action": action, "Package": pkg, "Test": root + "/" + child}
                      for action in ("run", "pass"))
    events.extend([{"Action": "pass", "Package": pkg, "Test": root},
                   {"Action": "pass", "Package": pkg}])
    return b"\n".join(json.dumps(row).encode() for row in events)


class ParserSelectionTests(unittest.TestCase):
    def test_exact_anchored_selection(self):
        args = d.selector_args("common", [d.PARSER_ROOT], Path("fixture.cover"), d.PARSER_SUBTESTS)
        self.assertEqual(args[args.index("-run") + 1],
                         "^(TestExtractTokenIDAndNonceFromTokenStorageKey)$/"
                         "^(non_fungible,_should_work|regular_esdt,_should_work)$")
        for package, children in (("common", None), ("common", []),
                                  ("common", ["toy"]), ("toy", d.PARSER_SUBTESTS)):
            with self.subTest(package=package, children=children), self.assertRaises(ValueError):
                d.selector_args(package, [d.PARSER_ROOT], Path("fixture.cover"), children)

    def test_exact_child_run_pass_identity(self):
        d.verify_events(parser_events(d.PARSER_SUBTESTS), "common", [d.PARSER_ROOT], d.PARSER_SUBTESTS)
        for children in (d.PARSER_SUBTESTS[:1], d.PARSER_SUBTESTS + ["toy"]):
            with self.subTest(children=children), self.assertRaises(ValueError):
                d.verify_events(parser_events(children), "common", [d.PARSER_ROOT], d.PARSER_SUBTESTS)

    def test_producer_passes_only_exact_children_to_mocked_runner(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            raw = root / "raw"
            raw.mkdir()
            profile = raw / "common.cover"

            def run(args, **kwargs):
                self.assertEqual(args, d.selector_args("common", [d.PARSER_ROOT], profile, d.PARSER_SUBTESTS))
                self.assertEqual(kwargs["env"]["GOPROXY"], "off")
                profile.write_text("mode: atomic\n" + d.MODULE + "/common/sample.go:1.1,2.1 1 1\n")
                return d.subprocess.CompletedProcess(args, 0, parser_events(d.PARSER_SUBTESTS), b"")

            with patch.object(d.subprocess, "run", side_effect=run) as runner:
                blocks = d.run_package(root, raw, "common", [d.PARSER_ROOT], d.PARSER_SUBTESTS)
                self.assertEqual(len(blocks), 1)
                runner.assert_called_once()


    def test_manifest_and_producer_route_exact_selection(self):
        manifest = json.loads((d.HERE / "selectors-r28.json").read_bytes())
        original = [p for p in manifest["packages"] if p["package"] not in d.NOMINAL_AREA_REVIEWS and p["package"] not in ({"process/guardian", "common", "dblookupext", "state/accounts"} | {"state", "process/economics", "node/external/transactionAPI", "outport/process/transactionsfee"})]
        self.assertEqual(5, len(original))
        self.assertEqual(12, sum(len(p["roots"]) for p in original))
        with tempfile.TemporaryDirectory() as tmp:
            checkout = Path(tmp)
            output = checkout / "combined"
            source = checkout / "sample.go"
            source.write_text("package sample\n")
            census = checkout / ".github/coverage/ordinary/node-direct-r25.json"
            census.parent.mkdir(parents=True)
            census.write_text("{}\n")
            manifest["files"] = {"sample.go": d.digest(source.read_bytes())}
            manifest["census_sha256"] = d.digest(census.read_bytes())
            calls = []

            def runner(_root, _raw, package, roots, subtests=None):
                calls.append((package, roots, subtests))
                return {d.MODULE + "/" + package + "/sample.go:1.1,2.1": (1, 1)}

            d.produce(checkout, output, manifest, "f" * 40, runner,
                      cross_runner=lambda _root, _raw, _group, _packages, mode:
                      {d.MODULE + "/api/groups/sample.go:1.1,2.1": (1, 1)})
            # Assert the exact complete new groups before independently retaining the
            # previous parser/route checks over the unchanged historical calls.
            successor = [(name, roots, None) for name, roots in d.Z4_ORDINARY_SUCCESSOR_REVIEW["roots"].items()]
            self.assertEqual(7, len(successor))
            self.assertEqual(58, len(calls))
            self.assertCountEqual(successor, [call for call in calls if call in successor])
            calls = [call for call in calls if call not in successor]
            extra = [(name, roots, None) for name, roots in d.Z4_ORDINARY_REVIEW["roots"].items()]
            self.assertEqual(51, len(calls))
            self.assertCountEqual(extra, [call for call in calls if call in extra])
            calls = [call for call in calls if call not in extra]
            self.assertEqual(38, len(calls))
            self.assertEqual(36, len([c for c in calls if not (c[0] == "process/sync" and c[-1] is not None)]))
            self.assertEqual(35, len({c[0] for c in calls}))
            # The three newly reviewed packages each add precisely one route.
            self.assertEqual([
                ("process/smartContract/builtInFunctions", ["TestQualSP218OrdinaryFactoryMetadata", "TestCreateBuiltInFunctionContainer"], None),
                ("process/smartContract/processProxy", ['TestQualSP218OrdinaryProcessorConstruction', 'TestNewSmartContractProcessorProxy', 'TestQualSP218Z4OrdinaryProxyCheckerResult', 'TestQualSP218Z4OrdinaryTestProxyConstruction', 'TestQualSP218Z4OrdinaryTestProxyDelegation', 'TestQualSP218Z4OrdinaryTestProxyReadback', 'TestSCProcessorProxy_DeploySmartContract', 'TestSCProcessorProxy_ExecuteBuiltInFunction', 'TestSCProcessorProxy_ExecuteSmartContractTransaction', 'TestSCProcessorProxy_IsPayable', 'TestSCProcessorProxy_ParallelRunOnExportedMethods', 'TestSCProcessorProxy_ProcessIfError', 'TestSCProcessorProxy_ProcessSmartContractResult'], None),
                ("process/smartContract/scrCommon", ['TestQualSP218OrdinaryVMLookup', 'TestQualSP218Z4OrdinaryCheckerCollectionMetadata', 'TestQualSP218Z4OrdinaryEmptyCheckerCollection', 'Test_parseVMTypeFromContractAddress', 'Test_parseVMTypeFromContractAddress_WhenAddressTooShort'], None),
            ], [call for call in calls if call[0] in {
                "process/smartContract/builtInFunctions", "process/smartContract/processProxy", "process/smartContract/scrCommon"
            }])
            self.assertEqual(35, len([call for call in calls if call[0] not in {
                "process/smartContract/builtInFunctions", "process/smartContract/processProxy", "process/smartContract/scrCommon"
            }]))
            self.assertEqual(9, len({c[0] for c in calls if c[0] not in d.NOMINAL_AREA_REVIEWS and c[0] not in {"state", "process/economics", "node/external/transactionAPI", "outport/process/transactionsfee"}}))
            self.assertEqual(7, len({c[0] for c in calls if c[0] not in d.NOMINAL_AREA_REVIEWS and c[0] not in ({"dblookupext", "state/accounts"} | {"state", "process/economics", "node/external/transactionAPI", "outport/process/transactionsfee"})}))
            guardian = next(p for p in manifest["packages"] if p["package"] == "process/guardian")
            self.assertEqual(17, len(guardian["roots"]))
            self.assertEqual([("process/guardian", guardian["roots"], None)], [c for c in calls if c[0] == "process/guardian"])
            common = next(p for p in manifest["packages"] if p["package"] == "common")
            self.assertEqual(common["subtests"], d.PARSER_SUBTESTS)
            self.assertEqual(common["ordinary_error_parser_child"],
                             "malformed_keys,_should_be_treated_correctly")
            self.assertEqual([("common", [d.PARSER_ROOT], d.PARSER_SUBTESTS +
                               ["malformed_keys,_should_be_treated_correctly"])],
                             [call for call in calls if call[0] == "common" and call[2] is not None])
            display = common["display_roots"]
            self.assertEqual([("common", display + ["TestQualSP219OrdinaryPrettyNonfiniteDTO"] + common["ordinary_config_report_roots"], None)],
                             [call for call in calls if call[0] == "common" and call[2] is None])
            self.assertTrue(all(call[2] is None for call in calls if call[0] not in {"common", "process/sync"}))
            self.assertEqual([("process/sync", g["roots"], g["subtests"]) for g in d.HEALTHY_SYNC_REVIEW["groups"]],
                             [c for c in calls if c[0] == "process/sync" and c[2] is not None])
            receipt = json.loads((output / "provenance.json").read_text())
            self.assertEqual(d.SELECTORS, receipt["selector_manifest_sha256"])
            self.assertEqual(d.digest((output / "coverage.out").read_bytes()), receipt["profile_sha256"])


if __name__ == "__main__":
    unittest.main()
