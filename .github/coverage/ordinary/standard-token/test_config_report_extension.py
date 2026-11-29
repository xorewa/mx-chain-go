"""Exact ordinary configuration/representation producer and reader agreement."""
import copy
import json
import tempfile
from pathlib import Path
import unittest

import attribution as a
from test_esdt_selector_provenance import d, ORDINARY


class ConfigReportExtensionTests(unittest.TestCase):
    def test_full_new_statement_weights_and_exact_roots(self):
        manifest = json.loads((ORDINARY / "node-direct-race/selectors-r28.json").read_bytes())
        functions = json.loads((ORDINARY / "node-direct-r25.json").read_bytes())["functions"]
        expected = {"LoadEconomicsConfig": 5, "LoadPreferencesConfig": 5,
                    "LoadExternalConfig": 5, "LoadRatingsConfig": 5, "LoadGasScheduleConfig": 10,
                    "ConvertTimeStampSecToMs": 1, "ConvertTimeStampMsToSec": 1,
                    "GetHeaderTimestamps": 4, "PrepareTimestampBasedOnHeaderData": 9,
                    "computeTimestampsForRound": 5, "NewAlteredAccountsProvider": 4,
                    "checkArgAlteredAccountsProvider": 9, "newTokensProcessor": 1}
        self.assertEqual(expected, {f["name"]: sum(b["statements"] for b in f["blocks"])
                                    for f in functions[421:434]})
        self.assertEqual((434, 5167), (len(functions[:434]), sum(
            b["statements"] for f in functions[:434] for b in f["blocks"])))
        self.assertEqual(d.CONFIG_REPORT_REVIEW, a.CONFIG_REPORT_REVIEW)
        self.assertEqual(d.CONFIG_REPORT_REVIEW, manifest["ordinary_config_report_review"])
        prior_roots = {'common': ['TestLoadEconomicsConfig',
                    'TestLoadPreferencesConfig',
                    'TestLoadExternalConfig',
                    'TestLoadRatingsConfig',
                    'TestLoadGasScheduleConfig',
                    'TestGetHeaderTimestamps',
                    'TestQualSP218Z2OrdinaryCalendarUnits',
                    'TestComputeRoundsPerDay',
                    'TestQualSP281COrdinaryCalendarRounding',
                    'TestCheckRoundDuration',
                    'TestQualSP219OrdinarySystemAmountRepresentation',
                    'TestQualSP218Z2OrdinarySystemConfigurationMissingFile',
                    'TestLoadApiConfig'],
         'dblookupext': ['TestQualSP218Z2OrdinaryHistoryReportIncompleteRead',
                         'TestNewHistoryRepository',
                         'TestHistoryRepository_IsEnabled',
                         'TestHistoryRepository_IsInterfaceNil',
                         'TestQualSP218Z2OrdinaryHistoryReportConstructor',
                         'TestQualSP218OrdinaryWireFieldShortReads',
                         'TestQualSP218Z2HistoryGeneratedScalarDisplay'],
         'dblookupext/esdtSupply': ['TestQualSP218Z2OrdinarySupplyReportIncompleteRead',
                                    'TestMakePropertiesNotNil',
                                    'TestNewSuppliesProcessor',
                                    'TestQualSP218Z2OrdinarySupplyReportDefaults',
                                    'TestQualSP218OrdinaryWireFieldShortReads',
                                    'TestQualSP218Z2SupplyGeneratedScalarDisplay',
                                    'TestGetLogsBasedOnBody',
                                    'TestGetLogsWrongBodyType',
                                    'TestNonceProcessor_saveNonceInStorage',
                                    'TestNonceProcessor_shouldProcessLogs_currentNonceHigherThanProcessed',
                                    'TestNonceProcessor_shouldProcessLogs_currentNonceLowerThanProcessed',
                                    'TestNonceProcessor_shouldProcessLogs_nothingInStorageShouldProcess',
                                    'TestNonceProcessor_shouldProcessLogs_revertNothingInStorage',
                                    'TestProcessLogsSaveSupply',
                                    'TestProcessLogsSaveSupplyNothingInStorage',
                                    'TestProcessLogsSaveSupplyShouldUpdateSupplyMintedAndBurned',
                                    'TestProcessLogs_RevertChangesHeaderV3',
                                    'TestProcessLogs_RevertChangesShouldWorkForRevertingBurning',
                                    'TestProcessLogs_RevertChangesShouldWorkForRevertingMinting',
                                    'TestSupplyESDT_GetSupply',
                                    'TestTestProcessLogsSaveSupplyExistsInStorage',
                                    'TestQualSP218OrdinaryReportingIO'],
         'node/external/transactionAPI': ['TestNode_ComputeTimestampForRound',
                                          'TestQualSP218Z2OrdinaryReceiptDecoderError'],
         'outport/process/alteredaccounts': ['TestNewAlteredAccountsProvider',
                                             'TestQualSP218Z2OrdinaryAlteredAccountBalanceDisplay'],
         'outport/process/transactionsfee': ['TestNewTransactionFeeProcessor',
                                             'TestQualSP218Z2OrdinaryFeeReportMissingDisplayDependency'],
         'process/factory/metachain': ['TestNewVMContainerFactory_NilValidatorAccountsDB',
                                       'TestNewVMContainerFactory_NilUserAccountsDB',
                                       'TestNewVMContainerFactory_NilChanceComputer',
                                       'TestNewVMContainerFactory_NilBlockChainHookFails',
                                       'TestNewVMContainerFactory_NilEnableEpochsHandler'],
         'process/smartContract/builtInFunctions': ['TestCreateBuiltInFunctionContainer'],
         'process/sync/trieIterators': ['TestNewTrieAccountsIterator',
                                        'TestTokensSuppliesProcessor_HandleTrieAccountIteration',
                                        'TestTokensSuppliesProcessor_SaveSupplies',
                                        'TestTrieAccountsIterator_Process'],
         'state': ['TestQualSP218Z2OrdinaryCodeRecordIncompleteRead',
                   'TestQualSP218OrdinaryWireFieldShortReads',
                   'TestQualSP218Z2CodeGeneratedScalarDisplay'],
         'state/accounts': ['TestQualSP218Z2OrdinaryUserReportIncompleteRead',
                            'TestQualSP218OrdinaryWireFieldShortReads',
                            'TestQualSP218Z2UserGeneratedScalarDisplay'],
         'state/trackableDataTrie': ['TestQualSP218Z2OrdinaryTrieHolderMissingCollector'],
         'vm/factory': ['TestNewSystemSCFactory_NilSystemEI'],
         'vm/systemSmartContracts': ['TestQualSP218Z2OrdinaryESDTReportIncompleteRead',
                                     'TestQualSP218OrdinaryWireFieldShortReads',
                                     'TestQualSP218Z2ESDTGeneratedScalarDisplay']}
        self.assertEqual(69, sum(map(len, prior_roots.values())))
        for pkg, prior in prior_roots.items():
            self.assertEqual(prior, d.CONFIG_REPORT_REVIEW[pkg]["roots"][:len(prior)])
        self.assertEqual(198, sum(len(v["roots"]) for v in d.CONFIG_REPORT_REVIEW.values()))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fixture = root / "sample.go"
            fixture.write_text("package sample\n")
            manifest["files"] = {"sample.go": d.digest(fixture.read_bytes())}
            roots, valid = a.selector_lock(root, manifest)
            self.assertTrue(valid)
            for pkg, extension in d.CONFIG_REPORT_REVIEW.items():
                row = next(p for p in manifest["packages"] if p["package"] == pkg)
                added = extension["roots"]
                self.assertEqual(added, row["ordinary_config_report_roots"])
                self.assertEqual(added, d.selection_groups(manifest, row)[-1][0][-len(added):])
                self.assertEqual(added, roots[a.report.NODE + "/" + pkg][-len(added):])
                changed = copy.deepcopy(manifest)
                bad = next(p for p in changed["packages"] if p["package"] == pkg)
                bad["ordinary_config_report_roots"] = added[:-1]
                self.assertEqual(({}, False), a.selector_lock(root, changed))
                with self.assertRaises(ValueError):
                    d.selection_groups(changed, bad)

    def test_complete_calendar_receipt_supply_and_fee_report_scope(self):
        functions = json.loads((ORDINARY / "node-direct-r25.json").read_bytes())["functions"]
        self.assertEqual((456, 5246), (len(functions[:456]), sum(
            b["statements"] for f in functions[:456] for b in f["blocks"])))
        scope = {}
        for f in functions[434:456]:
            pkg = str(Path(f["source"]).parent)
            scope.setdefault(pkg, []).append(f)
        expected = {"common": (9, 25), "node/external/transactionAPI": (2, 7),
                    "dblookupext/esdtSupply": (7, 23), "outport/process/transactionsfee": (4, 24)}
        self.assertEqual(expected, {p: (len(fs), sum(
            b["statements"] for f in fs for b in f["blocks"])) for p, fs in scope.items()})

    def test_complete_history_construction_and_ordinary_config_scope(self):
        functions = json.loads((ORDINARY / "node-direct-r25.json").read_bytes())["functions"]
        self.assertEqual((465, 5284), (len(functions[:465]), sum(
            b["statements"] for f in functions[:465] for b in f["blocks"])))
        scope = {}
        for f in functions[456:465]:
            pkg = str(Path(f["source"]).parent)
            scope.setdefault(pkg, []).append(f)
        self.assertEqual({"common": (2, 10), "dblookupext": (5, 26),
                          "outport/process/alteredaccounts": (2, 2)},
                         {p: (len(fs), sum(b["statements"] for f in fs for b in f["blocks"]))
                          for p, fs in scope.items()})
