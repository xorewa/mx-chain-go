"""Inert contract for the six complete-function nominal scope additions."""
import json
from pathlib import Path
import tempfile
import unittest

import attribution as a
from test_esdt_selector_provenance import d, ORDINARY


class NominalAreaReportingTests(unittest.TestCase):
    def test_full_weights_and_exact_anchor_roundtrip(self):
        manifest = json.loads((ORDINARY / "node-direct-race/selectors-r28.json").read_bytes())
        functions = json.loads((ORDINARY / "node-direct-r25.json").read_bytes())["functions"]
        roster = json.loads((ORDINARY / "standard-token/roster.json").read_bytes())
        expected = {
            "factory/processing": (10, "TestQualSP218Z2OrdinaryReportHolders"),
            "process/coordinator": (5, "TestSortedMiniBlockMapKeys"),
            "process/factory/shard": (2, "TestQualSP218Z2OrdinaryVersionTableOrder"),
            "process/smartContract": (8, "TestQualSP218Z2OrdinaryTextAdapter"),
            "process/smartContract/processorV2": (12, "TestQualSP218Z2OrdinaryDiagnosticDisplay"),
            "process/transaction": (2, "TestQualSP218Z2OrdinaryMetadataDisplay"),
        }
        self.assertEqual(d.NOMINAL_AREA_REVIEWS, a.NOMINAL_AREA_REVIEWS)
        self.assertEqual(d.NOMINAL_AREA_REVIEWS, manifest["nominal_area_reviews"])
        self.assertEqual(11, len(functions[378:389]))
        self.assertEqual(4746, sum(a.report.census(functions[:378], roster["node"]).values()))
        self.assertEqual(4823, sum(a.report.census(functions[:393], roster["node"]).values()))
        for pkg, (weight, name) in expected.items():
            with self.subTest(package=pkg):
                added = [f for f in functions[378:389] if str(Path(f["source"]).parent) == pkg]
                self.assertEqual(weight, sum(b["statements"] for f in added for b in f["blocks"]))
                names = [name] + (["TestQualSP218Z2OrdinaryOptionalReportHolders"] if pkg == "factory/processing" else [])
                self.assertEqual(names, manifest["nominal_area_reviews"][pkg]["roots"])
        self.assertEqual(4785, sum(a.report.census(functions[:389], roster["node"]).values()))
        self.assertEqual(4, len(functions[389:393]))
        new_expected = {
            "facade": (34, ["TestQualSP218Z2OrdinaryLogProjection", "TestQualSP218OrdinaryBlockInfoDisplay",
                            "TestQualSP218OrdinaryBlockInfoOptionalDisplay", "TestQualSP218Z2OrdinaryOutputAccountDisplay"]),
            "genesis/process": (4, ["TestQualSP218Z2OrdinaryIndexMetadata"]),
        }
        for pkg, (weight, names) in new_expected.items():
            added = [f for f in functions[389:393] if str(Path(f["source"]).parent) == pkg]
            self.assertEqual(weight, sum(b["statements"] for f in added for b in f["blocks"]))
            self.assertEqual(names, manifest["nominal_area_reviews"][pkg]["roots"])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "sample.go"
            source.write_text("package sample\n")
            manifest["files"] = {"sample.go": d.digest(source.read_bytes())}
            census = root / ".github/coverage/ordinary/node-direct-r25.json"
            census.parent.mkdir(parents=True)
            census.write_text("{}\n")
            manifest["census_sha256"] = d.digest(census.read_bytes())
            calls = {}

            def runner(_root, _raw, package, roots, subtests=None):
                calls.setdefault(package, []).append((roots, subtests))
                return {d.MODULE + "/" + package + "/sample.go:1.1,2.1": (1, 1)}

            d.produce(root, root / "output", manifest, "e" * 40, runner)
            manifest["census_sha256"] = a.NODE_CENSUS
            roots, verified = a.selector_lock(root, manifest)
            self.assertTrue(verified)
            self.assertEqual(35, len(calls))
            self.assertEqual(36, sum(map(len, calls.values())))
            inherited_additions = {'api/groups': ['TestAllRoutes_WhenBadAddressShouldErr', 'TestAllRoutes_WhenBadArgumentsShouldErr', 'TestAllRoutes_WhenBadJsonShouldErr', 'TestAllRoutes_DecodeAddressPubkeyFailsShouldErr', 'TestAllRoutes_SetStringFailsShouldErr', 'TestVMValuesGroup_CallValueLength', 'TestEconomicsMetrics_CannotGetStakeValues', 'TestNewAddressGroup', 'TestIsDataTrieMigrated', 'TestNewProofGroup', 'TestGetProof', 'TestGetProofDataTrie', 'TestGetProofCurrentRootHash', 'TestProofGroup_UpdateFacade', 'TestProofGroup_IsInterfaceNil', 'TestTransactionGroup_sendTransaction', 'TestTransactionGroup_sendMultipleTransactions', 'TestTransactionGroup_computeTransactionGasLimit', 'TestTransactionGroup_simulateTransaction', 'TestTransactionsGroup_GetSelectedTransactions'], 'node/external/transactionAPI': ['TestComputeAndAttachGasUsedAndFeeFailedRelayedV1', 'TestRefundDetector_IsRefundShouldDetectRefund', 'TestApiTransactionProcessor_GetSelectedTransactions', 'Test_GetCurrentRootHash', 'TestApiTransactionProcessor_GetTransactionRoundExclusion', 'TestTransactionExclusionsWithoutHistoryPreserveStorageLookup'], 'state': ['TestAccountsDB_RevertToSnapshotShouldWork', 'TestAccountsDB_RemoveAccountAlsoRemovesCodeAndRevertsCorrectly', 'TestAccountsDB_SaveKeyValAfterAccountIsReverted', 'TestAccountsDB_SetSyncerAndStartSnapshotIfNeeded', 'TestAccountsDB_NewAccountsDbStartsSnapshotAfterRestart', 'TestAccountsDB_MainTrieAutomaticallyMarksCodeUpdatesForEviction', 'TestSnapshotsManager_StartSnapshotAfterRestartIfNeeded', 'TestSnapshotsManager_SnapshotState', 'TestAccountsDB_MigrateDataTrieLeafCollectsDeleteAndUpdateStateChanges', 'TestAccountsDB_DeleteStateChangesHaveProperVersion', 'TestAccountsDB_RemoveAccountShouldWork', 'TestAccountsDB_GetAccountAccountNotFound', 'TestAccountsDB_RemoveAccountSetsObsoleteHashes', 'TestAccountsDB_RemoveAccountMarksObsoleteHashesForEviction', 'TestAccountsDB_TrieDatabasePruning', 'TestAccountsDB_PruningAndPruningCancellingOnTrieRollback', 'TestAccountsDB_Prune', 'TestAccountsDB_ImportAccount', 'TestAccountsDB_SyncMissingSnapshotNodes', 'TestNewAccountsEphemeralProvider', 'TestAccountsEphemeralProvider_GetRootHash', 'TestAccountsEphemeralProvider_GetAccountNonce', 'TestAccountsEphemeralProvider_GetAccountNonceAndBalance', 'TestAccountsEphemeralProvider_GetUserAccount', 'TestAccountsEphemeralProvider_GetUserAccount_cacheIsSharedAmongCalls', 'TestNewAccountsRepository', 'TestAccountsRepository_GetAccountWithBlockInfo', 'TestAccountsRepository_GetCodeWithBlockInfo', 'TestAccountsRepository_GetCurrentStateAccountsWrapper', 'TestAccountsRepository_Close', 'TestJournalEntryCode_OldHashAndNewHashAreNil', 'TestJournalEntryCode_OldHashIsNilAndNewHashIsNotNil', 'TestNewJournalEntryAccount_OkParams', 'TestJournalEntryAccount_Revert', 'TestNewJournalEntryAccountCreation_OkParams', 'TestJournalEntryAccountCreation_RevertUpdatesTheTrie', 'TestNewJournalEntryDataTrieUpdates_OkValsShouldWork', 'TestJournalEntryDataTrieUpdates_RevertShouldWork'], 'process/block/preprocess': ['TestTxsPreprocessor_NewTransactionPreprocessorOkValsShouldWork', 'TestTransactionPreprocessor_GetAllTxsFromMiniBlockShouldWork', 'TestTransactions_GetTotalGasConsumedShouldWork', 'TestTransactions_UpdateGasConsumedWithGasRefundedAndGasPenalizedShouldWork', 'TestTransactionsPreprocessor_ComputeGasProvidedShouldWork', 'TestTransactionsPreprocessor_SplitMiniBlocksIfNeededShouldWork', 'TestTxsPreprocessor_AddTxsFromMiniBlocksShouldWork'], 'process/coordinator': ['TestTransactionCoordinator_GetCreatedInShardMiniBlocksShouldWork', 'TestTransactionCoordinator_GetNumOfCrossInterMbsAndTxsShouldWork', 'TestTransactionCoordinator_GetAllTransactionsShouldWork', 'TestTransactionCoordinator_GetMaxAccumulatedAndDeveloperFeesShouldWork'], 'process/transaction': ['TestTxProcessor_GetAccountsOkValsSrcShouldWork', 'TestTxProcessor_GetAccountsOkValsShouldWork', 'TestTxProcessor_GetSameAccountShouldWork', 'TestTxProcessor_IncreaseNonceOkValsShouldWork', 'TestTxProcessor_ProcessMoveBalancesShouldWork', 'TestTxProcessor_MoveBalanceWithFeesShouldWork'], 'state/trackableDataTrie': ['TestLeafValidation_LegacyMigrationAndRevert'], 'dblookupext': ['TestSaveAndGetResultsSCRSHashesByTxHash', 'TestSaveAndGetResultsReceiptsHashesByTxHash', 'TestGroupSmartContractResults', 'TestHistoryRepository_OnNotarizedBlocks', 'TestHistoryRepository_OnNotarizedBlocksAtSourceBeforeCommittingAtDestination', 'TestHistoryRepository_OnNotarizedBlocksCrossEpoch', 'TestHistoryRepository_ConcurrentlyRecordAndNotarizeSameBlockMultipleTimes'], 'process/sync': ['TestBootstrap_ShouldNotNeedToSync', 'TestBootstrap_SyncShouldSyncOneBlock', 'TestBootstrap_AddSyncStateListenerShouldAppendAnotherListener', 'TestBootstrap_NotifySyncStateListenersShouldNotify', 'TestMetaBootstrap_ShouldNotNeedToSync', 'TestMetaBootstrap_SyncShouldSyncOneBlock', 'TestMetaBootstrap_AddSyncStateListenerShouldAppendAnotherListener', 'TestMetaBootstrap_NotifySyncStateListenersShouldNotify'], 'facade': ['TestNewNodeFacade', 'TestNodeFacade_GetDataValue', 'TestNodeFacade_SendBulkTransactions', 'TestNodeFacade_CreateTransaction', 'TestNodeFacade_EncodeDecodeAddressPubkey', 'TestNodeFacade_GetQueryHandler', 'TestNodeFacade_GetProof', 'TestNodeFacade_GetProofCurrentRootHash', 'TestNodeFacade_GetProofDataTrie', 'TestNodeFacade_IsDataTrieMigrated', 'TestNodeFacade_ExecuteSCQuery', 'TestFacade_convertVmOutputToApiResponseNilLogData', 'TestFacade_convertVmOutputToApiResponseEmptyLogData', 'TestFacade_convertVmOutputToApiResponseSingleLogData', 'TestFacade_convertVmOutputToApiResponseMultiLogData', 'TestGetGasConfigs', 'TestNodeFacade_GetSelectedTransactions', 'TestNodeFacade_SimulateTransactionExecution', 'TestNodeFacade_ComputeTransactionGasLimit', 'TestNodeFacade_GetAlteredAccountsForBlock', 'TestNodeFacade_Close', 'TestNodeFacade_IsInterfaceNil']}
            scheduling_additions = {'process/block/preprocess': ['TestScheduledTxsExecution_NewScheduledTxsExecutionOk', 'TestScheduledTxsExecution_InitShouldWork', 'TestScheduledTxsExecution_AddShouldWork', 'TestScheduledTxsExecution_ExecuteShouldWork', 'TestScheduledTxsExecution_ExecuteAllShouldWork', 'TestScheduledTxsExecution_executeShouldWork', 'TestScheduledTxsExecution_computeScheduledSCRsShouldWork', 'TestScheduledTxsExecution_getAllIntermediateTxsAfterScheduledExecution', 'TestScheduledTxsExecution_GetScheduledIntermediateTxsNonEmptySCRsMap', 'TestScheduledTxsExecution_GetScheduledIntermediateTxsEmptySCRsMap', 'TestScheduledTxsExecution_SetScheduledInfo', 'TestScheduledTxsExecution_Setters', 'TestScheduledTxsExecution_getScheduledInfoForHeaderShouldWork', 'TestScheduledTxsExecution_getMarshalledScheduledInfoShouldWork', 'TestScheduledTxsExecution_RollBackToBlockShouldWork', 'TestScheduledTxsExecution_SaveState', 'TestScheduledTxsExecution_SaveStateIfNeeded', 'TestScheduledTxsExecution_IsScheduledTx', 'TestScheduledTxsExecution_AddMiniBlocksWithNilReservedNilTxHashes', 'TestScheduledTxsExecution_AddMiniBlocksShouldWork', 'TestScheduledTxsExecution_GetScheduledTxs', 'TestScheduledTxsExecution_GetScheduledMBs', 'TestScheduledTxsExecution_GetScheduledRootHashForHeaderShouldWork', 'TestScheduledTxsExecution_getIndexOfTxHashInMiniBlock', 'TestScheduledTxsExecution_setScheduledMiniBlockHashes', 'TestScheduledTxsExecution_IsMiniBlockExecuted', 'TestBasePreProcessGetMaxGasLimitUsedForDestMeTxs', 'TestBasePreProcess_handleProcessTransactionInit', 'TestBasePreProcess_getIndexesOfLastTxProcessedOnExecution'], 'process/coordinator': ['TestNewBlockDataRequester', 'TestBlockDataRequest_getFinalCrossMiniBlockInfos', 'TestTransactionCoordinator_requestMissingMiniBlocksAndTransactionsShouldWork', 'TestBlockDataRequest_RequestBlockTransactions', 'TestBlockDataRequest_RequestMiniBlocksAndTransactions', 'TestBlockDataRequest_IsDataPreparedForProcessing', 'TestBlockDataRequest_receivedMiniBlock', 'TestBlockDataRequest_ConcurrentOperations', 'TestTransactionCoordinator_CreateMbsCrossShardDstMe_UsesProposalContext', 'TestTransactionCoordinator_CreateMbsCrossShardDstMe_MiniBlockProcessing', 'TestTransactionCoordinator_CreateMbsCrossShardDstMe_MiniBlockProcessing_WithPendingMiniBlocks', 'TestTransactionCoordinator_SelectOutgoingTransactions_EmptyResult', 'TestTransactionCoordinator_SelectOutgoingTransactions_ReturnsTransactions', 'TestTransactionCoordinator_SelectOutgoingTransactions_MultipleBlockTypes', 'TestTransactionCoordinator_CreateMbsCrossShardDstMe_ProcessedMiniBlocksInfo', 'TestTransactionCoordinator_SelectOutgoingTransactionsAOTCacheHit', 'TestTransactionCoordinator_SelectOutgoingTransactionsAOTCacheMiss'], 'process/transaction': ['TestNewTxProcessor_OkValsShouldWork', 'TestTxProcessor_GetAccountsOkValsDsthouldWork', 'TestTxProcessor_ProcessMoveBalanceToSmartPayableContract', 'TestTxProcessor_ProcessOkValsShouldWork', 'TestTxProcessor_ProcessTransactionScDeployTxShouldWork', 'TestTxProcessor_ProcessTransactionBuiltInFunctionCallShouldWork', 'TestTxProcessor_ProcessTransactionScTxShouldWork', 'TestTxProcessor_ProcessTxFeeIntraShard', 'TestTxProcessor_ProcessTxFeeCrossShardMoveBalance', 'TestTxProcessor_ProcessTxFeeCrossShardSCCall', 'TestTxProcessor_ProcessTxFeeMoveBalanceUserTx', 'TestTxProcessor_ProcessTxFeeSCInvokeUserTx', 'TestTxProcessor_ConsumeMoveBalanceWithUserTx', 'TestTxProcessor_IsCrossTxFromMeShouldWork', 'TestTxProcessor_ProcessUserTxOfTypeMoveBalanceShouldWork', 'TestTxProcessor_ProcessUserTxOfTypeSCDeploymentShouldWork', 'TestTxProcessor_ProcessUserTxOfTypeSCInvokingShouldWork', 'TestTxProcessor_ProcessUserTxOfTypeBuiltInFunctionCallShouldWork', 'TestTxProcessor_shouldIncreaseNonce', 'TestTxProcessor_AddNonExecutableLog', 'TestTxProcessor_IsInterfaceNil']}
            for area, appended in scheduling_additions.items():
                inherited_additions.setdefault(area, []).extend(appended)
            cost_additions = {'api/groups': ['TestQualSP218OrdinarySCRCostResponse', 'TestGetProof_GetProofError', 'TestGetProofDataTrie_GetProofError', 'TestGetProofCurrentRootHash_GetProofError'], 'facade': ['TestQualFacadeMockIterateKeysForwarding', 'TestQualFacadeMockAccountWithKeysForwarding']}
            for area, appended in cost_additions.items():
                inherited_additions.setdefault(area, []).extend(appended)
            inherited_additions.setdefault("factory/processing", []).extend(["TestNewManagedProcessComponents", "TestManagedProcessComponents_Create", "TestManagedProcessComponents_CheckSubcomponents", "TestManagedProcessComponents_Close"])
            for pkg, (_, name) in expected.items():
                names = [name] + (["TestQualSP218Z2OrdinaryOptionalReportHolders"] if pkg == "factory/processing" else [])
                if pkg == "process/coordinator":
                    # Preserve the previously reviewed root and check the exact appended ordinary classifier roots.
                    self.assertEqual(names, calls[pkg][0][0][:len(names)])
                    self.assertEqual([(names + ["TestNewTxTypeHandler_NilAddrConv", "TestNewTxTypeHandler_NilShardCoord", "TestNewTxTypeHandler_NilArgParser", "TestNewTxTypeHandler_NilBuiltInFuncs", "TestNewTxTypeHandler_ValsOk", "TestTxTypeHandler_ComputeTransactionTypeScDeployment", "TestTxTypeHandler_ComputeTransactionTypeBuiltInFunctionCallNftTransfer", "TestTxTypeHandler_ComputeTransactionTypeBuiltInFunctionCallEsdtTransfer", "TestTxTypeHandler_ComputeTransactionTypeScInvoking", "TestTxTypeHandler_ComputeTransactionTypeMoveBalance", "TestTxTypeHandler_ComputeTransactionTypeBuiltInFunc"] + inherited_additions.get(pkg, []), None)], calls[pkg])
                else:
                    added=d.CONFIG_REPORT_REVIEW.get(pkg, {}).get("roots", []) if pkg in {"process/smartContract", "process/smartContract/processorV2", "process/smartContract/hooks", "process/smartContract/hooks/counters", "process/smartContract/processProxy", "process/smartContract/scrCommon"} else inherited_additions.get(pkg, [])
                    self.assertEqual([(names + added, None)], calls[pkg])
                    self.assertEqual(names, calls[pkg][0][0][:len(names)])
                if pkg == "process/coordinator":
                    self.assertEqual(calls[pkg][0][0], roots[a.report.NODE + "/" + pkg])
                else:
                    self.assertEqual(names+added, roots[a.report.NODE + "/" + pkg])
            for pkg, (_, names) in new_expected.items():
                entry = next(p for p in manifest["packages"] if p["package"] == pkg)
                extra_roots = {'node/external/transactionAPI': ['TestNewAPITransactionProcessor', 'TestNode_GetTransactionInvalidHashShouldErr', 'TestNode_GetTransactionFoundInPoolAndStorageShouldReturnFromStorage', 'TestNode_GetTransactionFromPool', 'TestNode_GetSCRs', 'TestNode_GetTransactionFromStorage', 'TestNode_GetTransactionWithResultsFromStorageMissingStorer', 'TestNode_GetTransactionCheckExecutionResults', 'TestNode_GetTransactionWithResultsFromStorage', 'TestNode_lookupHistoricalTransaction', 'TestApiTransactionProcessor_GetTransactionPopulatesComputedFields', 'TestApiTransactionProcessor_PopulateComputedFields', 'TestNewAPITransactionProcessor_NilRoundExclusionHandlerShouldErr', 'TestPutEventsInTransactionReceipt', 'TestApiTransactionProcessor_PutResultsInTransactionWhenNoResultsShouldWork', 'TestPutEventsInTransactionSmartContractResults', 'TestPutLogsInTransaction', 'TestPutReceiptInTransactionAfterSupernovaWillReturnError', 'TestComputeTransactionGasUsedAndFeeMoveBalance', 'TestComputeTransactionGasUsedAndFeeLogWithError', 'TestComputeTransactionGasUsedAndFeeTransactionWithScrWithRefund', 'TestNFTTransferWithScCall', 'TestComputeAndAttachGasUsedAndFeeTransactionWithMultipleScrWithRefund'], 'facade': ['TestNodeFacade_GetBalanceWithValidAddressShouldReturnBalance', 'TestNodeFacade_GetBalanceWithUnknownAddressShouldReturnZeroBalance', 'TestNodeFacade_GetBalanceWithErrorOnNodeShouldReturnZeroBalanceAndError', 'TestNodeFacade_GetTransactionWithValidInputsShouldNotReturnError', 'TestNodeFacade_GetTransactionWithUnknowHashShouldReturnNilAndNoError', 'TestNodeFacade_GetAccount', 'TestNodeFacade_GetAccounts', 'TestNodeFacade_GetUsername', 'TestNodeFacade_GetCodeHash', 'TestNodeFacade_GetKeyValuePairs', 'TestNodeFacade_GetGuardianData', 'TestNodeFacade_GetAllESDTTokens', 'TestNodeFacade_GetESDTData', 'TestNodeFacade_GetValueForKey', 'TestNodeFacade_GetAllIssuedESDTs', 'TestNodeFacade_GetESDTsWithRole', 'TestNodeFacade_GetNFTTokenIDsRegisteredByAddress', 'TestNodeFacade_GetAllIssuedESDTsWithError', 'TestNodeFacade_GetESDTsRoles', 'TestNodeFacade_GetTokenSupply']}
                query_roots = {'facade': ['TestNodeFacade_GetBlockByRoundShouldWork', 'TestNodeFacade_GetInternalMetaBlockByNonceShouldWork', 'TestNodeFacade_GetInternalMetaBlockByRoundShouldWork', 'TestNodeFacade_GetInternalMetaBlockByHashShouldWork', 'TestNodeFacade_GetInternalShardBlockByNonceShouldWork', 'TestNodeFacade_GetInternalShardBlockByRoundShouldWork', 'TestNodeFacade_GetInternalShardBlockByHashShouldWork', 'TestNodeFacade_GetInternalMiniBlockByHashShouldWork', 'TestNodeFacade_GetTransactionsPool', 'TestNodeFacade_GetTransactionsPoolForSender', 'TestNodeFacade_GetLastPoolNonceForSender', 'TestNodeFacade_GetTransactionsPoolNonceGapsForSender', 'TestNodeFacade_GetVirtualNonce', 'TestNodeFacade_GetBlockByHash', 'TestNodeFacade_GetBlockByNonce', 'TestNodeFacade_GetInternalStartOfEpochMetaBlock'], 'node/external/transactionAPI': ['TestApiTransactionProcessor_GetSCRsByTxHashRoundExclusion']}
                for area, appended in query_roots.items():
                    extra_roots[area] += appended
                if pkg in extra_roots:
                    prior_config = entry["ordinary_config_report_roots"]
                    appended=inherited_additions.get(pkg, [])
                    if appended:
                        self.assertEqual(appended, prior_config[-len(appended):])
                        prior_config=prior_config[:-len(appended)]
                    self.assertEqual(extra_roots[pkg], prior_config[-len(extra_roots[pkg]):])
                expected_names = names + entry.get("ordinary_error_roots", []) + extra_roots.get(pkg, []) + inherited_additions.get(pkg, [])
                self.assertEqual([(expected_names, None)], calls[pkg])
                self.assertEqual(expected_names, roots[a.report.NODE + "/" + pkg])

    def test_formatting_only_source_rebind_is_retained(self):
        raw = (ORDINARY / "node-direct-race/selectors-r28.json").read_bytes()
        manifest = json.loads(raw)
        functions = json.loads((ORDINARY / "node-direct-r25.json").read_bytes())["functions"]
        receipt, latest = manifest["source_rebinds"]
        source = receipt["source"]
        fn, = [f for f in functions if f["source"] == source and f["name"] == receipt["function"]]
        self.assertEqual([3214, 1, 3234, 2], receipt["old_span"])
        self.assertEqual([3216, 1, 3236, 2], receipt["new_span"])
        self.assertEqual(receipt["new_span"], fn["span"])
        self.assertEqual(12, sum(b["statements"] for b in fn["blocks"]))
        self.assertEqual(receipt["new_source_sha256"], latest["old_source_sha256"])
        self.assertEqual(receipt["new_span"], latest["old_span"])
        self.assertEqual(latest["old_span"], latest["new_span"])
        self.assertEqual(latest["new_span"], fn["span"])
        self.assertEqual(receipt["unchanged_function_sha256"], latest["unchanged_function_sha256"])
        self.assertEqual(12, latest["statement_weights"])
        self.assertNotEqual(latest["old_source_sha256"], latest["new_source_sha256"])
        self.assertEqual(latest["new_source_sha256"], manifest["files"][source])
        self.assertEqual(latest["new_source_sha256"], fn["source_sha256"])
        self.assertFalse(latest["new_compiler_profile_observed"])
        self.assertNotEqual(receipt["old_source_sha256"], receipt["new_source_sha256"])
        self.assertFalse(receipt["new_compiler_profile_observed"])


    def test_facade_positive_extension_preserves_prior_roots(self):
        raw = (ORDINARY / "node-direct-race/selectors-r28.json").read_bytes()
        manifest = json.loads(raw)
        extension, = [r for r in manifest["nominal_root_extensions"] if r["package"] == "facade"]
        roots = manifest["nominal_area_reviews"]["facade"]["roots"]
        self.assertEqual(extension["prior_review"]["roots"] + [extension["new_root"]], roots)
        self.assertEqual("TestQualSP218Z2OrdinaryOutputAccountDisplay", extension["new_root"])
        self.assertEqual(manifest["nominal_area_reviews"]["facade"]["review_sha256"],
                         extension["normal_evidence_sha256"])
        self.assertEqual("not_run_reserved", extension["race"])


    def test_optional_holder_extension_preserves_prior_root(self):
        manifest = json.loads((ORDINARY / "node-direct-race/selectors-r28.json").read_bytes())
        extension, = [r for r in manifest["nominal_root_extensions"] if r["package"] == "factory/processing"]
        roots = manifest["nominal_area_reviews"]["factory/processing"]["roots"]
        self.assertEqual(["TestQualSP218Z2OrdinaryReportHolders", "TestQualSP218Z2OrdinaryOptionalReportHolders"], roots)
        self.assertEqual(extension["prior_review"]["roots"] + [extension["new_root"]], roots)
        self.assertEqual(manifest["nominal_area_reviews"]["factory/processing"]["review_sha256"],
                         extension["normal_evidence_sha256"])
        self.assertEqual("not_run_reserved", extension["race"])
