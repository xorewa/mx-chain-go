package drwa

// laneI2Tier2Producers is the exact tier-2 allow-list of the I1 pin
// (TestQualLaneI2DirectProducerTwoTierPin): the direct vm.ErrDRWAExecution
// sites left in upstream-origin files, by file and function, 98 sites. Each
// has its class and proof in evidence i2/BLAST_RADIUS_PRODUCERS.tsv
// (every one is S1-S4, UNREACHABLE or a propagator; none is deterministic
// and reachable). A change of any count fails the pin.
var laneI2Tier2Producers = map[string]int{
	"dataRetriever/txpool/shardedTxPool.go:*shardedTxPool.ConfigureNativeValidationSource":                                     1,
	"factory/processing/processComponents.go:*processComponentsFactory.nativeValidationSourceInputs":                           4,
	"process/block/baseProcess.go:*baseProcessor.accountsRollbackFailure":                                                      1,
	"process/block/baseProcess.go:*baseProcessor.requestDRWAExecutionStop":                                                     1,
	"process/block/baseProcess.go:*baseProcessor.restoreBlockAccounts":                                                         1,
	"process/block/baseProcess.go:*baseProcessor.rolledBackContained":                                                          1,
	"process/block/preprocess/smartContractResults.go:*smartContractResults.EmergencyPendingForProposal":                       1,
	"process/block/preprocess/smartContractResults.go:*smartContractResults.ProcessBlockTransactions":                          1,
	"process/block/preprocess/smartContractResults.go:*smartContractResults.ProcessMiniBlock":                                  1,
	"process/block/preprocess/transactions.go:*transactions.processNativeTransaction":                                          1,
	"process/factory/metachain/vmContainerFactory.go:*vmContainerFactory.createSystemVMFactoryAndEEI":                          1,
	"process/smartContract/process.go:*scProcessor.WithDRWANativeTransaction":                                                  1,
	"process/smartContract/process.go:*scProcessor.deleteAccountsNative":                                                       1,
	"process/smartContract/processProxy/processProxy.go:*scProcessorProxy.ExecuteDRWADirectHolderOriginal":                     1,
	"process/smartContract/processProxy/processProxy.go:*scProcessorProxy.ExecuteDRWAHolderDecisionOriginal":                   1,
	"process/smartContract/processProxy/processProxy.go:*scProcessorProxy.ExecuteDRWANativeDestinationOriginal":                1,
	"process/smartContract/processProxy/processProxy.go:*scProcessorProxy.ExecuteDRWANativeDestinationOriginalWithReservation": 1,
	"process/smartContract/processProxy/processProxy.go:*scProcessorProxy.ExecuteSmartContractTransactionWithDRWA":             1,
	"process/smartContract/processProxy/processProxy.go:*scProcessorProxy.WithDRWANativeTransaction":                           1,
	"process/smartContract/processorV2/processV2.go:*scProcessor.ProcessSmartContractResult":                                   1,
	"process/smartContract/processorV2/processV2.go:*scProcessor.WithDRWANativeTransaction":                                    1,
	"process/smartContract/processorV2/processV2.go:*scProcessor.deleteAccountsNative":                                         1,
	"process/smartContract/processorV2/processV2.go:*scProcessor.doExecuteBuiltInFunctionWithoutFailureProcessing":             10,
	"process/smartContract/scrCommon/common.go:*DRWANativeCall.Begin":                                                          2,
	"process/smartContract/scrCommon/common.go:*DRWANativeCall.Bind":                                                           3,
	"process/smartContract/scrCommon/common.go:*DRWANativeCall.RecordAccounting":                                               2,
	"process/smartContract/scrCommon/common.go:*DRWANativeCall.Run":                                                            1,
	"process/smartContract/scrCommon/common.go:WithDRWANativeCall":                                                             4,
	"process/transaction/metaProcess.go:*metaTxProcessor.ProcessTransactionWithDRWA":                                           1,
	"process/transaction/nativeValidationReceipt.go:VerifyNativeValidationReceipt":                                             4,
	"vm/process/systemVM.go:*systemVM.BindDRWANativeCall":                                                                      5,
	"vm/process/systemVM.go:*systemVM.RecordDRWANativeAccounting":                                                              5,
	"vm/process/systemVM.go:*systemVM.ReplaceDRWAClassifier":                                                                   2,
	"vm/process/systemVM.go:*systemVM.RunSmartContractCallWithDRWA":                                                            13,
	"vm/process/systemVM.go:*systemVM.ValidateDRWANativeTransaction":                                                           5,
	"vm/process/systemVM.go:*systemVM.WithDRWAAccountDeletion":                                                                 2,
	"vm/process/systemVM.go:*systemVM.WithDRWANativeCall":                                                                      7,
	"vm/process/systemVM.go:*systemVM.runDRWALeaseOperation":                                                                   2,
	"vm/process/systemVM.go:*systemVM.runDRWARegistration":                                                                     3,
	"vm/systemSmartContracts/eei.go:NewVMContext":                                                                              2,
}
