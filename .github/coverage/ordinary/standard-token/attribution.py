"""Reconcile only already-reviewed ordinary-only blocks; no test execution or gate."""
import json
from pathlib import Path
import re

import report

NODE_CENSUS = '1b5820d62c48d19dc633b6fda2a4446550096b2be9848e407ae165196e22c2b0'
COMMON_CENSUS = 'df7ceac6a66d07d1d12af3e71851bb3177058d093520bad128c954af9c06bdc9'
RACE_SELECTORS = 'c497c266310410d1a27d4f2cf7b1dbf34950b345124d45302ed39f38fc220802'
RACE_REVIEW = '8bd94f4dd795da74a2522c6d5b006bca1310fa352c9d1b1c818b678f449b7554'
PARSER_REVIEW = '6096870baaedec4ab50daf5fb165ebdbe6c19bc1765e9652ebb3d895faceda8b'
PARSER_SUBJECT = '4db4bbceea037c233454a887484ce358c2c376c3'
ESDT_REVIEW = "fec9b0373b6116f7adf4f720fdb234889431e56311ed3364e1f433e67be004b9"
ESDT_SUBJECT = "db02e720f560239bc5c0d273f350c660c4fb7705"
CODEC_REVIEWS = {'dblookupext': {'review_sha256': '291dacf4b895756d076bcb301814785a0e00cf8b39ab88486e564258cb1084cd',
                 'roots': 25,
                 'subject': '9701dd3b4f176452221af5d823347442f6c1b466'},
 'dblookupext/esdtSupply': {'review_sha256': 'a41bf80ba919c6262615a6517ae511f2b9fbcdbb280a8608eca419982dff7273',
                            'roots': 12,
                            'subject': 'f09ec59a8c9122b31824e16d67707bff34efad99'},
 'state/accounts': {'review_sha256': '20e735853a628ef88b4386114352066fb968d5c791c07d79db8c282ed7992f68',
                    'roots': 14,
                    'subject': '19c1bc2a92d572479e7602a137cc55f1c73067f5'}}
REPORT_REVIEWS = {'codeentry': {'package': 'state',
               'review_sha256': 'fec9b0373b6116f7adf4f720fdb234889431e56311ed3364e1f433e67be004b9',
               'roots': 6,
               'subject': '62c06479acedd8a3cf2da74b503c3b9147d43dbc'},
 'economics': {'package': 'process/economics',
               'review_sha256': '96a14b9251269ecdd2e3c67f58fbc2752a959ae584777e7d4c2deeaa2cb8549c',
               'roots': 13,
               'subject': 'c76355d73a877019cd1ef325bd53802d2ad9e614'},
 'field_labels': {'package': 'node/external/transactionAPI',
                  'review_sha256': '2e607f06881725f2a65b40365652f971de152b77aed3f39a6da8c0e8819b8461',
                  'roots': 3,
                  'subject': '4db4bbceea037c233454a887484ce358c2c376c3'},
 'node_display': {'package': 'node',
                  'review_sha256': '0b0a17f71e68c7e6d10508d67a891a75dbe97f0c729db0a3605a95881ef98a82',
                  'roots': 5,
                  'subject': 'ff17071d3c3ef5c40198eb7ae7bec9e10f4f7f0e'},
 'outport': {'package': 'outport/process/transactionsfee',
             'review_sha256': '160e626318a7f95116f8e51cc236b693af81cd65f335780e5a9dc50dad51926a',
             'roots': 2,
             'subject': '59454fdd3215d378ed9c98090b090aaf6f5c93ab'},
 'receipt': {'package': 'node/external/transactionAPI',
             'review_sha256': '26005aa9e936f76c21b0990236aa16257db02ab8c8856152c44f2f843cc9c61a',
             'roots': 8,
             'subject': '3915a898ea06f0674a9ac22c0874ce712ccf2730'}}
REPORT_PACKAGE_ROOTS = {'node': 5,
 'node/external/transactionAPI': 11,
 'outport/process/transactionsfee': 2,
 'process/economics': 13,
 'state': 6}
FORMAT_REVIEWS = {'header': {'package': 'common',
            'review_sha256': 'de2bfeced370d56aa4916cd8973c9ede416bfc0ddc897addb45e715842245f41',
            'roots': 6,
            'subject': '51c3911e2d17934919c30acbd49bcbf299cc9641'},
 'snapshot': {'package': 'state',
              'review_sha256': '862b58abb3b70bc759b8dbdc78070ade0148d45e76cde56d54f0537bc8e142de',
              'roots': 2,
              'subject': '97c0f7d8fe3ae7aef606e5241b8c50d4a617318c'}}
NATIVE_ESDT_REVIEW = {'package': 'vm/systemSmartContracts',
 'review_sha256': '9257a0699e273ad803d13d639372bfc71af3618de9194624918512492648f6b9',
 'roots': ['TestNewESDTSmartContract',
           'TestNewESDTSmartContract_NilEEIShouldErr',
           'TestNewESDTSmartContract_NilMarshalizerShouldErr',
           'TestNewESDTSmartContract_NilHasherShouldErr',
           'TestNewESDTSmartContract_NilEnableEpochsHandlerShouldErr',
           'TestNewESDTSmartContract_InvalidEnableEpochsHandlerShouldErr',
           'TestNewESDTSmartContract_NilPubKeyConverterShouldErr',
           'TestNewESDTSmartContract_BaseIssuingCostLessThanZeroShouldErr',
           'TestNewESDTSmartContract_InvalidBaseIssuingCostShouldErr',
           'TestEsdt_ExecuteIssueAlways6charactersForRandom',
           'TestEsdt_ExecuteIssueWithMultiNFTCreate',
           'TestEsdt_ExecuteIssue',
           'TestEsdt_ExecuteIssueWithZero',
           'TestEsdt_ExecuteIssueTooMuchSupply',
           'TestEsdt_IssueInvalidNumberOfDecimals',
           'TestEsdt_ExecuteNilArgsShouldErr',
           'TestEsdt_ExecuteInit',
           'TestEsdt_ExecuteWrongFunctionCall',
           'TestEsdt_ExecuteBurnWrongNumOfArgsShouldFail',
           'TestEsdt_ExecuteBurnWrongCallValueShouldFail',
           'TestEsdt_ExecuteBurnWrongValueToBurnShouldFail',
           'TestEsdt_ExecuteBurnOnNonExistentTokenShouldFail',
           'TestEsdt_ExecuteBurnAndMintDisabled',
           'TestEsdt_ExecuteBurnOnNonBurnableTokenShouldWorkAndReturnBurntTokens',
           'TestEsdt_ExecuteBurn',
           'TestEsdt_ExecuteMintTooFewArgumentsShouldFail',
           'TestEsdt_ExecuteMintTooManyArgumentsShouldFail',
           'TestEsdt_ExecuteMintWrongCallValueShouldFail',
           'TestEsdt_ExecuteMintNotEnoughGasShouldFail',
           'TestEsdt_ExecuteMintOnNonExistentTokenShouldFail',
           'TestEsdt_ExecuteMintNotByOwnerShouldFail',
           'TestEsdt_ExecuteMintWrongMintValueShouldFail',
           'TestEsdt_ExecuteMintNonMintableTokenShouldFail',
           'TestEsdt_ExecuteMintSavesTokenWithMintedTokensAdded',
           'TestEsdt_ExecuteMintInvalidDestinationAddressShouldFail',
           'TestEsdt_ExecuteMintTransferNoErr',
           'TestEsdt_ExecuteMintWithTwoArgsShouldSetOwnerAsDestination',
           'TestEsdt_ExecuteMintWithThreeArgsShouldSetThirdArgAsDestination',
           'TestEsdt_ExecuteIssueDisabled',
           'TestEsdt_ExecuteToggleFreezeTooFewArgumentsShouldFail',
           'TestEsdt_ExecuteToggleFreezeWrongCallValueShouldFail',
           'TestEsdt_ExecuteToggleFreezeNotEnoughGasShouldFail',
           'TestEsdt_ExecuteToggleFreezeOnNonExistentTokenShouldFail',
           'TestEsdt_ExecuteToggleFreezeNotByOwnerShouldFail',
           'TestEsdt_ExecuteToggleFreezeNonFreezableTokenShouldFail',
           'TestEsdt_ExecuteToggleFreezeTransferNoErr',
           'TestEsdt_ExecuteToggleFreezeSingleNFTTransferNoErr',
           'TestEsdt_ExecuteToggleFreezeShouldWorkWithRealBech32Address',
           'TestEsdt_ExecuteToggleFreezeShouldFailWithBech32Converter',
           'TestEsdt_ExecuteToggleFreezeShouldWork',
           'TestEsdt_ExecuteToggleUnFreezeShouldWork',
           'TestEsdt_ExecuteToggleFreezeSingleNFTShouldWork',
           'TestEsdt_ExecuteToggleUnFreezeSingleNFTShouldWork',
           'TestEsdt_ExecuteWipeTooFewArgumentsShouldFail',
           'TestEsdt_ExecuteWipeWrongCallValueShouldFail',
           'TestEsdt_ExecuteWipeNotEnoughGasShouldFail',
           'TestEsdt_ExecuteWipeOnNonExistentTokenShouldFail',
           'TestEsdt_ExecuteWipeNotByOwnerShouldFail',
           'TestEsdt_ExecuteWipeNonWipeableTokenShouldFail',
           'TestEsdt_ExecuteWipeInvalidDestShouldFail',
           'TestEsdt_ExecuteWipeTransferFailsNoErr',
           'TestEsdt_ExecuteWipeSingleNFTTransferNoErr',
           'TestEsdt_ExecuteWipeShouldWork',
           'TestEsdt_ExecuteWipeSingleNFTShouldWork',
           'TestEsdt_ExecutePauseTooFewArgumentsShouldFail',
           'TestEsdt_ExecutePauseWrongCallValueShouldFail',
           'TestEsdt_ExecutePauseNotEnoughGasShouldFail',
           'TestEsdt_ExecutePauseOnNonExistentTokenShouldFail',
           'TestEsdt_ExecutePauseNotByOwnerShouldFail',
           'TestEsdt_ExecutePauseNonPauseableTokenShouldFail',
           'TestEsdt_ExecutePauseOnAPausedTokenShouldFail',
           'TestEsdt_ExecuteTogglePauseSavesTokenWithPausedFlagSet',
           'TestEsdt_ExecuteTogglePauseShouldWork',
           'TestEsdt_ExecuteUnPauseOnAnUnPausedTokenShouldFail',
           'TestEsdt_ExecuteUnPauseSavesTokenWithPausedFlagSetToFalse',
           'TestEsdt_ExecuteUnPauseShouldWork',
           'TestEsdt_ExecuteTransferOwnershipWrongNumOfArgumentsShouldFail',
           'TestEsdt_ExecuteTransferOwnershipWrongCallValueShouldFail',
           'TestEsdt_ExecuteTransferOwnershipNotEnoughGasShouldFail',
           'TestEsdt_ExecuteTransferOwnershipOnNonExistentTokenShouldFail',
           'TestEsdt_ExecuteTransferOwnershipNotByOwnerShouldFail',
           'TestEsdt_ExecuteTransferOwnershipNonTransferableTokenShouldFail',
           'TestEsdt_ExecuteTransferOwnershipInvalidDestinationAddressShouldFail',
           'TestEsdt_ExecuteTransferOwnershipSavesTokenWithNewOwnerAddressSet',
           'TestEsdt_ExecuteEsdtControlChangesWrongNumOfArgumentsShouldFail',
           'TestEsdt_ExecuteEsdtControlChangesWrongCallValueShouldFail',
           'TestEsdt_ExecuteEsdtControlChangesNotEnoughGasShouldFail',
           'TestEsdt_ExecuteEsdtControlChangesOnNonExistentTokenShouldFail',
           'TestEsdt_ExecuteEsdtControlChangesNotByOwnerShouldFail',
           'TestEsdt_ExecuteEsdtControlChangesNonUpgradableTokenShouldFail',
           'TestEsdt_ExecuteEsdtControlChangesSavesTokenWithUpgradedProperties',
           'TestEsdt_ExecuteEsdtControlChangesForMultiNFTTransferShouldFaild',
           'TestEsdt_GetSpecialRolesValueNotZeroShouldErr',
           'TestEsdt_GetSpecialRolesInvalidNumOfArgsShouldErr',
           'TestEsdt_GetSpecialRolesNotEnoughGasShouldErr',
           'TestEsdt_GetSpecialRolesInvalidTokenShouldErr',
           'TestEsdt_GetSpecialRolesNoSpecialRoles',
           'TestEsdt_GetSpecialRolesShouldWork',
           'TestEsdt_GetSpecialRolesWithEmptyAddressShouldWork',
           'TestEsdt_UnsetSpecialRoleWithRemoveEntryFromSpecialRoles',
           'TestEsdt_ExecuteConfigChangeGetContractConfig',
           'TestEsdt_ExecuteClaim',
           'TestEsdt_SetSpecialRoleCheckArgumentsErr',
           'TestEsdt_SetSpecialRoleCheckBasicOwnershipErr',
           'TestEsdt_SetSpecialRoleNewSendRoleChangeDataErr',
           'TestEsdt_SetSpecialRoleAlreadyExists',
           'TestEsdt_SetSpecialRoleCannotSaveToken',
           'TestEsdt_SetSpecialRoleShouldWork',
           'TestEsdt_SetSpecialRoleNFTShouldErr',
           'TestEsdt_SetSpecialRoleTransferNotEnabledShouldErr',
           'TestEsdt_SetSpecialRoleTransferWithTransferRoleEnhancement',
           'TestEsdt_SendAllTransferRoleAddresses',
           'TestEsdt_SetSpecialRoleSFTShouldErr',
           'TestEsdt_SetSpecialRoleCreateNFTTwoTimesShouldError',
           'TestEsdt_SetSpecialRoleCreateNFTTwoTimesMultiShardShouldWork',
           'TestEsdt_UnSetSpecialRoleCreateNFTShouldError',
           'TestEsdt_UnsetSpecialRoleCheckArgumentsErr',
           'TestEsdt_UnsetSpecialRoleCheckArgumentsInvalidRoleErr',
           'TestEsdt_UnsetSpecialRoleCheckArgumentsDuplicatedRoleInArgsShouldErr',
           'TestEsdt_UnsetSpecialRoleCheckBasicOwnershipErr',
           'TestEsdt_UnsetSpecialRoleNewShouldErr',
           'TestEsdt_UnsetSpecialRoleCannotRemoveRoleNotExistsShouldErr',
           'TestEsdt_UnsetSpecialRoleRemoveRoleTransfer',
           'TestEsdt_UnsetSpecialRoleRemoveRoleSaveTokenErr',
           'TestEsdt_UnsetSpecialRoleRemoveRoleShouldWork',
           'TestEsdt_StopNFTCreateForeverCheckArgumentsErr',
           'TestEsdt_StopNFTCreateForeverCallErrors',
           'TestEsdt_StopNFTCreateForeverCallShouldWork',
           'TestEsdt_TransferNFTCreateCheckArgumentsErr',
           'TestEsdt_TransferNFTCreateCallErrors',
           'TestEsdt_TransferNFTCreateCallShouldWork',
           'TestEsdt_TransferNFTCreateCallMultiShardShouldWork',
           'TestEsdt_SetNewGasCost',
           'TestEsdt_GetAllAddressesAndRolesNoArgumentsShouldErr',
           'TestEsdt_GetAllAddressesAndRolesCallWithValueShouldErr',
           'TestEsdt_GetAllAddressesAndRolesCallGetExistingTokenErr',
           'TestEsdt_CanUseContract',
           'TestEsdt_ExecuteIssueMetaESDT',
           'TestEsdt_ExecuteChangeSFTToMetaESDT',
           'TestEsdt_ExecuteIssueSFTAndChangeSFTToMetaESDT',
           'TestEsdt_ExecuteRegisterAndSetErrors',
           'TestEsdt_ExecuteRegisterAndSetFungible',
           'TestEsdt_ExecuteRegisterAndSetNonFungible',
           'TestEsdt_ExecuteRegisterAndSetSemiFungible',
           'TestEsdt_ExecuteRegisterAndSetMetaESDTShouldSetType',
           'TestEsdt_setBurnRoleGlobally',
           'TestEsdt_unsetBurnRoleGlobally',
           'TestEsdt_CheckRolesOnMetaESDT',
           'TestEsdt_SetNFTCreateRoleAfterStopNFTCreateShouldNotWork',
           'TestEsdt_UpdateTokenType',
           'TestEsdt_ExecuteChangeToMultiShardCreate',
           'TestEsdt_UpdateTokenID',
           'TestEsdt_RegisterDynamic',
           'TestEsdt_RegisterAndSetAllRolesDynamic',
           'TestEsdt_ChangeToDynamic',
           'TestESDT_DecimalsNarrowingValidation',
           'TestNewVMContext_NilBlockChainHook',
           'TestNewVMContext_NilCryptoHook',
           'TestNewVMContext_NilInputParser',
           'TestNewVMContext_NilValidatorAccountsDB',
           'TestNewVMContext_NilUserAccountsDB',
           'TestNewVMContext_NilChanceComputer',
           'TestNewVMContext_NilEnableEpochsHandler',
           'TestNewVMContext_InvalidEnableEpochsHandler',
           'TestNewVMContext',
           'TestVmContext_CleanCache',
           'TestVmContext_CreateVMOutput_Empty',
           'TestVmContext_SetStorage',
           'TestVmContext_Transfer',
           'TestVmContext_GetBalance',
           'TestVmContext_CleanStorage',
           'TestVmContext_CopyToNewContext_DeepCopyStorageUpdate',
           'TestVmContext_GetBalance_NilBalanceSafe',
           'TestVmContext_AddCode_InitializesBalance',
           'TestVmContext_AddTxValueToSmartContract_LoadsPersistedBalance',
           'TestVmContext_AddTxValueToSmartContract_NilBalanceGuards',
           'TestCheckIfNil',
           'TestCheckIfNil_NilArgs',
           'TestCheckIfNil_NilCallerAddr',
           'TestCheckIfNil_NilCallValue',
           'TestCheckIfNil_NilRecipientAddr',
           'TestCheckIfNil_NilFunction',
           'TestQualSP218OrdinaryVMContextCodeUpdate'],
 'subject': '370846aa9defbc2a19b20d45fb9248228f03aeb5'}
CONFIG_REPORT_REVIEW = {'common': {'review_sha256': '54452875b5ded7e2d2fa216c5562f1ad0663d457a5d8e2509a0c6e23073f3a04',
            'roots': ['TestLoadEconomicsConfig',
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
            'subject': '0f818eb10b237075cde7be69cce9f6857fc5d66f'},
 'dblookupext': {'review_sha256': 'e88160dcafd53e9cc85c45a67edcd8615701dba6920d87a713351d3b6e306a84',
                 'roots': ['TestQualSP218Z2OrdinaryHistoryReportIncompleteRead',
                           'TestNewHistoryRepository',
                           'TestHistoryRepository_IsEnabled',
                           'TestHistoryRepository_IsInterfaceNil',
                           'TestQualSP218Z2OrdinaryHistoryReportConstructor',
                           'TestQualSP218OrdinaryWireFieldShortReads',
                           'TestQualSP218Z2HistoryGeneratedScalarDisplay'],
                 'subject': 'ef0c84f3021470730ad0d50018a5dd53bc9e884f'},
 'dblookupext/esdtSupply': {'review_sha256': '7389e1f2d0e217296a1f9e7001ebe13f0d22b434bd97f393a1e5559f02f22b5f',
                            'roots': ['TestQualSP218Z2OrdinarySupplyReportIncompleteRead',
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
                            'subject': '0807739505bb510a720fa0182b1cecf68ab12599'},
 'node': {'review_sha256': '5c2922406e1f7e31b1f02fb8a7f4ecbf64b57d345319acb13326520c6faf5833',
          'roots': ['TestNode_GetESDTData',
                    'TestNode_GetESDTDataForNFT',
                    'TestNode_GetAllESDTTokens',
                    'TestNode_GetAllESDTTokensShouldReturnEsdtAndFormattedNft',
                    'TestNode_GetAllIssuedESDTs',
                    'TestNode_GetESDTsWithRole',
                    'TestNode_GetESDTsRoles',
                    'TestNode_GetNFTTokenIDsRegisteredByAddress',
                    'TestGetESDTSupply',
                    'TestNode_GetGuardianData',
                    'TestNode_GetESDTDataAccNotFoundShouldReturnEmpty',
                    'TestNode_GetAllESDTTokens_GetAllLeavesShouldFail',
                    'TestNode_GetAllESDTTokensContextShouldTimeout',
                    'TestNode_GetAllESDTsAccNotFoundShouldReturnEmpty',
                    'TestNode_GetNFTTokenIDsRegisteredByAddressContextShouldTimeout',
                    'TestGetESDTSupplyError',
                    'TestNode_getPendingAndActiveGuardians'],
          'subject': '9e7ac0b3104fc2f66134b0aed6aa9c68a25abc52'},
 'node/external/transactionAPI': {'review_sha256': '439320a168f8cb5b0cc44fa1c6081e717286ec730003690c1804c12b2f10c559',
                                  'roots': ['TestNode_ComputeTimestampForRound',
                                            'TestQualSP218Z2OrdinaryReceiptDecoderError'],
                                  'subject': '2b485aedc79ddc8dc3f053b2eb84780660d0884a'},
 'outport/process/alteredaccounts': {'review_sha256': '2ada2b25905771c1a92f4f9d7c52912cb80a32641f5379bf6aa4a87b1d9087db',
                                     'roots': ['TestNewAlteredAccountsProvider',
                                               'TestQualSP218Z2OrdinaryAlteredAccountBalanceDisplay'],
                                     'subject': '0f818eb10b237075cde7be69cce9f6857fc5d66f'},
 'outport/process/transactionsfee': {'review_sha256': 'f6ad512ed3498a85d7ad8e663d75cec2afa671f5e750aa4d05494b4a7678d2a3',
                                     'roots': ['TestNewTransactionFeeProcessor',
                                               'TestQualSP218Z2OrdinaryFeeReportMissingDisplayDependency'],
                                     'subject': '2b485aedc79ddc8dc3f053b2eb84780660d0884a'},
 'process/block/preprocess': {'review_sha256': '32643833763b11fce5376b57b9b883ec47ee427a78f8c592d683f578e8377605',
                              'roots': ['TestNewBalanceComputation_ShouldWork',
                                        'TestNewBalanceComputation_InitShouldWork',
                                        'TestNewBalanceComputation_SetAndGetBalanceShouldWork',
                                        'TestNewBalanceComputation_AddBalanceToAddressShouldWork',
                                        'TestNewBalanceComputation_SubBalanceFromAddressShouldWork',
                                        'TestNewBalanceComputation_IsAddressSetShouldWork',
                                        'TestNewBalanceComputation_AddressHasEnoughBalanceShouldWork',
                                        'TestNewGasEpochState',
                                        'TestGasEpochState_EpochConfirmed',
                                        'TestGasEpochState_RoundConfirmed',
                                        'TestBlockSizeComputation_AddNumMiniBlocks',
                                        'TestBlockSizeComputation_AddNumTxs',
                                        'TestBlockSizeComputation_Init',
                                        'TestBlockSizeComputation_MaxTransactionsInOneMiniblock',
                                        'TestBlockSizeComputation_DecrementValues',
                                        'TestBlockSizeComputation_Concurrency',
                                        'TestNewGasComputation_ShouldWork',
                                        'TestGasProvided_ShouldWork',
                                        'TestGasRefunded_ShouldWork',
                                        'TestGasPenalized_ShouldWork',
                                        'TestReset_ShouldWork',
                                        'TestComputeGasProvidedByTx_ShouldWorkWhenTxReceiverAddressIsNotASmartContract',
                                        'TestComputeGasProvidedByTx_ShouldWorkWhenTxReceiverAddressIsASmartContractInShard',
                                        'TestComputeGasProvidedByTx_ShouldWorkWhenTxReceiverAddressIsASmartContractCrossShard',
                                        'TestComputeGasProvidedByMiniBlock_ShouldWork',
                                        'TestComputeGasProvidedByMiniBlock_ShouldWorkV1',
                                        'TestComputeGasProvidedByTx_ShouldWorkWhenTxReceiverAddressIsNotASmartContractV1',
                                        'TestComputeGasProvidedByTx_ShouldWorkWhenTxReceiverAddressIsASmartContractInShardV1',
                                        'TestComputeGasProvidedByTx_ShouldWorkWhenTxReceiverAddressIsASmartContractCrossShardV1',
                                        'TestRestoreGasSinceLastReset_ShouldWork',
                                        'TestQualSP218OrdinaryGasEpochProgression',
                                        'TestNewGasComputation_NilEconomicsFeeHandlerShouldErr',
                                        'TestNewGasComputation_NilEnableEpochsHandlerShouldErr',
                                        'TestNewGasComputation_InvalidEnableEpochsHandlerShouldErr',
                                        'TestComputeGasProvidedByTx_ShouldErrWrongTypeAssertion',
                                        'TestComputeGasProvidedByMiniBlock_ShouldErrMissingTransaction',
                                        'TestComputeGasProvidedByMiniBlock_ShouldReturnZeroWhenOneTxIsMissing'],
                              'subject': '9e7ac0b3104fc2f66134b0aed6aa9c68a25abc52'},
 'process/factory/metachain': {'review_sha256': 'fd8693870a9315621051f7bb239b9842b4ce2e4139b5ba8e934d1fc54aa5fcb1',
                               'roots': ['TestNewVMContainerFactory_NilValidatorAccountsDB',
                                         'TestNewVMContainerFactory_NilUserAccountsDB',
                                         'TestNewVMContainerFactory_NilChanceComputer',
                                         'TestNewVMContainerFactory_NilBlockChainHookFails',
                                         'TestNewVMContainerFactory_NilEnableEpochsHandler'],
                               'subject': '0ea49f45293b97a60a104ad98a902c5e8c740218'},
 'process/smartContract/builtInFunctions': {'review_sha256': 'fd8693870a9315621051f7bb239b9842b4ce2e4139b5ba8e934d1fc54aa5fcb1',
                                            'roots': ['TestCreateBuiltInFunctionContainer'],
                                            'subject': '0ea49f45293b97a60a104ad98a902c5e8c740218'},
 'process/sync': {'review_sha256': '9375f6ce958f4d0ec07801fe6ef198bc281c36a361d342921ee3982c9390723d',
                  'roots': ['TestNewShardBootstrap_NilPoolsHolderShouldErr',
                            'TestNewShardBootstrap_NilAccountsDBSyncerShouldErr',
                            'TestNewShardBootstrap_PoolsHolderRetNilOnHeadersShouldErr',
                            'TestNewShardBootstrap_NilProofsPool',
                            'TestNewShardBootstrap_PoolsHolderRetNilOnTxBlockBodyShouldErr',
                            'TestNewShardBootstrap_NilMetaFinalityViewShouldErr',
                            'TestNewShardBootstrap_NilBlockTrackerShouldErr',
                            'TestNewShardBootstrap_NilStoreShouldErr',
                            'TestNewShardBootstrap_NilAppStatusHandlerShouldErr',
                            'TestNewShardBootstrap_NilBlockchainShouldErr',
                            'TestNewShardBootstrap_NilRoundHandlerShouldErr',
                            'TestNewShardBootstrap_NilBlockProcessorShouldErr',
                            'TestNewShardBootstrap_NilHasherShouldErr',
                            'TestNewShardBootstrap_NilMarshalizerShouldErr',
                            'TestNewShardBootstrap_NilForkDetectorShouldErr',
                            'TestNewShardBootstrap_NilRequestHandlerShouldErr',
                            'TestNewShardBootstrap_NilShardCoordinatorShouldErr',
                            'TestNewShardBootstrap_NilAccountsAdapterShouldErr',
                            'TestNewShardBootstrap_NilBlackListHandlerShouldErr',
                            'TestNewShardBootstrap_InvalidProcessTimeShouldErr',
                            'TestNewShardBootstrap_InvalidProcessWaitTimeSupernovaShouldErr',
                            'TestNewShardBootstrap_NilEnableEpochsHandlerShouldErr',
                            'TestNewShardBootstrap_PoolsHolderRetNilOnProofsShouldErr',
                            'TestNewShardBootstrap_MissingStorer',
                            'TestNewShardBootstrap_OkValsShouldWork',
                            'TestBootstrap_GetNodeStateShouldReturnSynchronizedWhenCurrentBlockIsNilAndRoundIndexIsZero',
                            'TestBootstrap_GetHeaderFromPoolShouldReturnHeader',
                            'TestBootstrap_GetTxBodyHavingHashReturnsFromCacherShouldWork',
                            'TestBootstrap_GetTxBodyHavingHashFoundInStorageShouldWork',
                            'TestNewMetaBootstrap_NilPoolsHolderShouldErr',
                            'TestNewMetaBootstrap_NilWatchdogShouldErr',
                            'TestNewMetaBootstrap_NilValidatorDBShouldErr',
                            'TestNewMetaBootstrap_NilValidatorDBSyncerShouldErr',
                            'TestNewMetaBootstrap_NilUserDBSyncerShouldErr',
                            'TestNewMetaBootstrap_PoolsHolderRetNilOnHeadersShouldErr',
                            'TestNewMetaBootstrap_NilProofsPool',
                            'TestNewMetaBootstrap_NilStoreShouldErr',
                            'TestNewMetaBootstrap_NilAppStatusHandlerShouldErr',
                            'TestNewMetaBootstrap_NilBlockchainShouldErr',
                            'TestNewMetaBootstrap_NilRoundHandlerShouldErr',
                            'TestNewMetaBootstrap_NilBlockProcessorShouldErr',
                            'TestNewMetaBootstrap_NilHasherShouldErr',
                            'TestNewMetaBootstrap_NilMarshalizerShouldErr',
                            'TestNewMetaBootstrap_NilForkDetectorShouldErr',
                            'TestNewMetaBootstrap_NilRequestHandlerShouldErr',
                            'TestNewMetaBootstrap_NilShardCoordinatorShouldErr',
                            'TestNewMetaBootstrap_NilAccountsAdapterShouldErr',
                            'TestNewMetaBootstrap_NilBlackListHandlerShouldErr',
                            'TestNewMetaBootstrap_NilNetworkWatcherShouldErr',
                            'TestNewMetaBootstrap_NilBootStorerShouldErr',
                            'TestNewMetaBootstrap_NilMiniblocksProviderShouldErr',
                            'TestNewMetaBootstrap_NilOutportProviderShouldErr',
                            'TestNewMetaBootstrap_NilCurrentEpochProviderShouldErr',
                            'TestNewMetaBootstrap_InvalidProcessTimeShouldErr',
                            'TestNewMetaBootstrap_NilEnableEpochsHandlerShouldErr',
                            'TestNewMetaBootstrap_PoolsHolderRetNilOnProofsShouldErr',
                            'TestNewMetaBootstrap_MissingStorer',
                            'TestNewMetaBootstrap_OkValsShouldWork',
                            'TestMetaBootstrap_GetNodeStateShouldReturnSynchronizedWhenCurrentBlockIsNilAndRoundIndexIsZero',
                            'TestMetaBootstrap_GetHeaderFromPoolShouldReturnHeader',
                            'TestBaseBootstrap_GetOrderedMiniBlocksShouldErrMissingBody',
                            'TestBaseBootstrap_GetOrderedMiniBlocksShouldWork',
                            'TestBaseBootstrap_CleanChannelsDrainsSignalChannel'],
                  'subject': '9e7ac0b3104fc2f66134b0aed6aa9c68a25abc52'},
 'process/sync/trieIterators': {'review_sha256': 'cb12303e4339a6a737426dd6946fe0e807930f64f7d218622fc556626a40aa93',
                                'roots': ['TestNewTrieAccountsIterator',
                                          'TestTokensSuppliesProcessor_HandleTrieAccountIteration',
                                          'TestTokensSuppliesProcessor_SaveSupplies',
                                          'TestTrieAccountsIterator_Process'],
                                'subject': 'c91dbb5bb7d127d8ab7679b6bba5c5a0affb69d3'},
 'state': {'review_sha256': '4892ae168d8006a592cc87d4e168009868a6d7f1ab6be6b33f43d60dd97c3f9c',
           'roots': ['TestQualSP218Z2OrdinaryCodeRecordIncompleteRead',
                     'TestQualSP218OrdinaryWireFieldShortReads',
                     'TestQualSP218Z2CodeGeneratedScalarDisplay',
                     'TestNewAccountsDB',
                     'TestAccountsDB_GetExistingAccountFoundShouldRetAccount',
                     'TestAccountsDB_LoadCodeOkValsShouldWork',
                     'TestAccountsDB_LoadDataWithSomeValuesShouldWork',
                     'TestAccountsDB_IsPruningEnabled',
                     'TestAccountsDB_RootHash',
                     'TestAccountsDB_GetCode',
                     'TestAccountsDB_GetTrie',
                     'TestAccountsDB_Close',
                     'TestAccountsDB_GetAccountFromBytes',
                     'TestAccountsDB_GetAccountFromBytesShouldLoadDataTrie',
                     'TestNewJournalEntryCode_OkParams'],
           'subject': '9e7ac0b3104fc2f66134b0aed6aa9c68a25abc52'},
 'state/accounts': {'review_sha256': '57e345b35246b6b17f8e77dea06ccb840bf835331a918cf1b8ce5dbadd2e2a8c',
                    'roots': ['TestQualSP218Z2OrdinaryUserReportIncompleteRead',
                              'TestQualSP218OrdinaryWireFieldShortReads',
                              'TestQualSP218Z2UserGeneratedScalarDisplay'],
                    'subject': 'ef0c84f3021470730ad0d50018a5dd53bc9e884f'},
 'state/trackableDataTrie': {'review_sha256': '9b2114272494b39f99f71e7ae319b39a90b7f3d47de98ae4ef33a81832afe179',
                             'roots': ['TestQualSP218Z2OrdinaryTrieHolderMissingCollector'],
                             'subject': '875e4da0eca6603789ffa9201991f88a881c6de1'},
 'vm/factory': {'review_sha256': 'fd8693870a9315621051f7bb239b9842b4ce2e4139b5ba8e934d1fc54aa5fcb1',
                'roots': ['TestNewSystemSCFactory_NilSystemEI'],
                'subject': '0ea49f45293b97a60a104ad98a902c5e8c740218'},
 'vm/systemSmartContracts': {'review_sha256': 'c8905193614025bfb5205f88d3d8c67127cd677a03e3678aa0a848032a3f3bb7',
                             'roots': ['TestQualSP218Z2OrdinaryESDTReportIncompleteRead',
                                       'TestQualSP218OrdinaryWireFieldShortReads',
                                       'TestQualSP218Z2ESDTGeneratedScalarDisplay'],
                             'subject': '9e7ac0b3104fc2f66134b0aed6aa9c68a25abc52'}}
NOMINAL_AREA_REVIEWS = {'dblookupext/factory': {'review_sha256': '3a61fc92669a0fbd3bb5ed24d0e91f1d600a665a3c92d1eaadf550a8acdc208f',
                         'roots': ['TestNewHistoryRepositoryFactory',
                                   'TestHistoryRepositoryFactory_CreateShouldCreateDisabledRepository',
                                   'TestHistoryRepositoryFactory_CreateShouldCreateRegularRepository',
                                   'TestHistoryRepositoryFactory_CreateMissingStorersReturnsError'],
                         'subject': 'e49d0aa2237773cb080b6f83e370922d81d0feee'},
 'facade': {'review_sha256': '7cf396b3e2464d60ea625490f077a8283728e491cb23ab28677178b484ce3e8d',
            'roots': ['TestQualSP218Z2OrdinaryLogProjection',
                      'TestQualSP218OrdinaryBlockInfoDisplay',
                      'TestQualSP218OrdinaryBlockInfoOptionalDisplay',
                      'TestQualSP218Z2OrdinaryOutputAccountDisplay'],
            'subject': '612555f6ee5176ff11f7f100b77f9933c41532ef'},
 'factory/processing': {'review_sha256': 'b6f37721aedf4fd3d08eaf53a30845a4e531e07800a5c0d3435872b512043cf5',
                        'roots': ['TestQualSP218Z2OrdinaryReportHolders',
                                  'TestQualSP218Z2OrdinaryOptionalReportHolders'],
                        'subject': '2cbdc4de7a02ca762ba0add333a92528e3ba2dc8'},
 'genesis/process': {'review_sha256': 'bb23f5e46345676043785e98fd7efadd240528244186f80fff42b86a8c2229d6',
                     'roots': ['TestQualSP218Z2OrdinaryIndexMetadata'],
                     'subject': '84b0d962c0ec3d32d080f2536acde89fb73225b3'},
 'outport/process/factory': {'review_sha256': 'a7f630fc71c3ce2dc0a5637faae32e209cf70f62d049d3bf3504766fc7587eb9',
                             'roots': ['TestQualDRWAOrdinaryOutportFactorySelectsTransactionStore',
                                       'TestCheckArgCreateOutportDataProvider',
                                       'TestCreateOutportDataProviderDisabled',
                                       'TestCreateOutportDataProviderError'],
                             'subject': 'e49d0aa2237773cb080b6f83e370922d81d0feee'},
 'process/block/preprocess': {'review_sha256': 'fdede53f9447708a703545689002f3123bd0778e0d160422b3c1c790b0c55f7b',
                              'roots': ['TestNewBlockSizeComputation_WithMockMarshalizerShouldWorkAndComputeValues',
                                        'TestNewBlockSizeComputation_NilMarshalizerShouldErr',
                                        'TestNewBlockSizeComputation_NilBlockSizeThrottlerShouldErr',
                                        'TestNewBlockSizeComputation_MarshalizerFailsShouldErr'],
                              'subject': 'e49d0aa2237773cb080b6f83e370922d81d0feee'},
 'process/coordinator': {'review_sha256': 'c2f2b27efccfbcaa2f93b54597136c9ea93e8f6bc9bca5779c6eeb691ca86945',
                         'roots': ['TestSortedMiniBlockMapKeys'],
                         'subject': '686e00d148faf87bd6d75509e43cc690194f9899'},
 'process/factory/metachain': {'review_sha256': '01ad94630b242db2de27098354a0e2b9174f6cf5d12cc4abba1638463fa1f3d7',
                               'roots': ['TestQualSP225OrdinaryMetaFactoryRetainsConfiguration',
                                         'TestNewVMContainerFactory_NilEconomics',
                                         'TestNewVMContainerFactory_NilNodesConfigProvider',
                                         'TestNewVMContainerFactory_NilHasher',
                                         'TestNewVMContainerFactory_NilMarshalizer',
                                         'TestNewVMContainerFactory_NilSystemConfig',
                                         'TestNewVMContainerFactory_NilGasSchedule',
                                         'TestNewVMContainerFactory_NilShardCoordinator',
                                         'TestNewVMContainerFactory_NilNodesCoordinatorFails',
                                         'TestNewVMContainerFactory_NilPubkeyConverter'],
                               'subject': 'e49d0aa2237773cb080b6f83e370922d81d0feee'},
 'process/factory/shard': {'review_sha256': '50b85bd15992e7fe72752fa5e87b252368c7a6f321a27cad7f296ccbdf3b8d44',
                           'roots': ['TestQualSP218Z2OrdinaryVersionTableOrder'],
                           'subject': '3810142da2d105e2ff8c348da877e6ca1b6a03fe'},
 'process/smartContract': {'review_sha256': 'b114c5187823068816040a29ffac38ee5e25b664c722b749b4ab3bc653fa6710',
                           'roots': ['TestQualSP218Z2OrdinaryTextAdapter'],
                           'subject': '94e9f656195ab4320548f182a1a643156ac616f7'},
 'process/smartContract/builtInFunctions': {'review_sha256': 'b1586b2f8217d032933fb3261e698d890692b4928b108d32b5706a8c711cdb67',
                                            'roots': ['TestQualSP218OrdinaryFactoryMetadata'],
                                            'subject': '46b89dd8f0ae7abe1d7f021a46503959ee609c02'},
 'process/smartContract/hooks': {'review_sha256': '797c84a96affe355a40bcf4ee9667b0f20bc5688537aa6eea2c41e91230e0218',
                                 'roots': ['TestQualSP218Z2OrdinaryDescriptorMetadata'],
                                 'subject': 'e49d0aa2237773cb080b6f83e370922d81d0feee'},
 'process/smartContract/hooks/counters': {'review_sha256': 'bd19f8b0f889dc3f29971a74f4fb688d23219be900b8bc4fc09d71665bdcc199',
                                          'roots': ['TestQualSP218Z2OrdinaryCounterDisplay'],
                                          'subject': 'e49d0aa2237773cb080b6f83e370922d81d0feee'},
 'process/smartContract/processProxy': {'review_sha256': '639819002f3e714c4405ab39f381bf6823df121506705e95834973fd5e98caff',
                                        'roots': ['TestQualSP218OrdinaryProcessorConstruction'],
                                        'subject': '46b89dd8f0ae7abe1d7f021a46503959ee609c02'},
 'process/smartContract/processorV2': {'review_sha256': '9c35c13c08c23a38e1ed0fc2638ab9024cb4ff0199266d8b255fff4f38c0b0b9',
                                       'roots': ['TestQualSP218Z2OrdinaryDiagnosticDisplay'],
                                       'subject': '9747234056ea0cc76b3b681c15530bafa94bdfb3'},
 'process/smartContract/scrCommon': {'review_sha256': '3c743f2b6364ee074e24b7dae1bfcc3bda41df165a0ede0bcc191f266cc3d4fa',
                                     'roots': ['TestQualSP218OrdinaryVMLookup'],
                                     'subject': '46b89dd8f0ae7abe1d7f021a46503959ee609c02'},
 'process/sync': {'review_sha256': '6bd5f53c993c0039311b57fd2ecdf36603cc6639f379a8ec65ce601694e6286d',
                  'roots': ['TestBaseSync_getEpochAndRoundOfCurrentBlockGenesis',
                            'TestBaseSync_getEpochAndRoundOfCurrentBlockHeader'],
                  'subject': 'e49d0aa2237773cb080b6f83e370922d81d0feee'},
 'process/sync/trieIterators': {'review_sha256': 'fcfb1573f463672b444384261aeec9c4734213cea0262108bc66a72b399e6130',
                                'roots': ['TestNewTokensSuppliesProcessor'],
                                'subject': 'e49d0aa2237773cb080b6f83e370922d81d0feee'},
 'process/transaction': {'review_sha256': '37be8cdef621bce3c5d65af48992e6c4438bca17d5a46ec59f14affa8669fc04',
                         'roots': ['TestQualSP218Z2OrdinaryMetadataDisplay'],
                         'subject': 'deb76383a9bfe8bef4af37fb60f6988de18b71f2'},
 'state/trackableDataTrie': {'review_sha256': 'eff6912bef45308e851ae773548db51585196dcd771506599118f348f7ecce57',
                             'roots': ['TestNewTrackableDataTrie', 'TestTrackableDataTrie_SetAndGetDataTrie'],
                             'subject': '95b40492a2a733ce4eb64b96a0c46f5f4503be7e'},
 'vm/factory': {'review_sha256': '13d0d104043ec31a014c0bf75a5d4dd1eff03f1d79d5ddf0cd3d41616928fcfa',
                'roots': ['TestNewSystemSCFactory_GasScheduleChangeShouldWork',
                          'TestNewSystemSCContainer_ShouldWork',
                          'TestSystemSCContainer_LenShouldWork',
                          'TestNewSystemSCFactory_NilNodesCoordinator',
                          'TestNewSystemSCFactory_NilNodesConfigProvider',
                          'TestNewSystemSCFactory_NilMarshalizer',
                          'TestNewSystemSCFactory_NilHasher',
                          'TestNewSystemSCFactory_NilEconomicsData',
                          'TestNewSystemSCFactory_NilSystemScConfig',
                          'TestNewSystemSCFactory_NilPubKeyConverter',
                          'TestNewSystemSCFactory_NilShardCoordinator',
                          'TestNewSystemSCFactory_Ok'],
                'subject': '95b40492a2a733ce4eb64b96a0c46f5f4503be7e'},
 'vm/process': {'review_sha256': 'c46c5b20e13e4920f59183d9e71cd1ae960e247f9504a7d5ac96c692d6d49f99',
                'roots': ['TestQualSP281CLaneCOrdinaryGasSchedule',
                          'TestQualSP281CClaudeOrdinaryLifecycleMethods',
                          'TestNewSystemVM_NilSystemEI',
                          'TestNewSystemVM_NilContainer',
                          'TestNewSystemVM_NilVMType',
                          'TestNewSystemVM_NilGasSchedule',
                          'TestNewSystemVM_Ok'],
                'subject': '95b40492a2a733ce4eb64b96a0c46f5f4503be7e'}}
PARSER_ROOT = 'TestExtractTokenIDAndNonceFromTokenStorageKey'
PARSER_SUBTESTS = ['regular_esdt,_should_work', 'non_fungible,_should_work']
ORDINARY_ERROR_REVIEW = {'fixture_sha256': {'common/qual_sp219_ordinary_pretty_nonfinite_dto_test.go': '8f660f130a7872a7f2943357ac046591edbfababab9691e1751d4ee63a96fc55',
                    'facade/qual_sp218_z2_ordinary_output_display_fallback_test.go': 'e49796f484a6955d77ad4ae3817170371aceacb08c85e164dcd30c93f1eabf26',
                    'node/external/transactionAPI/qual_sp218_z2_ordinary_scr_display_fallback_test.go': '6530248df4476a9b25c1ea6216c724434156d4e08ed9f8761113ce6d8c23ef84',
                    'node/qual_sp218_z2_ordinary_token_display_fallback_test.go': '245c07c0de13aac09dbe28cbf9b5e7ce947aca4c1388bf5ffc2d05bc2d699d59',
                    'process/economics/economicsData_test.go': 'fc0321dc3d6c19a0c003eea9d7c2449eb9a838521218a13bfd8c0caa990852c5'},
 'historical_exact_subject': '30c02479d62c3f467ecf93b85fda73dc1fc411ed',
 'parent': '69bd2e8709c63894b42761552dd1c68c48eff020',
 'parser_child': 'malformed_keys,_should_be_treated_correctly',
 'prior_selector_sha256': 'de9079bce54c51200842ef965b8273b149522079a2976ebe6e00ed0b872acbc4',
 'roots': {'common': ['TestQualSP219OrdinaryPrettyNonfiniteDTO'],
           'facade': ['TestQualSP218Z2OrdinaryOutputDisplayFallback'],
           'node': ['TestQualSP218Z2OrdinaryTokenDisplayFallback'],
           'node/external/transactionAPI': ['TestQualSP218Z2OrdinarySCRDisplayFallback'],
           'process/economics': ['TestNewEconomicsData_NilOrEmptyGasLimitSettingsShouldErr',
                                 'TestNewEconomicsData_InvalidMaxGasLimitPerBlockShouldErr',
                                 'TestNewEconomicsData_InvalidMaxGasLimitPerMiniBlockShouldErr',
                                 'TestNewEconomicsData_InvalidMaxGasLimitPerMetaBlockShouldErr',
                                 'TestNewEconomicsData_InvalidMaxGasLimitPerMetaMiniBlockShouldErr',
                                 'TestNewEconomicsData_InvalidMaxGasLimitPerTxShouldErr',
                                 'TestNewEconomicsData_InvalidMinGasPriceShouldErr',
                                 'TestNewEconomicsData_InvalidMinGasLimitShouldErr',
                                 'TestNewEconomicsData_InvalidGasPriceModifierShouldErr',
                                 'TestNewEconomicsData_InvalidExtraGasLimitGuardedTxShouldErr',
                                 'TestNewEconomicsData_InvalidMaxGasHigherFactorAccepted',
                                 'TestNewEconomicsData_MaxGasLimitPerBlockLowerThanMinGasLimitShouldErr',
                                 'TestNewEconomicsData_MaxGasLimitPerMiniBlockLowerThanMinGasLimitShouldErr',
                                 'TestNewEconomicsData_MaxGasLimitPerMetaBlockLowerThanMinGasLimitShouldErr',
                                 'TestNewEconomicsData_MaxGasLimitPerMetaMiniBlockLowerThanMinGasLimitShouldErr',
                                 'TestNewEconomicsData_MaxGasLimitPerTxLowerThanMinGasLimitShouldErr',
                                 'TestNewEconomicsData_InvalidGasPerDataByteShouldErr',
                                 'TestNewEconomicsData_InvalidMaxGasPriceSetGuardianShouldErr',
                                 'TestNewEconomicsData_InvalidGenesisTotalSupplyShouldErr',
                                 'TestEconomicsData_SetStatusHandler']},
 'scope': 'ordinary config and detached display error handling; no operational or security scenarios'}
REPRESENTATION_PROPOSALS = '93cb41c79cf6bd56e56388ed01524e62f85fb5094f12f7153d78659113a4efb3'
MODES = ('normal', 'race')
COMMON_ROOTS = ['TestComputeTokenIdentifier', 'TestExtractTokenAndNonce'] + ['TestParseQuantityOperationsESDT/ESDTLocalMint',
 'TestParseQuantityOperationsESDT/ESDTLocalMintNotEnoughArguments',
 'TestParseQuantityOperationsNFT/ESDTNFTCreate',
 'TestParseQuantityOperationsNFT/ESDTNFTAddQuantity',
 'TestParseQuantityOperationsNFT/ESDTNFTAddQuantityNotEnoughArguments',
 'TestParseBlockingOperationESDT/ESDTMetadataUpdate',
 'TestParseBlockingOperationESDT/ESDTModifyCreator']


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def locked_json(root, name, digest):
    raw = (root / name).read_bytes()
    require(report.sha(raw) == digest, 'reviewed_manifest_digest_mismatch')
    return json.loads(raw)


def selector_lock(root, selectors):
    """Check exact reviewed nominal selector file bytes; no new test discovery."""
    try:
        require(selectors['review_sha256'] == RACE_REVIEW and selectors['census_sha256'] == NODE_CENSUS,
                'selector_review_mismatch')
        files = selectors['files']
        require(bool(files), 'empty_selector_lock')
        for name, digest in files.items():
            path = Path(name)
            require(not path.is_absolute() and '..' not in path.parts, 'invalid_selector_path')
            source = root / path
            require(source.is_file() and not source.is_symlink() and source.resolve().is_relative_to(root.resolve())
                    and report.sha(source.read_bytes()) == digest, 'selector_source_mismatch')
        packages = selectors['packages']
        roots = {}
        for p in packages:
            selected = p['roots']
            if p['package'] in NOMINAL_AREA_REVIEWS:
                require(selectors.get('nominal_area_reviews') == NOMINAL_AREA_REVIEWS and
                        selected == NOMINAL_AREA_REVIEWS[p['package']]['roots'], 'invalid_nominal_area_selector')
            elif p['package'] in REPORT_PACKAGE_ROOTS and 'report_reviews' in selectors:
                extra = p.get('supplemental_roots', [])
                require(selectors['report_reviews'] == REPORT_REVIEWS and
                        isinstance(extra, list) and len(selected) + len(extra) == REPORT_PACKAGE_ROOTS[p['package']] and
                        (p['package'] != 'node' or len(selected) == 3),
                        'invalid_report_selector')
                selected = selected + extra
            elif p['package'] in CODEC_REVIEWS and 'codec_reviews' in selectors:
                extra = p.get('supplemental_roots', [])
                require(selectors['codec_reviews'] == CODEC_REVIEWS and
                        isinstance(extra, list) and len(selected) + len(extra) == CODEC_REVIEWS[p['package']]['roots'] and
                        (p['package'] != 'dblookupext/esdtSupply' or len(selected) == 2),
                        'invalid_codec_selector')
                selected = selected + extra
            elif 'supplemental_roots' in p:
                extra = p['supplemental_roots']
                require(p['package'] == 'vm/systemSmartContracts' and
                        selectors.get('esdt_review_sha256') == ESDT_REVIEW and
                        selectors.get('esdt_review_subject') == ESDT_SUBJECT and
                        isinstance(extra, list) and len(extra) == 22 and len(selected) == 2,
                        'invalid_esdt_selector')
                selected = selected + extra
            if 'telemetry_roots' in p:
                extra = p['telemetry_roots']
                require(p['package'] == 'state' and selectors.get('format_reviews') == FORMAT_REVIEWS and
                        isinstance(extra, list) and len(extra) == FORMAT_REVIEWS['snapshot']['roots'],
                        'invalid_telemetry_selector')
                selected = selected + extra
            if 'display_roots' in p:
                extra = p['display_roots']
                require(p['package'] == 'common' and selectors.get('format_reviews') == FORMAT_REVIEWS and
                        p['roots'] == [PARSER_ROOT] and p.get('subtests') == PARSER_SUBTESTS and
                        isinstance(extra, list) and len(extra) == FORMAT_REVIEWS['header']['roots'],
                        'invalid_display_selector')
                selected = selected + extra
            if 'ordinary_error_review' in selectors:
                require(selectors['ordinary_error_review'] == ORDINARY_ERROR_REVIEW
                        and p.get('ordinary_error_roots') == ORDINARY_ERROR_REVIEW['roots'].get(p['package']),
                        'missing_or_changed_ordinary_error_extension')
            if 'ordinary_error_roots' in p:
                require(selectors.get('ordinary_error_review') == ORDINARY_ERROR_REVIEW
                        and p['ordinary_error_roots'] == ORDINARY_ERROR_REVIEW['roots'].get(p['package'])
                        and not set(selected) & set(p['ordinary_error_roots']), 'invalid_ordinary_error_extension')
                selected = selected + p['ordinary_error_roots']

            native = p.get('ordinary_native_esdt_roots')
            if 'ordinary_native_esdt_review' in selectors or native is not None:
                require(selectors.get('ordinary_native_esdt_review') == NATIVE_ESDT_REVIEW
                        and native == (NATIVE_ESDT_REVIEW['roots'] if p['package'] == NATIVE_ESDT_REVIEW['package'] else None),
                        'invalid_ordinary_native_esdt_selection')
            if native is not None:
                require(not set(selected) & set(native), 'overlap_ordinary_native_esdt_roots')
                selected = selected + native
            extension = CONFIG_REPORT_REVIEW.get(p['package'])
            added = p.get('ordinary_config_report_roots')
            if 'ordinary_config_report_review' in selectors or added is not None:
                require(selectors.get('ordinary_config_report_review') == CONFIG_REPORT_REVIEW
                        and added == (extension['roots'] if extension else None),
                        'invalid_config_report_selection')
            if added is not None:
                require(not set(selected) & set(added), 'overlap_config_report_roots')
                selected = selected + added
            roots[report.NODE + '/' + p['package']] = selected
        require(len(roots) == len(packages) and all(v and len(set(v)) == len(v) and
                    all(re.fullmatch(r'Test[A-Za-z0-9_]+', n) for n in v) for v in roots.values()), 'invalid_selector_roster')
        for p in packages:
            if 'subtests' in p or (p['package'] == 'common' and PARSER_ROOT in p['roots']):
                require(p['package'] == 'common' and p['roots'] == [PARSER_ROOT] and
                        p.get('subtests') == PARSER_SUBTESTS and selectors.get('parser_review_sha256') == PARSER_REVIEW and
                        selectors.get('parser_review_subject') == PARSER_SUBJECT, 'invalid_parser_selector')
                children = PARSER_SUBTESTS.copy()
                if 'ordinary_error_roots' in p:
                    require(p.get('ordinary_error_parser_child') == ORDINARY_ERROR_REVIEW['parser_child'],
                            'invalid_ordinary_error_parser_child')
                    children.append(p['ordinary_error_parser_child'])
                roots[report.NODE + '/common'] = [PARSER_ROOT + '/' + child for child in children] + p.get('display_roots', []) + p.get('ordinary_error_roots', []) + p.get('ordinary_config_report_roots', [])
        return roots, True
    except (OSError, ValueError, KeyError, TypeError):
        return {}, False


def metadata_blocks(row, pkg):
    if row['status'] != 'metadata_present':
        return None
    result = {}
    for file, a, b, c, d, width in row['blocks']:
        require(report.package(file) == pkg and file in row['sources'] and type(width) is int and width >= 0,
                'invalid_compiler_block')
        key = report.coordinate(file, (a, b), (c, d), allow_empty=width == 0)
        require(key not in result, 'duplicate_compiler_block')
        result[key] = width
    return result


def match_function(fn, row, blocks):
    if blocks is None:
        return 'compiler_census_unavailable', {}
    file, span = fn['profile_file'], fn['span']
    if row['sources'].get(file) != fn['source_sha256']:
        return 'reviewed_source_mismatch', {}
    start, end = tuple(span[:2]), tuple(span[2:])
    expected = {(file, tuple(b['start']), tuple(b['end'])): b['statements'] for b in fn['blocks']}
    # Verify the whole reviewed function's positive compiler-block set, not just its intersection.
    actual = {key: width for key, width in blocks.items() if key[0] == file and width > 0
              and key[1] < end and start < key[2]}
    if expected != actual:
        return 'reviewed_compiler_blocks_mismatch', {}
    return 'reviewed_source_bound', expected


def scope_status(module, mode, pkg, race_roots, race_verified, common_verified, direct_normal=False):
    if module == 'common':
        return ('reviewed_nominal_selector' if common_verified else 'common_source_lock_unverified')
    if mode == 'normal' and not direct_normal:
        return 'reviewed_direct_blocks_primary_mixed_profile'
    if not race_verified:
        return 'node_direct_selector_lock_unverified' if mode == 'normal' else 'race_selector_lock_unverified'
    return 'reviewed_nominal_selector' if pkg in race_roots else 'no_admitted_nominal_selector'


def reconcile(compiler, roster, node, common, race_roots, race_verified, common_roots=None, direct_normal=False):
    """Only the reviewed function manifests grant attribution; all else remains unreviewed."""
    packages = roster['node'] + roster['common']
    require(len(set(packages)) == len(packages), 'duplicate_roster_package')
    require(compiler['schema'] == 'provisional-compiler-roster-v1' and set(compiler['mode']) == set(MODES),
            'invalid_compiler_manifest')
    # Reuse the existing static review's strict coordinates, spans, width and duplicate checks.
    report.census(node, roster['node'])
    report.census(common, roster['common'])
    templates = node + common
    expected_total = sum(b['statements'] for fn in templates for b in fn['blocks'])
    common_verified = (compiler.get('common_module_verified') is True and compiler.get('common_effective_commit') == report.PIN
                       and compiler.get('common_archive_sum') == report.SUM and compiler.get('common_go_mod_sum') == report.MOD_SUM)
    result = {'schema': 'ordinary-reviewed-block-attribution-v1', 'subject': compiler['subject'], 'status': 'NOT_EVALUATED',
              'scope': 'existing reviewed direct ordinary-only subset; unresolved compiler blocks are not ordinary attribution',
              'reviewed_template_statements': expected_total, 'full_ordinary_only_denominator': None,
              'node_race_selector_lock_verified': race_verified, 'common_effective_module_lock_verified': common_verified,
              'normal_measurement': 'direct_selected' if direct_normal else 'primary_mixed',
              'modes': {}}
    for mode in MODES:
        ml = compiler['mode'][mode]
        require(set(ml) == set(packages), 'compiler_roster_mismatch')
        rows = []
        for pkg in packages:
            module = 'node' if pkg in roster['node'] else 'common'
            row = ml[pkg]
            blocks = metadata_blocks(row, pkg)
            functions = []
            reviewed_keys = {}
            producer = scope_status(module, mode, pkg, race_roots, race_verified, common_verified, direct_normal)
            common_selected = module == 'common' and any(report.package(fn['profile_file']) == pkg for fn in common)
            if module == 'common' and common_verified and not common_selected:
                producer = 'no_admitted_nominal_selector'
            nominal_roots = ((COMMON_ROOTS if common_roots is None else common_roots.get(pkg, [])) if common_verified and common_selected else []) if module == 'common' else (race_roots.get(pkg, []) if race_verified else [])
            for fn in templates:
                if report.package(fn['profile_file']) != pkg:
                    continue
                status, verified = match_function(fn, row, blocks)
                if module == 'common' and not common_verified:
                    status, verified = 'common_source_lock_unverified', {}
                require(not reviewed_keys.keys() & verified.keys(), 'duplicate_reviewed_block')
                reviewed_keys.update(verified)
                functions.append({'name': fn['name'], 'source': fn['source'], 'profile_file': fn['profile_file'],
                                  'source_sha256': fn['source_sha256'], 'span': fn['span'], 'status': status,
                                  'reviewed_blocks': fn['blocks'] if verified else None,
                                  'review_template_statements': sum(b['statements'] for b in fn['blocks'])})
            reviewed = sum(reviewed_keys.values())
            expected = sum(fn['review_template_statements'] for fn in functions)
            compiler_statements = sum(blocks.values()) if blocks is not None else None
            positive_blocks = sum(width > 0 for width in blocks.values()) if blocks is not None else None
            if blocks is None:
                status = 'compiler_census_unavailable'
            elif not functions:
                status = 'unreviewed'
            elif reviewed == expected:
                status = 'reviewed_subset_only'
            else:
                status = 'reviewed_subset_partial_or_unbound'
            rows.append({'package': pkg, 'status': status, 'producer_scope': producer if functions else 'unreviewed',
                         'nominal_selector_provenance': ({'roots': nominal_roots, 'producer_modes': list(MODES) if module == 'common' or direct_normal else ['race']}
                                                        if functions and nominal_roots else None),
                         'compiler_statements_mixed': compiler_statements,
                         'compiler_blocks_mixed': len(blocks) if blocks is not None else None,
                         'compiler_zero_statement_blocks': len(blocks) - positive_blocks if blocks is not None else None,
                         'unresolved_mixed_positive_blocks': positive_blocks - len(reviewed_keys) if blocks is not None else None,
                         'review_template_statements': expected or None,
                         'reviewed_source_bound_statements': reviewed or None,
                         'reviewed_source_bound_blocks': len(reviewed_keys) or None,
                         'unresolved_mixed_statements': compiler_statements - reviewed if blocks is not None else None,
                         'functions': functions})
        verified_rows = [r for r in rows if r['reviewed_source_bound_statements'] is not None]
        nominal = [r for r in verified_rows if r['producer_scope'] == 'reviewed_nominal_selector']
        nominal_provenance = [r for r in verified_rows if r['nominal_selector_provenance'] is not None]
        producer_rows = [r for r in verified_rows if r['producer_scope'] in
                         ('reviewed_nominal_selector', 'reviewed_direct_blocks_primary_mixed_profile')]
        sumv = lambda selected: sum(r['reviewed_source_bound_statements'] for r in selected)
        census_rows = [r for r in rows if r['compiler_blocks_mixed'] is not None]
        known = lambda key: sum(r[key] for r in census_rows) if census_rows else None
        result['modes'][mode] = {'packages': rows, 'packages_requested': len(rows), 'packages_with_reviewed_subset': len(verified_rows),
                                 'packages_with_compiler_census': len(census_rows),
                                 'packages_without_compiler_census': len(rows) - len(census_rows),
                                 'known_compiler_blocks_mixed': known('compiler_blocks_mixed'),
                                 'known_compiler_zero_statement_blocks': known('compiler_zero_statement_blocks'),
                                 'known_compiler_statements_mixed': known('compiler_statements_mixed'),
                                 'known_unresolved_mixed_positive_blocks': known('unresolved_mixed_positive_blocks'),
                                 'known_unresolved_mixed_statements': known('unresolved_mixed_statements'),
                                 'packages_without_reviewed_subset': len(rows) - len(verified_rows),
                                 'reviewed_source_bound_functions': sum(fn['status'] == 'reviewed_source_bound' for r in rows for fn in r['functions']),
                                 'reviewed_source_bound_blocks': sum(r['reviewed_source_bound_blocks'] for r in verified_rows),
                                 'reviewed_source_bound_statements': sumv(verified_rows),
                                 'existing_producer_scope_statements': sumv(producer_rows),
                                 'reviewed_nominal_provenance_statements': sumv(nominal_provenance),
                                 'explicit_nominal_selector_scope_statements': sumv(nominal)}
    return result


def representation_proposals(compiler, roster, reviewed, proposals, common_verified):
    """Source-bind detached DTO proposals without admitting attribution or counters."""
    packages = roster['node'] + roster['common']
    require(proposals['schema'] == 'detached-token-representation-proposals-v1', 'invalid_proposal_schema')
    functions = proposals['functions']
    # Check proposed blocks against each other and all prior reviewed templates, including unbound rows.
    report.census(reviewed + functions, packages)
    if functions:
        report.census(functions, packages)
    result = {'status': 'PROPOSED_NOT_ADMITTED' if functions else 'NO_PENDING_PROPOSALS', 'coverage': None, 'ordinary_only_denominator': None,
              'modes': {}}
    for mode in MODES:
        rows = []
        for fn in functions:
            pkg = report.package(fn['profile_file'])
            row = compiler['mode'][mode][pkg]
            status, bound = match_function(fn, row, metadata_blocks(row, pkg))
            if pkg in roster['common'] and not common_verified:
                status, bound = 'common_source_lock_unverified', {}
            rows.append({**fn, 'status': 'proposed_source_bound' if bound else status,
                         'source_bound_blocks': len(bound) if bound else None,
                         'source_bound_statements': sum(bound.values()) if bound else None})
        matched = [r for r in rows if r['source_bound_blocks'] is not None]
        result['modes'][mode] = {
            'functions': rows, 'proposed_functions': len(rows), 'source_bound_functions': len(matched),
            'known_source_bound_blocks': sum(r['source_bound_blocks'] for r in matched) if matched else None,
            'known_source_bound_statements': sum(r['source_bound_statements'] for r in matched) if matched else None,
        }
    return result


def build(root, compiler, compiler_sha, roster, direct_normal=False):
    directory = root / '.github/coverage/ordinary'
    node = locked_json(directory, 'node-direct-r25.json', NODE_CENSUS)
    common = locked_json(directory, 'common-direct/census.json', COMMON_CENSUS)
    require(common['common_commit'] == report.PIN, 'reviewed_common_pin_mismatch')
    selectors = locked_json(directory, 'node-direct-race/selectors-r28.json', RACE_SELECTORS)
    roots, verified = selector_lock(root, selectors)
    common_roots = ({report.COMMON + '/parsers/dataField': COMMON_ROOTS,
                     **{r['package']: r['names'] for r in common['package_reviews']}}
                    if 'package_reviews' in common else None)
    value = reconcile(compiler, roster, node['functions'], common['functions'], roots, verified, common_roots, direct_normal)
    proposals = locked_json(directory / 'standard-token', 'representation-proposals.json', REPRESENTATION_PROPOSALS)
    # Preserve the historical proposal manifest. Transfer only the two explicitly
    # reviewed log DTO functions, requiring the complete proposal identity to match.
    promoted = []
    if common_roots is not None and 'TestNewEntryForNFT' in common_roots.get(report.COMMON + '/builtInFunctions', []):
        for fn in proposals['functions']:
            if fn['profile_file'] == report.COMMON + '/builtInFunctions/logsAndEvents.go' and fn['name'] in (
                    'addESDTEntryInVMOutput', 'newEntryForESDT'):
                require(fn in common['functions'], 'promoted_proposal_identity_mismatch')
                promoted.append(fn)
        require(len(promoted) == 2, 'promoted_proposal_roster_mismatch')
    pending = {**proposals, 'functions': [fn for fn in proposals['functions'] if fn not in promoted]}
    value['detached_representation_proposals'] = representation_proposals(
        compiler, roster, node['functions'] + common['functions'], pending,
        value['common_effective_module_lock_verified'])
    value['detached_representation_proposals']['manifest_sha256'] = REPRESENTATION_PROPOSALS
    value['detached_representation_proposals']['promoted_to_reviewed_functions'] = promoted
    value.update(compiler_manifest_sha256=compiler_sha, reviewed_node_template_sha256=NODE_CENSUS,
                 reviewed_common_template_sha256=COMMON_CENSUS, reviewed_race_selector_sha256=RACE_SELECTORS,
                 reviewed_race_selector_review_sha256=RACE_REVIEW,
                 common_nominal_roots=COMMON_ROOTS, common_package_nominal_roots=common_roots)
    return value
