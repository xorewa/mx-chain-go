"""Optional producer for independently reviewed R28, nominal parser and generated representation selections."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys


HERE = Path(__file__).resolve().parent
MODULE = "github.com/multiversx/mx-chain-go"
REVIEW = "8bd94f4dd795da74a2522c6d5b006bca1310fa352c9d1b1c818b678f449b7554"
SELECTORS = "c497c266310410d1a27d4f2cf7b1dbf34950b345124d45302ed39f38fc220802"
PARSER_REVIEW = "6096870baaedec4ab50daf5fb165ebdbe6c19bc1765e9652ebb3d895faceda8b"
PARSER_SUBJECT = "4db4bbceea037c233454a887484ce358c2c376c3"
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
PARSER_ROOT = "TestExtractTokenIDAndNonceFromTokenStorageKey"
PARSER_SUBTESTS = ["regular_esdt,_should_work", "non_fungible,_should_work"]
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
ROOT_NAME = re.compile(r"Test[A-Za-z0-9_]+\Z")
PACKAGE_NAME = re.compile(r"[A-Za-z0-9_]+(?:/[A-Za-z0-9_]+)*\Z")
LOCATION = re.compile(r"([^:]+):(\d+)\.(\d+),(\d+)\.(\d+)\Z")
GO_FILE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*\.go\Z")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def offline_env():
    env = os.environ.copy()
    env.update(GOPROXY="off", GONOPROXY="none", GOSUMDB="off", GOVCS="*:off",
               GOTOOLCHAIN="local", GOENV="off", GOWORK="off",
               GOFLAGS="-mod=readonly -buildvcs=false", GOTELEMETRY="off")
    return env


def validate_files(root, files):
    require(isinstance(files, dict) and files, "missing reviewed source bindings")
    for name, expected in files.items():
        path = Path(name)
        require(not path.is_absolute() and ".." not in path.parts and
                (path.suffix == ".go" or name in ("go.mod", "go.sum", "cmd/node/config/economics.toml", "cmd/node/config/gasSchedules/gasScheduleV3.toml")) and path.as_posix() == name,
                "invalid reviewed source path")
        source = root / path
        require(source.is_file() and source.resolve().is_relative_to(root.resolve()) and
                digest(source.read_bytes()) == expected, "reviewed source changed or unavailable")


def selector_args(package, roots, profile, subtests=None, mode="race"):
    require(mode in ("normal", "race"), "invalid coverage run mode")
    require(PACKAGE_NAME.fullmatch(package) and roots and
            len(set(roots)) == len(roots) and all(ROOT_NAME.fullmatch(root) for root in roots),
            "invalid exact root selection")
    pattern = "^(" + "|".join(sorted(roots)) + ")$"
    if subtests is not None or (package == "common" and PARSER_ROOT in roots):
        require(package == "common" and roots == [PARSER_ROOT] and subtests in (PARSER_SUBTESTS, PARSER_SUBTESTS + [ORDINARY_ERROR_REVIEW["parser_child"]]),
                "only reviewed parser subtests are allowed")
        pattern += "/^(" + "|".join(sorted(subtests)) + ")$"
    return ["go", "test", "-json", "-count=1"] + (["-race"] if mode == "race" else []) + ["-covermode=atomic",
            f"-coverprofile={profile}", "-run", pattern, "./" + package]


def verify_events(raw, package, roots, subtests=None):
    expected = set(roots)
    exact_tests = None
    if subtests is not None:
        selector_args(package, roots, Path("unused.cover"), subtests)
        exact_tests = expected | {roots[0] + "/" + child for child in subtests}
    runs, passes = set(), set()
    all_runs, all_passes = set(), set()
    package_passes = 0
    for line in raw.splitlines():
        event = json.loads(line)
        require(isinstance(event, dict), "invalid test event")
        action, test = event.get("Action"), event.get("Test")
        if test is not None:
            require(isinstance(test, str), "invalid test event name")
            root = test.split("/", 1)[0]
            require(event.get("Package") == MODULE + "/" + package and root in expected,
                    "unexpected test event")
            require(exact_tests is None or test in exact_tests, "unexpected selected subtest")
            require(action not in {"fail", "skip"}, "selected test did not pass")
            if action == "run":
                require(test not in all_runs, "duplicate test run")
                all_runs.add(test)
            if action == "pass":
                require(test not in all_passes, "duplicate test pass")
                all_passes.add(test)
            if test == root and action == "run":
                require(root not in runs, "duplicate root run")
                runs.add(root)
            if test == root and action == "pass":
                require(root not in passes, "duplicate root pass")
                passes.add(root)
        elif event.get("Package") == MODULE + "/" + package:
            require(action != "fail", "selected package did not pass")
            if action == "pass":
                package_passes += 1
    require(runs == expected == passes and all_runs == all_passes and package_passes == 1,
            "incomplete exact root events")
    require(exact_tests is None or all_runs == exact_tests, "incomplete exact subtest events")


def profile_blocks(raw, package):
    lines = raw.decode("utf-8").splitlines()
    require(lines and lines[0] == "mode: atomic" and len(lines) > 1, "missing atomic profile")
    prefix = MODULE + "/" + package + "/"
    blocks = {}
    for line in lines[1:]:
        location, weight, hits = line.rsplit(" ", 2)
        match = LOCATION.fullmatch(location)
        require(match is not None, "invalid profile coordinate")
        filename, *coords = match.groups()
        points = tuple(map(int, coords))
        require(filename.startswith(prefix) and GO_FILE.fullmatch(filename[len(prefix):]) and
                min(points) > 0 and points[:2] <= points[2:], "unexpected profile file or coordinate")
        require(weight.isdecimal() and hits.isdecimal(), "invalid profile statement or hit count")
        n, count = int(weight), int(hits)
        if location in blocks:
            old_n, old_count = blocks[location]
            require(n == old_n, "inconsistent duplicate profile coordinate")
            count += old_count
        blocks[location] = n, count
    return blocks


def run_package(root, raw_dir, package, roots, subtests=None, mode="race"):
    # Raw output remains in the unuploaded input directory. Never print test output.
    prefix = raw_dir / package.replace("/", "_")
    profile = prefix.with_suffix(".cover")
    completed = subprocess.run(selector_args(package, roots, profile, subtests, mode), cwd=root,
                               env=offline_env(), capture_output=True, check=False)
    prefix.with_suffix(".stdout").write_bytes(completed.stdout)
    prefix.with_suffix(".stderr").write_bytes(completed.stderr)
    require(completed.returncode == 0, "selected nominal package tests failed")
    verify_events(completed.stdout, package, roots, subtests)
    return profile_blocks(profile.read_bytes(), package)


def effective_roots(reviewed, package):
    roots = package["roots"]
    name = package["package"]
    if name in NOMINAL_AREA_REVIEWS:
        require(reviewed.get("nominal_area_reviews") == NOMINAL_AREA_REVIEWS and
                roots == NOMINAL_AREA_REVIEWS[name]["roots"], "invalid reviewed nominal area selection")
        return roots
    if name in REPORT_PACKAGE_ROOTS and "report_reviews" in reviewed:
        extra = package.get("supplemental_roots", [])
        require(reviewed["report_reviews"] == REPORT_REVIEWS and
                isinstance(extra, list) and len(roots) + len(extra) == REPORT_PACKAGE_ROOTS[name] and
                (name != "node" or len(roots) == 3),
                "invalid reviewed reporting selection")
        return roots + extra
    if name in CODEC_REVIEWS and "codec_reviews" in reviewed:
        extra = package.get("supplemental_roots", [])
        require(reviewed["codec_reviews"] == CODEC_REVIEWS and
                isinstance(extra, list) and len(roots) + len(extra) == CODEC_REVIEWS[name]["roots"] and
                (name != "dblookupext/esdtSupply" or len(roots) == 2),
                "invalid reviewed codec selection")
        return roots + extra
    if "supplemental_roots" not in package:
        return roots
    extra = package["supplemental_roots"]
    require(name == "vm/systemSmartContracts" and
            reviewed.get("esdt_review_sha256") == ESDT_REVIEW and
            reviewed.get("esdt_review_subject") == ESDT_SUBJECT and
            isinstance(extra, list) and len(extra) == 22 and len(roots) == 2,
            "invalid reviewed ESDT selection")
    return roots + extra


def selection_groups(reviewed, package):
    """Retain the exact parser children, independent of ordinary display roots."""
    name = package["package"]
    roots = effective_roots(reviewed, package)
    subtests = package.get("subtests")
    if "telemetry_roots" in package:
        extra = package["telemetry_roots"]
        require(name == "state" and reviewed.get("format_reviews") == FORMAT_REVIEWS
                and isinstance(extra, list) and len(extra) == FORMAT_REVIEWS["snapshot"]["roots"]
                and not set(roots) & set(extra), "invalid reviewed telemetry selection")
        roots = roots + extra
    groups = [(roots, subtests)]
    if "display_roots" in package:
        extra = package["display_roots"]
        require(name == "common" and reviewed.get("format_reviews") == FORMAT_REVIEWS
                and roots == [PARSER_ROOT] and subtests == PARSER_SUBTESTS
                and isinstance(extra, list) and len(extra) == FORMAT_REVIEWS["header"]["roots"]
                and not set(roots) & set(extra), "invalid reviewed display selection")
        groups.append((extra, None))
    if "ordinary_error_review" in reviewed:
        require(reviewed["ordinary_error_review"] == ORDINARY_ERROR_REVIEW
                and package.get("ordinary_error_roots") == ORDINARY_ERROR_REVIEW["roots"].get(name),
                "missing or changed ordinary error extension")
    if "ordinary_error_roots" in package:
        require(reviewed.get("ordinary_error_review") == ORDINARY_ERROR_REVIEW
                and package["ordinary_error_roots"] == ORDINARY_ERROR_REVIEW["roots"].get(name),
                "invalid ordinary error root extension")
        added = package["ordinary_error_roots"]
        prior, child = groups[-1]
        require(not set(prior) & set(added) and child is None, "overlapping ordinary error roots")
        groups[-1] = (prior + added, None)
        if name == "common":
            require(package.get("ordinary_error_parser_child") == ORDINARY_ERROR_REVIEW["parser_child"],
                    "invalid ordinary error parser child")
            groups[0] = (roots, subtests + [package["ordinary_error_parser_child"]])

    native = package.get("ordinary_native_esdt_roots")
    if "ordinary_native_esdt_review" in reviewed or native is not None:
        require(reviewed.get("ordinary_native_esdt_review") == NATIVE_ESDT_REVIEW
                and native == (NATIVE_ESDT_REVIEW["roots"] if name == NATIVE_ESDT_REVIEW["package"] else None),
                "invalid ordinary inherited ESDT selection")
    if native is not None:
        prior, child = groups[-1]
        require(child is None and not set(prior) & set(native), "overlap in ordinary inherited ESDT roots")
        groups[-1] = (prior + native, None)

    extension = CONFIG_REPORT_REVIEW.get(name)
    added = package.get("ordinary_config_report_roots")
    if "ordinary_config_report_review" in reviewed or added is not None:
        require(reviewed.get("ordinary_config_report_review") == CONFIG_REPORT_REVIEW
                and added == (extension["roots"] if extension else None),
                "invalid ordinary configuration/report selection")
    if added is not None:
        prior, child = groups[-1]
        require(child is None and not set(prior) & set(added), "overlap in config/report roots")
        groups[-1] = (prior + added, None)
    return groups


def join_package_groups(first, second):
    # Separate nominal groups of one package must have the same compiler shape.
    require(first.keys() == second.keys(), "incompatible package profile coordinates")
    result = {}
    for key, (width, hits) in first.items():
        other_width, other_hits = second[key]
        require(width == other_width, "incompatible package profile width")
        result[key] = width, max(hits, other_hits)
    return result


def produce(root, output, reviewed, subject, runner=None, mode="race"):
    require(mode in ("normal", "race"), "invalid coverage run mode")
    if runner is None:
        def runner(*args, **kwargs):
            return run_package(*args, mode=mode, **kwargs)
    validate_files(root, reviewed["files"])
    census = root / ".github/coverage/ordinary/node-direct-r25.json"
    require(digest(census.read_bytes()) == reviewed["census_sha256"], "reviewed census changed")
    packages = reviewed["packages"]
    require(len({p["package"] for p in packages}) == len(packages), "duplicate selected package")
    # Validate all exact selectors before executing any selected test.
    for p in packages:
        for roots, subtests in selection_groups(reviewed, p):
            selector_args(p["package"], roots, Path("unused.cover"), subtests)
    output.mkdir(parents=True, exist_ok=False)
    raw_dir = output / "raw"
    raw_dir.mkdir()
    combined = {}
    for p in packages:
        package_blocks = None
        for i, (roots, subtests) in enumerate(selection_groups(reviewed, p)):
            group_dir = raw_dir
            if i:
                group_dir = raw_dir / (p["package"].replace("/", "_") + "_group_" + str(i))
                group_dir.mkdir()
            args = (root, group_dir, p["package"], roots)
            blocks = runner(*args, subtests=subtests) if subtests is not None else runner(*args)
            package_blocks = blocks if package_blocks is None else join_package_groups(package_blocks, blocks)
        require(not combined.keys() & package_blocks.keys(), "overlapping package profile coordinates")
        combined.update(package_blocks)
    require(combined, "no selected profile blocks")
    data = ("mode: atomic\n" + "".join(f"{key} {n} {hits}\n" for key, (n, hits) in sorted(combined.items()))).encode()
    profile = output / "coverage.out"
    profile.write_bytes(data)
    # Write the receipt last; incomplete generation cannot be accepted by the reader.
    receipt = {"run_mode": mode, "subject": subject,
               "selector_review_sha256": reviewed["review_sha256"],
               "selector_manifest_sha256": SELECTORS,
               "census_sha256": reviewed["census_sha256"],
               "profile_sha256": digest(data), "test_exit": 0}
    (output / "provenance.json").write_text(json.dumps(receipt, indent=2) + "\n")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True,
                        help="new current-attempt input directory")
    parser.add_argument("--mode", choices=("normal", "race"), default="race")
    args = parser.parse_args(argv)
    try:
        root = Path.cwd()
        require(args.output.is_absolute(), "expected absolute current-attempt output")
        raw = (HERE / "selectors-r28.json").read_bytes()
        require(digest(raw) == SELECTORS, "reviewed selector manifest changed")
        reviewed = json.loads(raw)
        require(reviewed["review_sha256"] == REVIEW and reviewed["parser_review_sha256"] == PARSER_REVIEW and
                reviewed["parser_review_subject"] == PARSER_SUBJECT and
                reviewed["codec_reviews"] == CODEC_REVIEWS and reviewed["report_reviews"] == REPORT_REVIEWS and
                reviewed["format_reviews"] == FORMAT_REVIEWS and
                reviewed["nominal_area_reviews"] == NOMINAL_AREA_REVIEWS and len(reviewed["packages"]) == 34 and
                sum(len(p["roots"]) for p in reviewed["packages"]) == 147 and
                reviewed.get("ordinary_error_review") == ORDINARY_ERROR_REVIEW and
                reviewed.get("ordinary_config_report_review") == CONFIG_REPORT_REVIEW and
                sum(len(roots) for p in reviewed["packages"] for roots, _ in selection_groups(reviewed, p)) == 594,
                "unexpected reviewed scope")
        subject = os.environ["GITHUB_SHA"]
        actual = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True,
                                         stderr=subprocess.DEVNULL).strip()
        require(re.fullmatch(r"[0-9a-f]{40}", subject) and subject == actual, "checkout identity mismatch")
        produce(root, args.output, reviewed, subject, mode=args.mode)
        return 0
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        # No paths, subprocess output, or unverified measurements are published on failure.
        print("Optional Node direct input unavailable.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
