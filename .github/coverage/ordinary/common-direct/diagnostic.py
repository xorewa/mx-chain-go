"""Opt-in Common65 nominal display diagnostic; run inside the existing offline test enclosure."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import zipfile

ORIGINAL = "github.com/multiversx/mx-chain-vm-common-go"
REPLACEMENT = "github.com/xorewa/mx-chain-vm-common-go"
VERSION = "v0.0.0-20261130171718-f15e7a9fce70"
PACKAGE = ORIGINAL + "/parsers/dataField"
ARCHIVE_SUM = "h1:8x+Vz+xNuki97gWgvZTVDUJQAnK2gbjGxDOlvKwZ3L4="
MOD_SUM = "h1:Lk2ZNxVCThYFbFhjXxy1S8PwqjcEnF7uvTQ0QvA4BbQ="
F4_SELECTOR_HASH = "61eb64d392460a1b2da56d42b43530d7c8ba170be207caae392d59141cf36780"
F3_SELECTOR_HASH = "543ae0b646643d2184a4557108571968625b51cb348ca210eecf375722d791e5"
F3_SECOND_SELECTOR_HASH = "19a13da4e4fa4ce6710fd5e9eb9d0c46803cbcf7005ebde285be47fa5452b0b2"
F3_THIRD_SELECTOR_HASH = "981d53c988f2546689e331619709fd8781bd194dc047e5956964a8fe0700f35e"
ROOTS = ("TestComputeTokenIdentifier", "TestExtractTokenAndNonce")
SELECTOR = "^(" + "|".join(ROOTS) + ")$"
SOURCE_HASH = "30e6c6bc390b0ae6cbd07da596845885aee959c1f425bc55db75eb7d3805c5ad"
TEST_HASH = "fe81e4b58fc3fc2fb363d8e4beeb8110a0d4a7135572d0b150c230553158af38"
SUPPLEMENTAL_GROUPS = [{'label': 'quantity-display',
  'selector': '^TestParseQuantityOperationsESDT$/^(ESDTLocalMint|ESDTLocalMintNotEnoughArguments)$',
  'names': ['TestParseQuantityOperationsESDT',
            'TestParseQuantityOperationsESDT/ESDTLocalMint',
            'TestParseQuantityOperationsESDT/ESDTLocalMintNotEnoughArguments']},
 {'label': 'instance-quantity-display',
  'selector': '^TestParseQuantityOperationsNFT$/^(ESDTNFTCreate|ESDTNFTAddQuantity|ESDTNFTAddQuantityNotEnoughArguments)$',
  'names': ['TestParseQuantityOperationsNFT',
            'TestParseQuantityOperationsNFT/ESDTNFTCreate',
            'TestParseQuantityOperationsNFT/ESDTNFTAddQuantity',
            'TestParseQuantityOperationsNFT/ESDTNFTAddQuantityNotEnoughArguments']},
 {'label': 'metadata-display',
  'selector': '^TestParseBlockingOperationESDT$/^(ESDTMetadataUpdate|ESDTModifyCreator)$',
  'names': ['TestParseBlockingOperationESDT',
            'TestParseBlockingOperationESDT/ESDTMetadataUpdate',
            'TestParseBlockingOperationESDT/ESDTModifyCreator']},
 {'label': 'ordinary-datafield-readback',
  'selector': '^(TestNewOperationDataFieldParser|TestParseSCDeploy|TestOperationDataFieldParser_ParseRelayed|TestGuardians|TestParseESDTTransfer|TestESDTNFTTransfer|TestMultiESDTNFTTransferParse|TestIsASCIIString|TestExtractTokenAndNonce_HyphenInNonce)$',
  'names': ['TestNewOperationDataFieldParser',
            'TestNewOperationDataFieldParser/NilMarshalizer',
            'TestNewOperationDataFieldParser/ShouldWork',
            'TestParseSCDeploy',
            'TestParseSCDeploy/ScDeploy',
            'TestOperationDataFieldParser_ParseRelayed',
            'TestOperationDataFieldParser_ParseRelayed/ESDTTransferRole',
            'TestOperationDataFieldParser_ParseRelayed/RelayedTxOk',
            'TestOperationDataFieldParser_ParseRelayed/RelayedTxV1NoArguments',
            'TestOperationDataFieldParser_ParseRelayed/RelayedTxV1NullPayload',
            'TestOperationDataFieldParser_ParseRelayed/RelayedTxV2NotEnoughArgs',
            'TestOperationDataFieldParser_ParseRelayed/RelayedTxV2ShouldWork',
            'TestOperationDataFieldParser_ParseRelayed/RelayedTxV2WithNFTTransfer',
            'TestOperationDataFieldParser_ParseRelayed/RelayedTxV2WithRelayedTxIn',
            'TestOperationDataFieldParser_ParseRelayed/relayed_disabled_should_return_empty_response_data',
            'TestGuardians',
            'TestGuardians/GuardAccount',
            'TestGuardians/SetGuardian',
            'TestGuardians/UnGuardAccount',
            'TestParseESDTTransfer',
            'TestParseESDTTransfer/TransferEmptyArguments',
            'TestParseESDTTransfer/TransferNonAsciiStringToken',
            'TestParseESDTTransfer/TransferNonHexArguments',
            'TestParseESDTTransfer/TransferNotEnoughArguments',
            'TestParseESDTTransfer/TransferWithSCCall',
            'TestESDTNFTTransfer',
            'TestESDTNFTTransfer/NFTTransferInvalidTx',
            'TestESDTNFTTransfer/NFTTransferNotOkNonHexArguments',
            'TestESDTNFTTransfer/NFTTransferWithSCCallOk',
            'TestESDTNFTTransfer/NFTTransferWrongReceiverAddressFromDataField',
            'TestESDTNFTTransfer/NftTransferOk',
            'TestESDTNFTTransfer/TransferNotEnoughArguments',
            'TestMultiESDTNFTTransferParse',
            'TestMultiESDTNFTTransferParse/MultiESDTNFTTransferWithEGLD',
            'TestMultiESDTNFTTransferParse/MultiNFTTransfer',
            'TestMultiESDTNFTTransferParse/MultiNFTTransferEmptyArguments',
            'TestMultiESDTNFTTransferParse/MultiNFTTransferInvalidNumberOfArguments',
            'TestMultiESDTNFTTransferParse/MultiNFTTransferNonHexArguments',
            'TestMultiESDTNFTTransferParse/MultiNFTTransferWithSCCall',
            'TestMultiESDTNFTTransferParse/MultiNFTTransferWrongReceiverAddressFromDataField',
            'TestIsASCIIString',
            'TestExtractTokenAndNonce_HyphenInNonce']}]
PARSER_SOURCE_HASH = "606b40daceabe57d216b7da18513d02e2d459e30e2b97b4f4bececec6d14430f"
PARSER_TEST_HASH = "13a9847e48a2e3a33dcf924fe28a1af9308c77e0c4db93edf00b9b4b000b3640"
DATAFIELD_FUNCTIONS = ("computeTokenIdentifier", "extractTokenAndNonce",
             "parseQuantityOperationESDT", "parseQuantityOperationNFT", "parseModifyOperationNFT")
BASE_FUNCTIONS = DATAFIELD_FUNCTIONS + ("addESDTEntryInVMOutput", "newEntryForESDT",
    "NewCallArgsParser", "ParseArguments", "parseArguments", "decodeToken", "GetFirstReturnData",
    "NewDataTrieMigrator", "IsInterfaceNil")
NATIVE_ESDT_FUNCTIONS = ('NewESDTBurnFunc', 'SetNewGasConfig', 'ProcessBuiltinFunction', 'IsInterfaceNil', 'defaultQueryOptions', 'NewESDTDataStorage', 'GetESDTNFTTokenOnSender', 'GetESDTNFTTokenOnDestination', 'GetESDTNFTTokenOnDestinationWithCustomSystemAccount', 'GetMetaDataFromSystemAccount', 'getESDTNFTTokenOnDestinationWithAccountsAdapterOptions', 'getESDTDigitalTokenDataFromSystemAccount', 'getESDTMetaDataFromSystemAccount', 'checkCollectionIsFrozenForAccount', 'checkFrozenPauseProperties', 'AddToLiquiditySystemAcc', 'shouldSaveMetadataInSystemAccount', 'metaDataOnUserAccount', 'SaveMetaDataToSystemAccount', 'SaveESDTNFTToken', 'checkTokenTypeChanged', 'removeMetaDataFromSystemAccount', 'saveESDTMetaDataToSystemAccount', 'saveMetadataIfRequired', 'wasMetaDataUpdated', 'setReservedToNilForOldToken', 'marshalAndSaveData', 'getSystemAccount', 'loadSystemAccount', 'WasAlreadySentToDestinationShardAndUpdateState', 'SaveNFTMetaData', 'addMetaDataToProperAccountFromNFTTransfer', 'saveMetaDataToUserAccount', 'getAccount', 'addMetaDataToProperAccountFromMultiTransfer', 'IsInterfaceNil', 'NewESDTDeleteMetadataFunc', 'ProcessBuiltinFunction', 'deleteMetadata', 'deleteMetadataForListIntervals', 'deleteMetadataForInterval', 'addMetadata', 'getESDTDigitalTokenDataFromSystemAccount', 'getSystemAccount', 'marshalAndSaveData', 'IsInterfaceNil', 'NewESDTFreezeWipeFunc', 'ProcessBuiltinFunction', 'wipeIfApplicable', 'removeLiquidity', 'toggleFreeze', 'IsInterfaceNil', 'NewESDTGlobalSettingsFunc', 'isCorrectFunction', 'ProcessBuiltinFunction', 'toggleSetting', 'getSystemAccount', 'IsPaused', 'IsLimitedTransfer', 'IsBurnForAll', 'IsSenderOrDestinationWithTransferRole', 'GetGlobalMetadata', 'GetTokenType', 'SetTokenType', 'convertToGlobalSettingsHandlerTokenType', 'convertToESDTTokenType', 'IsInterfaceNil', 'ESDTGlobalMetadataFromBytes', 'ToBytes', 'ESDTUserMetadataFromBytes', 'ToBytes', 'NewESDTMetaDataRecreateFunc', 'checkUpdateArguments', 'getEsdtInfo', 'saveESDTMetaDataInfo', 'lenArgs', 'ProcessBuiltinFunction', 'changeEsdtVersion', 'getMetaDataVersion', 'SetNewGasConfig', 'IsInterfaceNil', 'NewESDTMetaDataUpdateFunc', 'ProcessBuiltinFunction', 'SetNewGasConfig', 'IsInterfaceNil', 'NewESDTModifyCreatorFunc', 'ProcessBuiltinFunction', 'SetNewGasConfig', 'IsInterfaceNil', 'NewESDTModifyRoyaltiesFunc', 'ProcessBuiltinFunction', 'SetNewGasConfig', 'IsInterfaceNil', 'NewESDTNFTAddUriFunc', 'SetNewGasConfig', 'ProcessBuiltinFunction', 'getGasCostForURIStore', 'IsInterfaceNil', 'NewESDTNFTCreateRoleTransfer', 'ProcessBuiltinFunction', 'executeTransferNFTCreateChangeAtCurrentOwner', 'deleteCreateRoleFromAccount', 'addCreateRoleToAccount', 'saveRolesToAccount', 'executeTransferNFTCreateChangeAtNextOwner', 'IsInterfaceNil', 'NewESDTRolesFunc', 'ProcessBuiltinFunction', 'computeStartNonce', 'deleteRoles', 'doesRoleExist', 'getESDTRolesForAcnt', 'CheckAllowedToExecute', 'IsInterfaceNil', 'NewESDTSetNewURIsFunc', 'ProcessBuiltinFunction', 'SetNewGasConfig', 'IsInterfaceNil', 'NewESDTSetTokenTypeFunc', 'ProcessBuiltinFunction', 'IsInterfaceNil', 'NewESDTTransferRoleAddressFunc', 'ProcessBuiltinFunction', 'addNewAddresses', 'getSystemAccount', 'IsInterfaceNil', 'NewESDTLocalBurnFunc', 'SetNewGasConfig', 'IsInterfaceNil', 'checkBasicESDTArguments', 'checkInputArgumentsForLocalAction', 'NewESDTLocalMintFunc', 'SetNewGasConfig', 'IsInterfaceNil', 'NewESDTNFTAddQuantityFunc', 'SetNewGasConfig', 'IsInterfaceNil', 'NewESDTNFTBurnFunc', 'SetNewGasConfig', 'IsInterfaceNil', 'NewESDTNFTCreateFunc', 'SetNewGasConfig', 'getTokenType', 'getAccount', 'getLatestNonce', 'saveLatestNonce', 'computeESDTNFTTokenKey', 'checkESDTNFTCreateBurnAddInput', 'getNonceKey', 'IsInterfaceNil', 'NewESDTNFTTransferFunc', 'SetPayableChecker', 'SetNewGasConfig', 'shouldKeepMetaDataOnZeroLiquidity', 'hasDynamicRole', 'createNFTOutputTransfers', 'addNFTTransferToVMOutput', 'IsInterfaceNil', 'NewESDTTransferFunc', 'SetNewGasConfig', 'addOutputTransferToVMOutput', 'addToESDTBalance', 'checkFrozeAndPause', 'arePropertiesEmpty', 'saveESDTData', 'getESDTDataFromKey', 'checkIfTransferCanHappenWithLimitedTransfer', 'SetPayableChecker', 'IsInterfaceNil', 'noGasUseIfReturnCallAfterErrorWithFlag', 'NewESDTNFTMultiTransferFunc', 'SetPayableChecker', 'SetNewGasConfig', 'transferBaseToken', 'transferOneTokenOnSenderShard', 'computeInsufficientQuantityESDTError', 'loadAccountIfInShard', 'createESDTNFTOutputTransfers', 'IsInterfaceNil')
CONTAINER_FUNCTIONS = ('NewBuiltInFunctionContainer', 'Get', 'Add', 'Replace', 'Remove', 'Len', 'Keys', 'IsInterfaceNil', 'NewBuiltInFunctionsCreator', 'GasScheduleChange', 'NFTStorageHandler', 'ESDTGlobalSettingsHandler', 'BuiltInFunctionContainer', 'CreateBuiltInFunctionContainer', 'createBaseAccountGuarderArgs', 'createGuardAccountArgs', 'createGasConfig', 'SetBlockchainHook', 'SetPayableHandler', 'IsInterfaceNil', 'NewPayableCheckFunc')
OUTPUT_PARSER_FUNCTIONS = ('GetNextAvailableOutputTransferIndex', 'ReindexTransfers', 'MergeOutputAccounts', 'MergeStorageUpdates', 'GetFirstDataItem', 'FormatLogDataForCall', 'CodeMetadataFromBytes', 'ToBytes', 'ZeroValueIfNil', 'ParseData', 'parseFunction', 'IsInterfaceNil', 'NewDeployArgsParser', 'ParseData', 'parseCode', 'parseVMType', 'parseCodeMetadata', 'parseArguments', 'IsInterfaceNil', 'NewESDTTransferParser', 'ParseESDTTransfers', 'parseSingleESDTTransfer', 'parseSingleESDTNFTTransfer', 'parseMultiESDTNFTTransfer', 'createNewESDTTransfer', 'IsInterfaceNil', 'NewStorageUpdatesParser', 'GetStorageUpdates', 'CreateDataFromStorageUpdate', 'IsInterfaceNil', 'tokenize', 'trimLeadingSeparatorChar', 'requireNumTokensIsEven', 'ProcessBuiltinFunction', 'processBuiltinFunction', 'ProcessBuiltinFunction', 'processBuiltinFunction', 'processNFTTransferOnSenderShard', 'ProcessBuiltinFunction', 'multiTransferArguments', 'multiTransferIdentifiers', 'checkMultiTransferIdentifierBounds', 'processBuiltinFunction', 'processESDTNFTMultiTransferOnSenderShard', 'checkMultiTransferSenderDestination', 'parseESDTSenderLeg', 'parseESDTReceiverLeg', 'ProcessBuiltinFunction', 'processBuiltinFunction', 'ProcessBuiltinFunction', 'processBuiltinFunction', 'isAllowedToBurn', 'ProcessBuiltinFunction', 'processBuiltinFunction', 'ProcessBuiltinFunction', 'processBuiltinFunction', 'isAllowedToBurn', 'ProcessBuiltinFunction', 'processBuiltinFunction', 'addNFTToDestination', 'getLatestMetaData', 'mergeEsdtData', 'NewESDTNFTUpdateAttributesFunc', 'SetNewGasConfig', 'ProcessBuiltinFunction', 'IsInterfaceNil', 'mustVerifyPayable', 'CheckPayable', 'DetermineIsSCCallAfter', 'IsInterfaceNil', 'addESDTEntryForTransferInVMOutput', 'extractTokenIdentifierAndNonceESDTWipe', 'boolToSlice', 'IsActive', 'IsInterfaceNil', 'IsActive', 'IsInterfaceNil', 'NewBlockchainDataProvider', 'SetBlockchainHook', 'CurrentRound', 'IsInterfaceNil', 'CheckPayable', 'DetermineIsSCCallAfter', 'IsInterfaceNil', 'CurrentRound', 'IsInterfaceNil', 'newBaseAccountGuarder', 'checkBaseAccountGuarderArgs', 'isZero', 'newBaseGuardAccount', 'checkGuardAccountArgs', 'getCodeMetaData', 'SetNewGasConfig', 'NewSetGuardianFunc', 'ProcessBuiltinFunction', 'CheckIsExecutable', 'checkSetGuardianArgs', 'SetNewGasConfig', 'NewGuardAccountFunc', 'ProcessBuiltinFunction', 'guardAccount', 'NewUnGuardAccountFunc', 'ProcessBuiltinFunction', 'unGuardAccount')
ADDITIONAL_READBACK_FUNCTIONS = ('IsSystemAccountAddress', 'IsSmartContractAddress', 'IsEmptyAddress', 'IsMetachainIdentifier', 'IsSmartContractOnMetachain', 'IsAllowedToSaveUnderKey', 'ParseVMTypeFromContractAddress', 'ValidateToken', 'isTickerValid', 'randomCharsAreValid', 'SafeSubUint64', 'String', 'NewResponseParseDataAsRelayed', 'NewResponseParseDataAsMoveBalance', 'parseMultiESDTNFTTransfer', 'parseSingleESDTTransfer', 'extractESDTData', 'parseSingleESDTNFTTransfer', 'NewOperationDataFieldParser', 'Parse', 'parse', 'parseRelayed', 'extractInnerTx', 'parseBlockingOperationESDT', 'getAllBuiltInFunctions', 'isBuiltInFunction', 'isEmptyAddr', 'isASCIIString', 'ConsumeStorageLoadGas', 'AddLeafToMigrationQueue', 'prepareDataForMigrationToAutoBalance', 'GetLeavesToBeMigrated', 'GetGasRemaining')
ADDITIONAL_WRAPPER_FUNCTIONS = ('check', 'singleTransferIdentifiers', 'loadESDTTransferMetadata', 'executeWithESDTTransferGate', 'ProcessBuiltinFunctionWithESDTTransferGate', 'ProcessBuiltinFunctionWithESDTTransferGate', 'ProcessBuiltinFunctionWithESDTTransferGate', 'cloneESDTTransferInput', 'cloneParsedESDTTransfers', 'cloneESDTTransferList', 'cloneESDTTransferBytes', 'check', 'executeWithDRWASupplyGate', 'ProcessBuiltinFunctionWithDRWASupplyGate', 'ProcessBuiltinFunctionWithDRWASupplyGate', 'ProcessBuiltinFunctionWithDRWASupplyGate', 'ProcessBuiltinFunctionWithDRWASupplyGate', 'ProcessBuiltinFunctionWithDRWASupplyGate', 'ProcessBuiltinFunctionWithDRWASupplyGate')
ADDITIONAL_COMPONENT_CONFIG_FUNCTIONS = ('NewSaveKeyValueStorageFunc', 'SetNewGasConfig', 'IsInterfaceNil', 'NewSaveUserNameFunc', 'SetNewGasConfig', 'IsInterfaceNil', 'NewDeleteUserNameFunc', 'SetNewGasConfig', 'IsInterfaceNil', 'NewChangeOwnerAddressFunc', 'SetNewGasConfig', 'IsInterfaceNil', 'NewMigrateDataTrieFunc', 'SetNewGasConfig', 'IsInterfaceNil', 'NewClaimDeveloperRewardsFunc', 'SetNewGasConfig', 'addLogEntryForClaimDeveloperRewards', 'IsInterfaceNil')
FUNCTIONS = BASE_FUNCTIONS + NATIVE_ESDT_FUNCTIONS + CONTAINER_FUNCTIONS + OUTPUT_PARSER_FUNCTIONS + ADDITIONAL_READBACK_FUNCTIONS + ADDITIONAL_WRAPPER_FUNCTIONS + ADDITIONAL_COMPONENT_CONFIG_FUNCTIONS
EXPECTED_STATEMENTS = 4086
CENSUS_HASH = "8ae596a86175260cab69a8f7c8c9f754bc26f2edd191b0b3ba79c4a84ec48086"
HERE = Path(__file__).resolve().parent
PROFILE_FILES = ("dtos.go", "parseMultiESDTNFTTransfer.go", "parseSingleESDTTransfer.go",
                 "parseSingleNFTTransfer.go", "parser.go", "utils.go")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def hash1(files):
    data = "".join(f"{sha(raw)}  {name}\n" for name, raw in sorted(files.items()))
    return "h1:" + base64.b64encode(hashlib.sha256(data.encode()).digest()).decode()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def offline_env():
    env = os.environ.copy()
    env.update(GOPROXY="off", GONOPROXY="none", GOSUMDB="off", GOVCS="*:off",
               GOTOOLCHAIN="local", GOENV="off", GOWORK="off", GOFLAGS="-mod=readonly -buildvcs=false",
               GOTELEMETRY="off")
    return env


def run_phase(root, out, label, argv):
    try:
        completed = subprocess.run(argv, cwd=root, env=offline_env(), capture_output=True,
                                   timeout=180, check=False)
        stdout, stderr, code = completed.stdout, completed.stderr, completed.returncode
    except subprocess.TimeoutExpired as exc:
        stdout, stderr, code = exc.stdout or b"", exc.stderr or b"", 124
    (out / f"{label}.stdout").write_bytes(stdout)
    (out / f"{label}.stderr").write_bytes(stderr)
    write_json(out / f"{label}.execution.json", {
        "argv": argv, "exit": code, "stdout_sha256": sha(stdout),
        "stderr_sha256": sha(stderr),
    })
    require(code == 0, f"{label} exited {code}")
    return stdout


def verify_events(raw, names=ROOTS, package=PACKAGE):
    runs, passes, package_pass = [], [], 0
    for line in raw.splitlines():
        event = json.loads(line)
        require(event.get("Package") == package, "unexpected test package")
        action, name = event.get("Action"), event.get("Test")
        require(action not in ("fail", "skip"), "failed or skipped test event")
        if action == "run":
            runs.append(name)
        elif action == "pass":
            if name is None:
                package_pass += 1
            else:
                passes.append(name)
    require(sorted(runs) == sorted(names) and sorted(passes) == sorted(names)
            and package_pass == 1, "exact selected/package pass events missing")


def verify_module(root, out):
    require((root / "go.mod").is_file(), "run from Node module root")
    version = run_phase(root, out, "toolchain", ["go", "version"]).decode().split()
    require(len(version) >= 3 and version[2] == "go1.26.11", "unexpected Go version")
    mod = (root / "go.mod").read_text()
    sums = set((root / "go.sum").read_text().splitlines())
    require(f"replace {ORIGINAL} => {REPLACEMENT} {VERSION}" in mod.splitlines(),
            "unexpected Common replacement")
    require(f"{REPLACEMENT} {VERSION} {ARCHIVE_SUM}" in sums
            and f"{REPLACEMENT} {VERSION}/go.mod {MOD_SUM}" in sums, "Common checksum lock mismatch")
    download = json.loads(run_phase(root, out, "module-download", [
        "go", "mod", "download", "-json", f"{REPLACEMENT}@{VERSION}"]))
    require(download.get("Path") == REPLACEMENT and download.get("Version") == VERSION
            and download.get("Sum") == ARCHIVE_SUM and download.get("GoModSum") == MOD_SUM,
            "cached module identity mismatch")
    listed = json.loads(run_phase(root, out, "module-effective", ["go", "list", "-m", "-json", ORIGINAL]))
    replacement = listed.get("Replace", {})
    directory = Path(download["Dir"]).resolve()
    require(listed.get("Path") == ORIGINAL and listed.get("Version") == "v1.7.3"
            and replacement.get("Path") == REPLACEMENT and replacement.get("Version") == VERSION
            and Path(replacement["Dir"]).resolve() == directory, "effective module mismatch")
    require(hash1({"go.mod": Path(download["GoMod"]).read_bytes()}) == MOD_SUM,
            "cached module metadata checksum mismatch")
    prefix = f"{REPLACEMENT}@{VERSION}/"
    with zipfile.ZipFile(download["Zip"]) as archive:
        names = [n for n in archive.namelist() if not n.endswith("/")]
        require(len(names) == len(set(names)) and all(n.startswith(prefix) for n in names),
                "unexpected archive members")
        members = {n: archive.read(n) for n in names}
    require(hash1(members) == ARCHIVE_SUM, "cached archive checksum mismatch")
    # Verify the actual complete extracted module against the exact archive,
    # including its test files, before invoking any test.
    expected = {n.removeprefix(prefix): raw for n, raw in members.items()}
    actual = {p.relative_to(directory).as_posix() for p in directory.rglob("*") if p.is_file()}
    require(actual == set(expected), "extracted Common file roster mismatch")
    require(all((directory / p).read_bytes() == raw for p, raw in expected.items()),
            "extracted Common bytes mismatch")
    require(sha(expected["parsers/dataField/utils.go"]) == SOURCE_HASH
            and sha(expected["parsers/dataField/utils_test.go"]) == TEST_HASH
            and sha(expected["parsers/dataField/parser.go"]) == PARSER_SOURCE_HASH
            and sha(expected["parsers/dataField/parser_test.go"]) == PARSER_TEST_HASH,
            "selected source or test mismatch")
    datafield = json.loads((HERE / "census.json").read_bytes())["ordinary_datafield_review"]
    require(all(sha(expected[file]) == digest for file, digest in datafield["source_hashes"].items()),
            "additional data-field source or test mismatch")
    for review in package_reviews():
        require(all(sha(expected[file]) == digest for file, digest in review["source_hashes"].items()),
                "additional selected source or test mismatch")
    return directory


def package_reviews():
    raw = (HERE / "census.json").read_bytes()
    require(sha(raw) == CENSUS_HASH, "static census digest mismatch")
    return json.loads(raw)["package_reviews"]


def selected_packages(reviews):
    return [{k: r[k] for k in ("label", "package", "selector", "names")} for r in reviews]


def census_manifest(census, profile):
    require(census.get("common_commit") == "f15e7a9fce708a937ffbff92749ac22b7cb61e12"
            and census.get("source_sha256") == SOURCE_HASH, "static census identity mismatch")
    functions = census["functions"]
    require([x["name"] for x in functions] == list(FUNCTIONS)
            and all(x["source"] == ("parsers/dataField/utils.go" if i < 2 else "parsers/dataField/parser.go")
                    and x["profile_file"] == PACKAGE + ("/utils.go" if i < 2 else "/parser.go")
                    and x["source_sha256"] == (SOURCE_HASH if i < 2 else PARSER_SOURCE_HASH)
                    for i, x in enumerate(functions[:len(DATAFIELD_FUNCTIONS)]))
            and census["supplemental_review"]["groups"] == SUPPLEMENTAL_GROUPS
            and sum(b["statements"] for x in functions for b in x["blocks"]) == EXPECTED_STATEMENTS
            and sum(len(x["blocks"]) for x in functions[:2]) == 8, "static census scope mismatch")
    reviews = package_reviews()
    require(census["package_reviews"] == reviews, "additional census scope mismatch")
    for fn in functions[len(DATAFIELD_FUNCTIONS):]:
        package = fn["profile_file"].rsplit("/", 1)[0]
        hashes = (census["ordinary_datafield_review"]["source_hashes"] if package == PACKAGE
                  else next(r for r in reviews if r["package"] == package)["source_hashes"])
        require(fn["profile_file"] == ORIGINAL + "/" + fn["source"]
                and hashes[fn["source"]] == fn["source_sha256"],
                "additional function source mismatch")
    require(profile.read_bytes().startswith(b"mode: atomic\n"), "missing atomic profile")
    return {"profile_sha256": sha(profile.read_bytes()), "functions": functions}


def f4_selector(version):
    if version == "base":
        return None
    require(version == "f4-r1", "unknown Common selector version")
    raw = (HERE / "selectors-f4-r1.json").read_bytes()
    require(sha(raw) == F4_SELECTOR_HASH, "Common F4 selector digest mismatch")
    value = json.loads(raw)
    fixture = HERE / value["fixture"]["path"]
    require(sha(fixture.read_bytes()) == value["fixture"]["sha256"], "Common F4 fixture digest mismatch")
    return value

def f3_selector(version):
    if version in ("base", "f4-r1"):
        return None
    require(version in ("f3-r33", "f3-r39", "f3-r43"), "unknown Common selector version")
    raw = (HERE / "selectors-f3-r33.json").read_bytes()
    require(sha(raw) == F3_SELECTOR_HASH, "Common F3 selector digest mismatch")
    value = json.loads(raw)
    require(value["predecessor_sha256"] == F4_SELECTOR_HASH, "Common F3 predecessor mismatch")
    require(sha((HERE / value["fixture"]["path"]).read_bytes()) == value["fixture"]["sha256"],
            "Common F3 fixture digest mismatch")
    return value


def f3_second_selector(version):
    if version in ("base", "f4-r1", "f3-r33"):
        return None
    require(version in ("f3-r39", "f3-r43"), "unknown Common selector version")
    raw = (HERE / "selectors-f3-r39.json").read_bytes()
    require(sha(raw) == F3_SECOND_SELECTOR_HASH, "Common F3 second selector digest mismatch")
    value = json.loads(raw)
    require(value["predecessor_sha256"] == F3_SELECTOR_HASH, "Common F3 second predecessor mismatch")
    require(sha((HERE / value["fixture"]["path"]).read_bytes()) == value["fixture"]["sha256"],
            "Common F3 second fixture digest mismatch")
    return value


def f3_third_selector(version):
    if version in ("base", "f4-r1", "f3-r33", "f3-r39"):
        return None
    require(version == "f3-r43", "unknown Common selector version")
    raw = (HERE / "selectors-f3-r43.json").read_bytes()
    require(sha(raw) == F3_THIRD_SELECTOR_HASH, "Common F3 third selector digest mismatch")
    value = json.loads(raw)
    require(value["predecessor_sha256"] == F3_SECOND_SELECTOR_HASH, "Common F3 third predecessor mismatch")
    require(sha((HERE / value["fixture"]["path"]).read_bytes()) == value["fixture"]["sha256"],
            "Common F3 third fixture digest mismatch")
    return value


def test_args(mode, profile, selector=SELECTOR, package=PACKAGE, extension=None):
    require(mode in ("normal", "race"), "unexpected mode")
    allowed = {(PACKAGE, s) for s in [SELECTOR] + [g["selector"] for g in SUPPLEMENTAL_GROUPS]}
    allowed.update((r["package"], r["selector"]) for r in package_reviews())
    if extension is not None:
        require(extension == f4_selector("f4-r1") or extension == f3_selector("f3-r33") or extension == f3_second_selector("f3-r39") or extension == f3_third_selector("f3-r43"), "invalid Common extension")
        allowed.add((extension["package"], extension["selector"]))
    require((package, selector) in allowed, "unknown package or selector")
    return ["go", "test", "-json", "-count=1", "-timeout=70s"] + (
        ["-race"] if mode == "race" else []) + [
        "-covermode=atomic", f"-coverprofile={profile}", "-run", selector, package]



def safe_counts(value, expected):
    if value is None:
        return None
    covered, total = value["covered"], value["total"]
    require(type(covered) is int and type(total) is int and 0 <= covered <= total <= expected,
            "invalid report counts")
    return {"covered": covered, "total": total}


def portable_profile(raw, package=None):
    # The actual profile has Go import paths, not local filesystem paths.
    # Refuse anything else rather than redacting or rewriting measured rows.
    lines = raw.decode("ascii").splitlines()
    require(lines and lines[0] == "mode: atomic" and len(lines) > 1,
            "invalid portable profile")
    files = {PACKAGE: PROFILE_FILES}
    files.update((r["package"], r["profile_files"]) for r in package_reviews())
    allowed = {p + "/" + name for p, names in files.items()
               if package is None or package == p for name in names}
    row = re.compile(r"(.+):[0-9]+\.[0-9]+,[0-9]+\.[0-9]+ [0-9]+ [0-9]+")
    seen = set()
    for line in lines[1:]:
        match = row.fullmatch(line)
        require(match is not None and match[1] in allowed, "non-portable profile filename")
        seen.add(match[1].rsplit("/", 1)[0])
    require(seen == ({package} if package is not None else set(files)),
            "profile package roster mismatch")
    return raw


def joined_profiles(raws, package=PACKAGE):
    """Union distinct selections only when every compiler coordinate/width agrees."""
    groups = []
    for raw in raws:
        blocks = {}
        for line in portable_profile(raw, package).decode("ascii").splitlines()[1:]:
            coordinate, width, hits = line.rsplit(" ", 2)
            width, hits = int(width), int(hits)
            require(coordinate not in blocks or blocks[coordinate][0] == width,
                    "inconsistent duplicate profile coordinate")
            blocks[coordinate] = (width, max(hits, blocks.get(coordinate, (0, 0))[1]))
        groups.append(blocks)
    require(groups and all(group.keys() == groups[0].keys() for group in groups),
            "incompatible selected profile shapes")
    rows = []
    for coordinate, (width, _) in sorted(groups[0].items()):
        require(all(group[coordinate][0] == width for group in groups), "incompatible profile width")
        rows.append(f"{coordinate} {width} {max(group[coordinate][1] for group in groups)}\n")
    return ("mode: atomic\n" + "".join(rows)).encode("ascii")


def selected_test_args(mode, profile, review, module_dir, out, root):
    args = test_args(mode, profile, review["selector"], review["package"])
    if "overlay" not in review:
        return args
    overlay = review["overlay"]
    fixture = (HERE / overlay["path"]).resolve()
    require(fixture.is_relative_to(HERE / "fixtures") and fixture.is_file()
            and sha(fixture.read_bytes()) == overlay["sha256"], "supplemental fixture digest mismatch")
    require(module_dir is not None, "verified Common module directory required")
    require(overlay["virtual"] == "builtInFunctions/qual_sp218_ordinary_native_config_test.go",
            "unexpected supplemental target")
    require(not (module_dir / overlay["virtual"]).exists(), "supplemental target must be new")
    # Go refuses overlays beneath GOMODCACHE. Use an exact temporary copy of the
    # verified archive with a test-only addition and an alternate Node modfile.
    # All dependency requirements and sums remain byte-identical.
    staged = out / f"{mode}-verified-common"
    shutil.copytree(module_dir, staged)
    original = {p.relative_to(module_dir).as_posix(): sha(p.read_bytes())
                for p in module_dir.rglob("*") if p.is_file()}
    copied = {p.relative_to(staged).as_posix(): sha(p.read_bytes())
              for p in staged.rglob("*") if p.is_file()}
    require(original == copied, "temporary Common copy differs")
    target = staged / overlay["virtual"]
    target.write_bytes(fixture.read_bytes())
    modfile = out / f"{mode}-ordinary-common.mod"
    mod = (root / "go.mod").read_text()
    pinned = f"replace {ORIGINAL} => {REPLACEMENT} {VERSION}"
    require(mod.splitlines().count(pinned) == 1, "unexpected Common replacement")
    modfile.write_text(mod.replace(pinned, f"replace {ORIGINAL} => {json.dumps(str(staged))}"))
    modfile.with_suffix(".sum").write_bytes((root / "go.sum").read_bytes())
    write_json(out / f"{mode}-supplemental-source.json", {
        "original_files": original, "extra_test": overlay,
        "original_go_mod_sha256": sha((root / "go.mod").read_bytes()),
        "unchanged_go_sum_sha256": sha((root / "go.sum").read_bytes()),
        "alternate_go_mod_sha256": sha(modfile.read_bytes()),
    })
    return args[:2] + [f"-modfile={modfile}"] + args[2:]


def selected_profiles(root, out, mode, module_dir=None, extension=None, f3_extension=None, f3_second_extension=None, f3_third_extension=None):
    """Run independent anchored groups; the original two roots remain intact."""
    baseline = out / f"{mode}-base.cover"
    verify_events(run_phase(root, out, f"{mode}-test", test_args(mode, baseline)))
    paths = [baseline]
    for group in SUPPLEMENTAL_GROUPS:
        label = group["label"]
        profile = out / f"{mode}-{label}.cover"
        verify_events(run_phase(root, out, f"{mode}-{label}-test",
                                test_args(mode, profile, group["selector"])), group["names"])
        paths.append(profile)
    profiles = {PACKAGE: joined_profiles([p.read_bytes() for p in paths])}
    for review in package_reviews():
        label, package = review["label"], review["package"]
        profile = out / f"{mode}-{label}.cover"
        verify_events(run_phase(root, out, f"{mode}-{label}-test",
                                selected_test_args(mode, profile, review, module_dir, out, root)),
                      review["names"], package)
        profiles[package] = profile.read_bytes()
    for label, selected in (("f4", extension), ("f3", f3_extension), ("f3-second", f3_second_extension), ("f3-third", f3_third_extension)):
        if selected is None:
            continue
        # The old reviewed overlay already copied and verified every archived
        # file. Add only the separately locked test to the same scratch copy.
        staged = out / f"{mode}-verified-common"
        fixture = selected["fixture"]
        target = staged / fixture["virtual"]
        require(module_dir is not None and not (module_dir / fixture["virtual"]).exists()
                and not target.exists() and staged.is_dir(), "Common test overlay must be a new test")
        target.write_bytes((HERE / fixture["path"]).read_bytes())
        require(sha(target.read_bytes()) == fixture["sha256"], "Common test overlay digest mismatch")
        modfile = out / f"{mode}-ordinary-common.mod"
        profile = out / f"{mode}-{label}-selected.cover"
        package = selected["package"]
        args = test_args(mode, profile, selected["selector"], package, selected)
        args = args[:2] + [f"-modfile={modfile}"] + args[2:]
        verify_events(run_phase(root, out, f"{mode}-{label}-selected-test", args), selected["names"], package)
        profiles[package] = joined_profiles([profiles[package], profile.read_bytes()], package)
    return combined_package_profiles(profiles)


def combined_package_profiles(profiles):
    require(set(profiles) == {PACKAGE} | {r["package"] for r in package_reviews()},
            "selected package profile roster mismatch")
    rows = []
    for package, raw in profiles.items():
        rows.extend(joined_profiles([raw], package).decode("ascii").splitlines()[1:])
    return portable_profile(("mode: atomic\n" + "\n".join(sorted(rows)) + "\n").encode("ascii"))


def portable_mode(out, mode, status, census):
    raw = portable_profile((out / f"{mode}.cover").read_bytes())
    profile_sha = sha(raw)
    require(status["profile_sha256"] == profile_sha, "portable profile digest mismatch")
    report = json.loads((out / f"{mode}.report.json").read_text())
    require(report["profile_sha256"] == profile_sha and report["profile_mode"] == "atomic"
            and report["profile_status"] == "present"
            and report["expected_statements"] == EXPECTED_STATEMENTS, "portable report binding mismatch")
    manifest = {"profile_sha256": profile_sha, "functions": census["functions"]}
    manifest_raw = (out / f"{mode}.manifest.json").read_bytes()
    require(manifest_raw == (json.dumps(manifest, indent=2) + "\n").encode()
            and report["manifest_sha256"] == sha(manifest_raw),
            "portable manifest mismatch")
    functions = []
    for spec, item in zip(census["functions"], report["functions"], strict=True):
        expected = sum(b["statements"] for b in spec["blocks"])
        require(all(item[k] == spec[k] for k in ("name", "source", "source_sha256",
                                                "profile_file", "span"))
                and item["expected_statements"] == expected
                and item["status"] in ("measured", "partial", "blocks_absent"),
                "portable function mismatch")
        missing = item["missing_blocks"]
        require(all(b in spec["blocks"] for b in missing), "unexpected missing block")
        functions.append({
            **{k: spec[k] for k in ("name", "source", "source_sha256", "profile_file", "span")},
            "status": item["status"], "expected_statements": expected,
            "observed_statements": safe_counts(item["observed_statements"], expected),
            "statements": safe_counts(item["statements"], expected),
            "missing_blocks": missing,
        })
    aggregate = safe_counts(report["aggregate_statements"], EXPECTED_STATEMENTS)
    require(aggregate == status["statements"], "portable aggregate mismatch")
    expected_status = "measured" if aggregate is not None else "partial"
    require(status["status"] == expected_status, "portable status mismatch")
    return raw, manifest, {
        "scope": "explicit source-bound function blocks only; caller establishes provenance and census scope; not a qualification gate",
        "manifest_sha256": sha(manifest_raw), "profile_status": "present",
        "profile_sha256": profile_sha, "profile_mode": "atomic", "expected_statements": EXPECTED_STATEMENTS,
        "observed_statements": safe_counts(report["observed_statements"], EXPECTED_STATEMENTS),
        "aggregate_statements": aggregate, "functions": functions,
    }



def phase_exit(out, label):
    try:
        value = json.loads((out / f"{label}.execution.json").read_text())["exit"]
        return value if type(value) is int else None
    except (OSError, ValueError, KeyError, TypeError):
        return None

def publish_portable(out, result, extension=None, f3_extension=None, f3_second_extension=None, f3_third_extension=None):
    """Export only a fixed portable roster. Never copy raw receipts or binaries."""
    portable = out / "portable"
    portable.mkdir(exist_ok=False)
    summary = {
        "scope": "Common65 token representation and inherited ESDT provider diagnostic; Node-effective graph only",
        "common_commit": "f15e7a9fce708a937ffbff92749ac22b7cb61e12",
        "module": REPLACEMENT, "version": VERSION, "archive_sum": ARCHIVE_SUM,
        "go_mod_sum": MOD_SUM, "census_sha256": CENSUS_HASH,
        "package": PACKAGE, "selected_roots": list(ROOTS), "selected_groups": SUPPLEMENTAL_GROUPS,
        "expected_statements": EXPECTED_STATEMENTS,
    }
    try:
        census_raw = (HERE / "census.json").read_bytes()
        require(sha(census_raw) == CENSUS_HASH, "static census digest mismatch")
        census = json.loads(census_raw)
    except (OSError, ValueError):
        census = None
    reviews = census["package_reviews"] if census is not None else []
    summary["selected_packages"] = selected_packages(reviews)
    if extension is not None:
        summary["f4_selector"] = {"manifest_sha256": F4_SELECTOR_HASH, "selection": extension}
    if f3_extension is not None:
        summary["f3_selector"] = {"manifest_sha256": F3_SELECTOR_HASH, "selection": f3_extension}
    if f3_second_extension is not None:
        summary["f3_second_selector"] = {"manifest_sha256": F3_SECOND_SELECTOR_HASH, "selection": f3_second_extension}
    if f3_third_extension is not None:
        summary["f3_third_selector"] = {"manifest_sha256": F3_THIRD_SELECTOR_HASH, "selection": f3_third_extension}
    for mode in ("normal", "race"):
        status = result[mode]
        test_exit = phase_exit(out, f"{mode}-test")
        group_exits = {g["label"]: phase_exit(out, f"{mode}-{g['label']}-test") for g in SUPPLEMENTAL_GROUPS}
        package_exits = {r["label"]: phase_exit(out, f"{mode}-{r['label']}-test") for r in reviews}
        summary[mode] = {"status": "unavailable", "statements": None, "test_exit": test_exit,
                         "group_test_exits": group_exits, "package_test_exits": package_exits}
        if extension is not None:
            summary[mode]["f4_test_exit"] = phase_exit(out, f"{mode}-f4-selected-test")
            if summary[mode]["f4_test_exit"] != 0:
                continue
        if f3_extension is not None:
            summary[mode]["f3_test_exit"] = phase_exit(out, f"{mode}-f3-selected-test")
            if summary[mode]["f3_test_exit"] != 0:
                continue
        if f3_second_extension is not None:
            summary[mode]["f3_second_test_exit"] = phase_exit(out, f"{mode}-f3-second-selected-test")
            if summary[mode]["f3_second_test_exit"] != 0:
                continue
        if f3_third_extension is not None:
            summary[mode]["f3_third_test_exit"] = phase_exit(out, f"{mode}-f3-third-selected-test")
            if summary[mode]["f3_third_test_exit"] != 0:
                continue
        if (census is None or status["status"] not in ("measured", "partial") or test_exit != 0
                or any(code != 0 for code in (*group_exits.values(), *package_exits.values()))):
            continue
        try:
            raw, manifest, report = portable_mode(out, mode, status, census)
            (portable / f"{mode}.cover").write_bytes(raw)
            write_json(portable / f"{mode}.manifest.json", manifest)
            write_json(portable / f"{mode}.report.json", report)
            summary[mode] = {"status": status["status"], "statements": report["aggregate_statements"],
                             "profile_sha256": report["profile_sha256"], "test_exit": test_exit,
                             "group_test_exits": group_exits, "package_test_exits": package_exits}
            if extension is not None:
                summary[mode]["f4_test_exit"] = 0
            if f3_extension is not None:
                summary[mode]["f3_test_exit"] = 0
            if f3_second_extension is not None:
                summary[mode]["f3_second_test_exit"] = 0
            if f3_third_extension is not None:
                summary[mode]["f3_third_test_exit"] = 0
        except (OSError, ValueError, KeyError, TypeError):
            # Do not export local exception text. Keep it and all raw evidence
            # outside portable/. No portable measurement is claimed.
            for suffix in ("cover", "manifest.json", "report.json"):
                (portable / f"{mode}.{suffix}").unlink(missing_ok=True)
    write_json(portable / "summary.json", summary)
    return all(summary[m]["status"] == "measured" for m in ("normal", "race"))

def diagnostic(root, out, extension=None, f3_extension=None, f3_second_extension=None, f3_third_extension=None):
    result = {"scope": "Common65 exact ordinary selections; Node-effective graph; diagnostic only",
              "normal": {"status": "unavailable", "statements": None},
              "race": {"status": "unavailable", "statements": None}}
    try:
        directory = verify_module(root, out)
        census_raw = (HERE / "census.json").read_bytes()
        require(sha(census_raw) == CENSUS_HASH, "static census digest mismatch")
        census = json.loads(census_raw)
        result["census_sha256"] = CENSUS_HASH
        # Build the existing reporter before test execution. A missing tooling
        # dependency must not consume test work that cannot be reported.
        reporter = out / "ordinary-reporter"
        run_phase(root, out, "reporter-build", [
            "go", "build", "-o", str(reporter), "./.github/coverage/ordinary"])
        for mode in ("normal", "race"):
            # Distinct fresh output files; do not reuse normal as a race profile.
            try:
                profile = out / f"{mode}.cover"
                profile.write_bytes(selected_profiles(root, out, mode, directory, extension, f3_extension, f3_second_extension, f3_third_extension))
                manifest = out / f"{mode}.manifest.json"
                write_json(manifest, census_manifest(census, profile))
                raw = run_phase(root, out, f"{mode}-reporter", [
                    str(reporter), "-profile", str(profile),
                    "-functions", str(manifest), "-source-root", str(directory)])
                report = json.loads(raw)
                require(report["profile_sha256"] == sha(profile.read_bytes())
                        and report["profile_mode"] == "atomic"
                        and report["expected_statements"] == EXPECTED_STATEMENTS, "report binding mismatch")
                write_json(out / f"{mode}.report.json", report)
                result[mode] = {"status": "measured" if report["aggregate_statements"] is not None else "partial",
                                "statements": report["aggregate_statements"],
                                "profile_sha256": report["profile_sha256"]}
            except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as exc:
                result[mode]["reason"] = str(exc)
    except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired, zipfile.BadZipFile) as exc:
        for mode in ("normal", "race"):
            result[mode]["reason"] = str(exc)
    write_json(out / "result.json", result)
    return 0 if publish_portable(out, result, extension, f3_extension, f3_second_extension, f3_third_extension) else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--common-selector-version", choices=("base", "f4-r1", "f3-r33", "f3-r39", "f3-r43"), default="base")
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    return diagnostic(Path.cwd(), output, f4_selector("f4-r1" if args.common_selector_version in ("f3-r33", "f3-r39", "f3-r43") else args.common_selector_version), f3_selector(args.common_selector_version), f3_second_selector(args.common_selector_version), f3_third_selector(args.common_selector_version))


if __name__ == "__main__":
    sys.exit(main())
