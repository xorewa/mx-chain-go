package processing

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	vmBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	wasmConfig "github.com/multiversx/mx-chain-vm-go/config"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/coordinator"
	"github.com/multiversx/mx-chain-go/process/drwa"
	processFactory "github.com/multiversx/mx-chain-go/process/factory"
	"github.com/multiversx/mx-chain-go/process/factory/containers"
	processMock "github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/process/smartContract/processorV2"
	"github.com/multiversx/mx-chain-go/process/smartContract/scrCommon"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	consensusMock "github.com/multiversx/mx-chain-go/testscommon/consensus"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/guardianMocks"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/multiversx/mx-chain-go/txcache"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts/defaults"
)

// P43 / INV-0 (Lane T, tests only). An ordinary token of every family, with
// every SP2-38 installation present, gives the same complete VM output (return
// code, message, return data, gas remaining, refund, output accounts, logs),
// the same error and the same committed state root as on a node without DRWA.
//
// The earlier INV-0 qualifiers compare ordinary calls on a node with the
// SP2-25 / SP2-35 / SP2-36 installations, but none of them builds the SP2-38
// installations (TestQualSP225InstalledMetaOrdinaryEquivalence,
// TestQualSP225InstalledShardRoutes/.../ordinary_equals_the_node_without_drwa,
// TestQualSP235InstalledShardOrdinaryNonceFamiliesEqualTheNodeWithoutDRWA,
// TestQualSP236InstalledMetaPublicCreatorTransferAndStop). This file builds
// both halves as the node's construction does:
//
//   - metachain: the carrier names in the built-in container before the system
//     VM (newMetaBlockProcessor order), then the finality import with its
//     registration owners, the registration ingress (its switch set), the
//     programme-authority installation, the bootstrap readiness origin, the
//     activation ingress and the setup operations;
//   - shard: the shard registry chain (registry delta, admin-effect
//     destination, lifecycle seal, bootstrap state, setup shard) and the setup
//     shard's header time, as newShardBlockProcessor does.
//
// Both nodes of a pair get the same flags, gas schedule, genesis store and
// headers; only the DRWA deployment differs. Any difference fails the test and
// is a defect report, never a fixture adjustment.
//
// Shard half of issue: covered here by
// TestQualLanetP43ShardHalfOfIssueEqualsTheNodeWithoutDRWA. The fungible issue
// with a non-zero initial supply is processed as a transaction by the
// metachain transaction processor and smart-contract processor (V2) over the
// installed system VM; the ESDTTransfer result it emits (sender
// core.ESDTSCAddress) is fed, exactly as emitted, to the shard's
// ProcessSmartContractResult on the shard node without DRWA and on the fully
// installed enforced shard node. No existing qualifier showed it: a read-only
// search of process/smartContract, vm/systemSmartContracts and
// factory/processing found none (upstream esdt_test.go TestEsdt_ExecuteIssue,
// L247, shows only the metachain producing the transfer).

func qualLanetP43Flags() *enableEpochsHandlerMock.EnableEpochsHandlerStub {
	return enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.ESDTFlag, common.StakeFlag, common.BuiltInFunctionsFlag,
		common.ESDTMultiTransferFlag, common.ESDTNFTCreateOnMultiShardFlag, common.MetaESDTSetFlag, common.ESDTRegisterAndSetAllRolesFlag,
		common.DynamicESDTFlag)
}

// qualLanetP43Schedule is the node's gas map with the carrier section of the
// SP2-79 installation test (synthetic, entry 59-A), the same on both nodes.
func qualLanetP43Schedule() map[string]map[string]uint64 {
	gas := wasmConfig.MakeGasMapForTests()
	defaults.FillGasMapInternal(gas, 1)
	for section, entries := range qualSP279CarrierSchedule() {
		gas[section] = entries
	}
	return gas
}

func qualLanetP43MetaNode(t *testing.T, deployment bool) *qualSP225Node {
	t.Helper()
	return qualLanetP43MetaNodeOver(t, deployment, qualSP225GenesisStore(t, qualSP225Regulated))
}

// qualLanetP43MetaNodeOver is the same node over a given genesis store (Lane
// E, DEFECTS item 29: the earlier installed-node tests bring their own).
func qualLanetP43MetaNodeOver(t *testing.T, deployment bool, user *state.AccountsDB) *qualSP225Node {
	t.Helper()
	return qualLanetP43MetaNodeWith(t, deployment, user, qualLanetP43Flags())
}

// qualLanetP43MetaNodeWith is the same node whose components (the hook among
// them) read the given epoch flags (Lane E, DEFECTS item 29: SP2-24's tests
// need a hook that issues header time).
func qualLanetP43MetaNodeWith(t *testing.T, deployment bool, user *state.AccountsDB, flags *enableEpochsHandlerMock.EnableEpochsHandlerStub) *qualSP225Node {
	t.Helper()
	peer := integrationtests.CreateInMemoryShardAccountsDB()
	pcf := qualSP225Factory(t, core.MetachainShardId, deployment, user, peer)
	pcf.coreData.(*factoryMock.CoreComponentsMock).EnableEpochsHandlerField = flags
	pcf.gasSchedule = testscommon.NewGasScheduleNotifierMock(qualLanetP43Schedule())
	if deployment {
		pcf.drwaNativeValidationSource = &nativeValidation.NativeValidationSource{
			ProtoMarshalizer: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(), ArgsParser: smartContract.NewArgumentParser(),
			EnableEpochsHandler: qualLanetP43Flags(), ChainID: "inert-chain",
		}
		startup := *pcf.drwaInitialProgrammeStartup
		startup.Limits = config.DRWAInitialProgrammeLimits{RecordBytes: 4096, FieldBytes: 2048, RoleBytes: 64, Members: 8, AggregateBytes: 1 << 16,
			Records: 100, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 10, AdmissionRole: []byte("admission role of the test"),
			IndependentRole: []byte("independent role of the test")}
		pcf.drwaInitialProgrammeStartup = &startup
		pcf.drwaRegistrationIngressInputs = &drwaRegistrationIngressInputs{maxValidity: 100, intentGas: 5000000, installGas: 4000000,
			withdrawGas: 4000000, cancelGas: 3000000}
		pcf.drwaActivationInputs = &drwaActivationInputs{gas: 4000000, total: 4, ordinary: 2, protected: 2, acknowledgeGas: 1000000}
		pcf.drwaHeaderProofVerifier = &consensusMock.HeaderSigVerifierMock{}
		pcf.config.StateTriesConfig.MaxStateTrieLevelInMemory = 5
	}
	// The bootstrap components the built-in container reads (the shard
	// coordinator and the guarded-account handler), identical on both nodes.
	pcf.bootstrapComponents = &qualLanetP43Bootstrap{&qualSP222Bootstrap{coordinator: &testscommon.ShardsCoordinatorMock{NoShards: 3, CurrentShard: core.MetachainShardId}}}
	// The metachain's built-in container as the node builds it
	// (blockProcessorCreator.go L739-745): upstream's built-in functions over
	// the node's accounts, with the DRWA carrier names on a deployment node.
	// Both nodes take the same crawler address, encoded by the node's own
	// address converter and DNS v2 address (the shared test config carries none it can decode).
	crawler, err := pcf.coreData.AddressPubKeyConverter().Encode(bytes.Repeat([]byte{7}, 32))
	require.NoError(t, err)
	pcf.config.BuiltInFunctions.AutomaticCrawlerAddresses = []string{crawler}
	pcf.config.BuiltInFunctions.DNSV2Addresses = []string{crawler}
	builtInFactory, err := pcf.createBuiltInFunctionContainer(user, make(map[string]struct{}))
	require.NoError(t, err)
	builtIns := builtInFactory.BuiltInFunctionContainer()
	require.NoError(t, pcf.installDRWAMetachainCarrierNames(builtIns))
	enabledAt, err := pcf.drwaHeaderTimeEnabledAt()
	require.NoError(t, err)
	factory, container, owner, err := pcf.createProcessingVMMeta(builtIns,
		builtInFactory.NFTStorageHandler(), builtInFactory.ESDTGlobalSettingsHandler(), &testscommon.EpochStartTriggerStub{}, enabledAt)
	require.NoError(t, err)
	qualLanetP43BuiltIns[pcf] = builtIns
	hook := factory.BlockChainHookImpl().(*hooks.BlockChainHookImpl)
	t.Cleanup(func() { _ = hook.Close() })
	system, err := container.Get(processFactory.SystemVirtualMachine)
	require.NoError(t, err)
	require.NoError(t, hook.SetCurrentHeader(&block.MetaBlock{Epoch: 12, Round: 440, Nonce: 5}))
	node := &qualSP225Node{pcf: pcf, user: user, peer: peer, factory: factory, system: system, hook: hook, owner: owner}
	if !deployment {
		require.Nil(t, owner)
		return node
	}

	// The import owner's own dependencies, as qualSP238Owners supplies them,
	// without replacing the node's epoch flags (both nodes keep the same).
	finality, err := pcf.newDRWAFinalityImport(user, &processMocks.HeaderValidatorMock{})
	require.NoError(t, err)
	_, isMeta := finality.(*drwaMetaFinalityImport)
	require.True(t, isMeta)
	require.NoError(t, installDRWARegistrationOwners(owner, finality))
	require.NoError(t, pcf.installDRWARegistrationIngress(owner))
	require.NotNil(t, pcf.DRWARegistrationIngress(), "the registration ingress is installed")
	require.NoError(t, pcf.installDRWAProgrammeAuthorityInstallation(finality))
	// The bootstrap readiness origin is installed inside newDRWAFinalityImport
	// (installDRWALifecycleSealOrigin, drwaLifecycleSeal.go L151-156), as the
	// node's own order has it; it is not installed a second time here.
	require.NoError(t, pcf.installDRWAActivationIngress(owner, finality))
	require.NoError(t, pcf.installDRWASetupOperations(owner, finality))
	return node
}

// qualLanetP43Issues are the ordinary issue and register calls of every
// family the ESDT system contract issues, including the dynamic variants.
func qualLanetP43Issues() map[string]func() *vmcommon.ContractCallInput {
	props := [][]byte{[]byte("canPause"), []byte("true"), []byte("canFreeze"), []byte("true"), []byte("canWipe"), []byte("true"),
		[]byte("canChangeOwner"), []byte("true"), []byte("canUpgrade"), []byte("true"), []byte("canAddSpecialRoles"), []byte("true")}
	paid := func(function string, arguments ...[]byte) func() *vmcommon.ContractCallInput {
		return func() *vmcommon.ContractCallInput {
			input := qualSP225ESDTCall(function, arguments...)
			input.CallValue = big.NewInt(1000)
			return input
		}
	}
	with := func(arguments ...[]byte) [][]byte { return append(arguments, props...) }
	return map[string]func() *vmcommon.ContractCallInput{
		"FNG":          paid("issue", with([]byte("OrdFungible"), []byte("ORDFNG"), big.NewInt(1000).Bytes(), []byte{2})...),
		"SFT":          paid("issueSemiFungible", with([]byte("OrdSemi"), []byte("ORDSFT"))...),
		"NFT":          paid("issueNonFungible", with([]byte("OrdNonFungible"), []byte("ORDNFT"))...),
		"META":         paid("registerMetaESDT", with([]byte("OrdMeta"), []byte("ORDMETA"), []byte{4})...),
		"ALL_SFT":      paid("registerAndSetAllRoles", []byte("OrdAll"), []byte("ORDALL"), []byte("SFT"), []byte{0}),
		"DYN_NFT":      paid("registerDynamic", []byte("OrdDynNFT"), []byte("ORDDNFT"), []byte("NFT")),
		"DYN_SFT":      paid("registerDynamic", []byte("OrdDynSFT"), []byte("ORDDSFT"), []byte("SFT")),
		"DYN_META":     paid("registerDynamic", []byte("OrdDynMeta"), []byte("ORDDMETA"), []byte("META"), []byte{4}),
		"DYN_ALL_SFT":  paid("registerAndSetAllRolesDynamic", []byte("OrdDynAll"), []byte("ORDDALL"), []byte("SFT")),
		"DYN_ALL_NFT":  paid("registerAndSetAllRolesDynamic", []byte("OrdDynAllN"), []byte("ORDDALLN"), []byte("NFT")),
		"DYN_ALL_META": paid("registerAndSetAllRolesDynamic", []byte("OrdDynAllM"), []byte("ORDDALLM"), []byte("META"), []byte{4}),
	}
}

// qualLanetP43Roles are the special roles set for one family on the metachain.
func qualLanetP43Roles(family string) [][]byte {
	if family == "FNG" {
		return [][]byte{[]byte(core.ESDTRoleLocalMint), []byte(core.ESDTRoleLocalBurn)}
	}
	if family == "NFT" || family == "DYN_NFT" || family == "DYN_ALL_NFT" {
		return [][]byte{[]byte(core.ESDTRoleNFTCreate), []byte(core.ESDTRoleNFTBurn)}
	}
	return [][]byte{[]byte(core.ESDTRoleNFTCreate), []byte(core.ESDTRoleNFTAddQuantity), []byte(core.ESDTRoleNFTBurn)}
}

// qualLanetP43IssuedToken finds the identifier an issue returned: in the return
// data (non-fungible families) or in the ESDTTransfer of the initial supply.
func qualLanetP43IssuedToken(output *vmcommon.VMOutput) string {
	if output == nil {
		return ""
	}
	for _, data := range output.ReturnData {
		if bytes.Count(data, []byte("-")) == 1 && len(data) > 7 {
			return string(data)
		}
	}
	for _, account := range output.OutputAccounts {
		for _, transfer := range account.OutputTransfers {
			parts := bytes.Split(transfer.Data, []byte("@"))
			if len(parts) > 1 && string(parts[0]) == core.BuiltInFunctionESDTTransfer {
				decoded, err := hexDecodeLanetP43(parts[1])
				if err == nil {
					return string(decoded)
				}
			}
		}
	}
	return ""
}

func hexDecodeLanetP43(value []byte) ([]byte, error) {
	decoded := make([]byte, len(value)/2)
	for i := range decoded {
		var b byte
		for _, c := range value[2*i : 2*i+2] {
			b <<= 4
			switch {
			case c >= '0' && c <= '9':
				b |= c - '0'
			case c >= 'a' && c <= 'f':
				b |= c - 'a' + 10
			default:
				return nil, drwa.ErrInvalidRegistryDelta
			}
		}
		decoded[i] = b
	}
	return decoded, nil
}

// TestQualLanetP43MetachainOrdinaryIssueAndRolesEqualTheNodeWithoutDRWA:
// issue (every family, dynamic variants included) and role set and unset of
// an ordinary token, on a metachain node with every SP2-38 installation and on
// a node without DRWA.
func TestQualLanetP43MetachainOrdinaryIssueAndRolesEqualTheNodeWithoutDRWA(t *testing.T) {
	enabled, native := qualLanetP43MetaNode(t, true), qualLanetP43MetaNode(t, false)
	require.NoError(t, enabled.owner.BeginExecution())
	nativeStart, err := native.user.RootHash()
	require.NoError(t, err)
	enabledStart, err := enabled.user.RootHash()
	require.NoError(t, err)
	require.Equal(t, nativeStart, enabledStart, "both nodes start from the same committed state")

	// Each call is a cross-shard transaction processed by the node's own
	// metachain transaction processor, so the comparison covers the return
	// code, the error, every emitted result (data, value, gas), every log and
	// the state each node wrote.
	nativeTx, nativeOut := qualLanetP43MetaTxs(t, native)
	enabledTx, enabledOut := qualLanetP43MetaTxs(t, enabled)
	nonce := uint64(0)
	run := func(name string, input func() *vmcommon.ContractCallInput) []*vmcommon.LogEntry {
		t.Helper()
		resultsFrom, logsFrom := len(nativeOut.results), len(nativeOut.logs)
		require.Equal(t, resultsFrom, len(enabledOut.results), name)
		expectedCode, nativeErr := nativeTx(qualLanetP43TxOf(input(), nonce))
		actualCode, enabledErr := enabledTx(qualLanetP43TxOf(input(), nonce))
		nonce++
		require.Equal(t, nativeErr, enabledErr, name)
		require.Equal(t, expectedCode, actualCode, name)
		require.Equal(t, nativeOut.results[resultsFrom:], enabledOut.results[resultsFrom:], name)
		require.Equal(t, nativeOut.logs[logsFrom:], enabledOut.logs[logsFrom:], name)
		return nativeOut.logs[logsFrom:]
	}

	holder := bytes.Repeat([]byte{2}, 32)
	issued := 0
	families := make([]string, 0)
	issues := qualLanetP43Issues()
	for family := range issues {
		families = append(families, family)
	}
	sort.Strings(families)
	for _, family := range families {
		input := issues[family]()
		logs := run(family+"/issue", issues[family])
		token := qualLanetP43TokenFromLogs(logs, input.Function)
		t.Logf("%s: %s token %q", family, input.Function, token)
		if token == "" {
			continue
		}
		issued++
		roles := qualLanetP43Roles(family)
		set := append([][]byte{[]byte(token), holder}, roles...)
		run(family+"/setSpecialRole", func() *vmcommon.ContractCallInput { return qualSP225ESDTCall("setSpecialRole", set...) })
		run(family+"/setSpecialRole_again", func() *vmcommon.ContractCallInput { return qualSP225ESDTCall("setSpecialRole", set...) })
		run(family+"/unSetSpecialRole", func() *vmcommon.ContractCallInput { return qualSP225ESDTCall("unSetSpecialRole", set...) })
		run(family+"/getTokenProperties", func() *vmcommon.ContractCallInput {
			return qualSP225ESDTCall("getTokenProperties", []byte(token))
		})
	}
	require.Equal(t, len(families), issued, "every family's ordinary issue really happened")

	nativeRoot, err := native.user.Commit()
	require.NoError(t, err)
	enabledRoot, err := enabled.user.Commit()
	require.NoError(t, err)
	_, err = enabled.peer.Commit()
	require.NoError(t, err)
	require.Equal(t, nativeRoot, enabledRoot, "identical ordinary state delta on the metachain")
	require.NotEqual(t, nativeStart, nativeRoot, "the calls changed the metachain state")
	require.NoError(t, enabled.owner.Committed())
}

// qualLanetP43TokenFromLogs is the identifier an issue logged: the first topic
// of the log entry the ESDT system contract writes under the call's name.
func qualLanetP43TokenFromLogs(logs []*vmcommon.LogEntry, function string) string {
	for _, entry := range logs {
		if string(entry.Identifier) == function && len(entry.Topics) > 0 && bytes.Count(entry.Topics[0], []byte("-")) == 1 {
			return string(entry.Topics[0])
		}
	}
	return ""
}

// qualLanetP43ShardFamilies are the nonce-bearing families on a shard,
// dynamic variants included.
var qualLanetP43ShardFamilies = map[string]core.ESDTType{
	"NFT": core.NonFungibleV2, "SFT": core.SemiFungible, "META": core.MetaFungible,
	"DNFT": core.DynamicNFT, "DSFT": core.DynamicSFT, "DMETA": core.DynamicMeta,
}

const qualLanetP43Fungible = "ORDFNG-abcdef"

func qualLanetP43Token(family string) string { return "ORD" + family + "-abcdef" }

func qualLanetP43Quantity(family string) int64 {
	if family == "NFT" || family == "DNFT" {
		return 1
	}
	return 5
}

// qualLanetP43ShardStore holds the sender's fungible balance with the local
// mint and burn roles, and the nonce roles of every family.
func qualLanetP43ShardStore(t *testing.T, sender []byte) *state.AccountsDB {
	t.Helper()
	db := integrationtests.CreateInMemoryShardAccountsDB()
	marshaller := &marshal.GogoProtoMarshalizer{}
	account, err := db.LoadAccount(sender)
	require.NoError(t, err)
	user := account.(state.UserAccountHandler)
	balance, err := marshaller.Marshal(&esdt.ESDigitalToken{Type: uint32(core.Fungible), Value: big.NewInt(100)})
	require.NoError(t, err)
	require.NoError(t, user.SaveKeyValue(qualSP225TokenKey(qualLanetP43Fungible), balance))
	roles, err := marshaller.Marshal(&esdt.ESDTRoles{Roles: [][]byte{[]byte(core.ESDTRoleLocalMint), []byte(core.ESDTRoleLocalBurn)}})
	require.NoError(t, err)
	require.NoError(t, user.SaveKeyValue([]byte(core.ProtectedKeyPrefix+core.ESDTRoleIdentifier+core.ESDTKeyIdentifier+qualLanetP43Fungible), roles))
	for family := range qualLanetP43ShardFamilies {
		nonceRoles, marshalErr := marshaller.Marshal(&esdt.ESDTRoles{Roles: [][]byte{[]byte(core.ESDTRoleNFTCreate),
			[]byte(core.ESDTRoleNFTAddQuantity), []byte(core.ESDTRoleNFTBurn), []byte(core.ESDTRoleNFTAddURI), []byte(core.ESDTRoleNFTUpdateAttributes)}})
		require.NoError(t, marshalErr)
		require.NoError(t, user.SaveKeyValue([]byte(core.ProtectedKeyPrefix+core.ESDTRoleIdentifier+core.ESDTKeyIdentifier+qualLanetP43Token(family)), nonceRoles))
	}
	require.NoError(t, db.SaveAccount(user))
	_, err = db.Commit()
	require.NoError(t, err)
	return db
}

// qualLanetP43ShardNode builds a shard node as newShardBlockProcessor does: the
// shard registry chain in the built-in container before the VM, then the setup
// shard's header time. The items of nonces 1..3 are created natively before
// DRWA's enforcement point so that both nodes start from the same state.
func qualLanetP43ShardNode(t *testing.T, deployment bool) *qualSP222Shard {
	t.Helper()
	sender, another := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	store := qualLanetP43ShardStore(t, sender)
	pcf := qualSP225Factory(t, 0, deployment, store, integrationtests.CreateInMemoryShardAccountsDB())
	qualSP224SupernovaFrom12(pcf)
	pcf.bootstrapComponents.ShardCoordinator().(*testscommon.ShardsCoordinatorMock).ComputeIdCalled = func(address []byte) uint32 {
		if bytes.Equal(address, core.ESDTSCAddress) {
			return core.MetachainShardId
		}
		return 0
	}
	gas := make(map[string]map[string]uint64)
	for name, value := range map[string]interface{}{"BaseOperationCost": vmcommon.BaseOperationCost{}, "BuiltInCost": vmcommon.BuiltInCost{}} {
		gas[name] = qualLanetP43FieldGas(value)
	}
	builtIns, err := vmBuiltins.NewBuiltInFunctionsCreator(vmBuiltins.ArgsCreateBuiltInFunctionContainer{
		Accounts: store, Marshalizer: &marshal.GogoProtoMarshalizer{}, ShardCoordinator: pcf.bootstrapComponents.ShardCoordinator(),
		MapDNSAddresses: map[string]struct{}{}, MapDNSV2Addresses: map[string]struct{}{}, GasMap: gas,
		EnableEpochsHandler: enableEpochsHandlerMock.NewEnableEpochsHandlerStub(vmBuiltins.SaveToSystemAccountFlag, vmBuiltins.SendAlwaysFlag,
			vmBuiltins.ESDTNFTImprovementV1Flag, vmBuiltins.EGLDInESDTMultiTransferFlag, vmBuiltins.CheckTransferFlag,
			vmBuiltins.CheckCorrectTokenIDForTransferRoleFlag, vmBuiltins.DynamicEsdtFlag, vmBuiltins.ValueLengthCheckFlag),
		GuardedAccountHandler: &guardianMocks.GuardedAccountHandlerStub{}, MaxNumOfAddressesForTransferRole: 100, ConfigAddress: bytes.Repeat([]byte{9}, 32),
	})
	require.NoError(t, err)
	require.NoError(t, builtIns.CreateBuiltInFunctionContainer())
	handler, err := pcf.installDRWAShardRegistry(store, builtIns.BuiltInFunctionContainer())
	require.NoError(t, err)
	if deployment {
		require.NotNil(t, handler, "the shard registry chain is installed")
	}
	factory, err := pcf.createVMFactoryShard(store, &testscommon.MissingTrieNodesNotifierStub{}, builtIns.BuiltInFunctionContainer(),
		&testscommon.ESDTTransferParserStub{}, &sync.RWMutex{}, pcf.config.SmartContractsStorage, builtIns.NFTStorageHandler(),
		builtIns.ESDTGlobalSettingsHandler(), &testscommon.EpochStartTriggerStub{})
	require.NoError(t, err)
	hook := factory.BlockChainHookImpl().(*hooks.BlockChainHookImpl)
	t.Cleanup(func() { _ = hook.Close() })
	require.NoError(t, builtIns.SetPayableHandler(hook))
	require.NoError(t, pcf.bindDRWASetupShardTime(hook, store))
	n := &qualSP222Shard{qualSP225Shard: &qualSP225Shard{pcf: pcf, store: store, hook: hook, sender: sender, another: another}, handler: handler,
		builtIns: builtIns.BuiltInFunctionContainer()}

	if handler != nil {
		require.NoError(t, handler.BeginExecution())
	}
	types := builtIns.ESDTGlobalSettingsHandler().(vmcommon.GlobalMetadataHandler)
	require.NoError(t, hook.SetCurrentHeader(&block.Header{Epoch: 11, Round: 440, Nonce: 4}))
	for family, tokenType := range qualLanetP43ShardFamilies {
		token := qualLanetP43Token(family)
		require.NoError(t, types.SetTokenType(qualSP225TokenKey(token), uint32(tokenType)))
		for nonce := byte(1); nonce <= 3; nonce++ {
			output, createErr := hook.ProcessBuiltInFunction(n.call(core.BuiltInFunctionESDTNFTCreate, n.sender, []byte(token),
				big.NewInt(qualLanetP43Quantity(family)).Bytes(), []byte("name"), nil, nil, nil, []byte("uri")))
			require.NoError(t, createErr, token)
			require.Equal(t, [][]byte{{nonce}}, output.ReturnData, token)
		}
	}
	_, err = store.Commit()
	require.NoError(t, err)
	if handler != nil {
		require.NoError(t, handler.Committed())
		require.NoError(t, handler.BeginExecution())
	}
	require.NoError(t, hook.SetCurrentHeader(&block.Header{Epoch: 12, Round: 440, Nonce: 5}))
	return n
}

func qualLanetP43FieldGas(value interface{}) map[string]uint64 {
	gas := make(map[string]uint64)
	for _, name := range qualLanetP43Fields(value) {
		gas[name] = 7
	}
	return gas
}

// qualLanetP43ShardCalls are the ordinary shard calls of one pair of nodes:
// fungible transfer, multi-transfer, local mint and burn, role set and unset at
// the destination; and per nonce family create, add quantity, transfer,
// multi-transfer and burn over existing, absent and edge nonces.
func qualLanetP43ShardCalls(n *qualSP222Shard) map[string]*vmcommon.ContractCallInput {
	system := func(function string, recipient []byte, arguments ...[]byte) *vmcommon.ContractCallInput {
		input := n.call(function, recipient, arguments...)
		input.CallerAddr = bytes.Clone(core.ESDTSCAddress)
		return input
	}
	calls := map[string]*vmcommon.ContractCallInput{
		"FNG/transfer":       n.call(core.BuiltInFunctionESDTTransfer, n.another, []byte(qualLanetP43Fungible), big.NewInt(10).Bytes()),
		"FNG/multi_transfer": n.call(core.BuiltInFunctionMultiESDTNFTTransfer, n.sender, n.another, []byte{1}, []byte(qualLanetP43Fungible), []byte{0}, big.NewInt(10).Bytes()),
		"FNG/local_mint":     n.call(core.BuiltInFunctionESDTLocalMint, n.sender, []byte(qualLanetP43Fungible), big.NewInt(10).Bytes()),
		"FNG/local_burn":     n.call(core.BuiltInFunctionESDTLocalBurn, n.sender, []byte(qualLanetP43Fungible), big.NewInt(10).Bytes()),
		"FNG/set_role":       system(core.BuiltInFunctionSetESDTRole, n.another, []byte(qualLanetP43Fungible), []byte(core.ESDTRoleLocalMint)),
		"FNG/unset_role":     system(core.BuiltInFunctionUnSetESDTRole, n.another, []byte(qualLanetP43Fungible), []byte(core.ESDTRoleLocalMint)),
	}
	for family := range qualLanetP43ShardFamilies {
		token := []byte(qualLanetP43Token(family))
		calls[family+"/create"] = n.call(core.BuiltInFunctionESDTNFTCreate, n.sender, token, big.NewInt(qualLanetP43Quantity(family)).Bytes(),
			[]byte("name"), nil, nil, nil, []byte("uri"))
		calls[family+"/create_zero"] = n.call(core.BuiltInFunctionESDTNFTCreate, n.sender, token, []byte{}, []byte("name"), nil, nil, nil, []byte("uri"))
		calls[family+"/set_role"] = system(core.BuiltInFunctionSetESDTRole, n.another, token, []byte(core.ESDTRoleNFTCreate))
		calls[family+"/unset_role"] = system(core.BuiltInFunctionUnSetESDTRole, n.another, token, []byte(core.ESDTRoleNFTCreate))
		for _, nonce := range []uint64{1, 2, 4, 0} {
			id, one := qualSP235Nonce(nonce), []byte{1}
			prefix := family + "/nonce_" + strconv.FormatUint(nonce, 10)
			calls[prefix+"/add_quantity"] = n.call(core.BuiltInFunctionESDTNFTAddQuantity, n.sender, token, id, one)
			calls[prefix+"/transfer"] = n.call(core.BuiltInFunctionESDTNFTTransfer, n.sender, token, id, one, n.another)
			calls[prefix+"/multi_transfer"] = n.call(core.BuiltInFunctionMultiESDTNFTTransfer, n.sender, n.another, one, token, id, one)
			calls[prefix+"/burn"] = n.call(core.BuiltInFunctionESDTNFTBurn, n.sender, token, id, one)
		}
	}
	return calls
}

// TestQualLanetP43ShardOrdinaryFamiliesEqualTheNodeWithoutDRWA: the shard half
// of P43. The calls run in one fixed order on both nodes, each pair compared,
// then the committed roots.
func TestQualLanetP43ShardOrdinaryFamiliesEqualTheNodeWithoutDRWA(t *testing.T) {
	enabled, native := qualLanetP43ShardNode(t, true), qualLanetP43ShardNode(t, false)
	require.NotNil(t, enabled.handler)
	require.Nil(t, native.handler, "a node without DRWA has no shard registry")
	nativeStart, err := native.store.RootHash()
	require.NoError(t, err)
	enabledStart, err := enabled.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, nativeStart, enabledStart, "both nodes start from the same committed state")

	expected, actual := qualLanetP43ShardCalls(native), qualLanetP43ShardCalls(enabled)
	names := make([]string, 0, len(expected))
	for name := range expected {
		names = append(names, name)
	}
	qualLanetP43Sort(names)
	succeeded := 0
	for _, name := range names {
		want, nativeErr := native.hook.ProcessBuiltInFunction(expected[name])
		got, enabledErr := enabled.hook.ProcessBuiltInFunction(actual[name])
		require.Equal(t, nativeErr, enabledErr, name)
		require.Equal(t, want, got, name)
		if nativeErr == nil {
			succeeded++
		}
	}
	require.Greater(t, succeeded, len(qualLanetP43ShardFamilies)*2, "the ordinary effects really happened")
	require.Less(t, succeeded, len(names), "native refusals are compared too")

	nativeRoot, err := native.store.Commit()
	require.NoError(t, err)
	enabledRoot, err := enabled.store.Commit()
	require.NoError(t, err)
	require.Equal(t, nativeRoot, enabledRoot, "identical ordinary state delta on the shard")
	require.NotEqual(t, nativeStart, nativeRoot)
	require.NoError(t, enabled.handler.Committed())
}

func qualLanetP43Fields(value interface{}) []string {
	typ := reflect.TypeOf(value)
	names := make([]string, 0, typ.NumField())
	for i := 0; i < typ.NumField(); i++ {
		names = append(names, typ.Field(i).Name)
	}
	return names
}

func qualLanetP43Sort(names []string) { sort.Strings(names) }

// qualLanetP43Recorder keeps what a smart-contract processor emits: its
// results (through the intermediate-transaction forwarder) and its logs.
type qualLanetP43Recorder struct {
	results []data.TransactionHandler
	logs    []*vmcommon.LogEntry
}

func qualLanetP43Fees() *economicsmocks.EconomicsHandlerMock {
	return &economicsmocks.EconomicsHandlerMock{
		ComputeTxFeeCalled: func(tx data.TransactionWithFeeHandler) *big.Int {
			return core.SafeMul(tx.GetGasLimit(), tx.GetGasPrice())
		},
		ComputeFeeForProcessingCalled: func(tx data.TransactionWithFeeHandler, gas uint64) *big.Int {
			return core.SafeMul(tx.GetGasPrice(), gas)
		},
		ComputeGasLimitCalled:     func(data.TransactionWithFeeHandler) uint64 { return 1 },
		MaxGasLimitPerBlockCalled: func(uint32) uint64 { return 1 << 40 },
		MaxGasLimitPerTxCalled:    func() uint64 { return 1 << 40 },
	}
}

// qualLanetP43SCProcessor is the smart-contract processor (V2) of one node
// over its own accounts, hook and built-in container, with the same
// synthetic fee, gas and log collaborators on every node (as in the SP2-23
// denial world).
func qualLanetP43SCProcessor(t *testing.T, accounts state.AccountsAdapter, hook *hooks.BlockChainHookImpl,
	builtIns vmcommon.BuiltInFunctionContainer, vms process.VirtualMachinesContainer, shards sharding.Coordinator,
	gasSchedule core.GasScheduleNotifier) (process.SmartContractProcessorFacade, process.TxTypeHandler, *qualLanetP43Recorder) {
	t.Helper()
	recorder := &qualLanetP43Recorder{}
	codec := &marshal.GogoProtoMarshalizer{}
	converter := testscommon.NewPubkeyConverterMock(32)
	esdtParser, err := parsers.NewESDTTransferParser(codec)
	require.NoError(t, err)
	kinds, err := coordinator.NewTxTypeHandler(coordinator.ArgNewTxTypeHandler{
		PubkeyConverter: converter, ShardCoordinator: shards, BuiltInFunctions: builtIns,
		ArgumentParser: parsers.NewCallArgsParser(), ESDTTransferParser: esdtParser, EnableEpochsHandler: qualLanetP43Flags(),
	})
	require.NoError(t, err)
	forwarder := &processMock.IntermediateTransactionHandlerMock{AddIntermediateTransactionsCalled: func(txs []data.TransactionHandler, _ []byte) error {
		recorder.results = append(recorder.results, txs...)
		return nil
	}}
	logs := &processMock.TxLogsProcessorStub{SaveLogCalled: func(_ []byte, _ data.TransactionHandler, entries []*vmcommon.LogEntry) error {
		recorder.logs = append(recorder.logs, entries...)
		return nil
	}}
	contracts, err := processorV2.NewSmartContractProcessorV2(scrCommon.ArgsNewSmartContractProcessor{
		VmContainer: vms, ArgsParser: smartContract.NewArgumentParser(), Hasher: blake2b.NewBlake2b(), Marshalizer: codec,
		AccountsDB: accounts, BlockChainHook: hook, BuiltInFunctions: builtIns,
		PubkeyConv: converter, ShardCoordinator: shards, ScrForwarder: forwarder, BadTxForwarder: forwarder,
		TxFeeHandler: &processMock.FeeAccumulatorStub{}, TxLogsProcessor: logs, EconomicsFee: qualLanetP43Fees(),
		TxTypeHandler: kinds, GasHandler: &testscommon.GasHandlerStub{}, EnableEpochsHandler: qualLanetP43Flags(),
		EnableRoundsHandler: &testscommon.EnableRoundsHandlerStub{},
		GasSchedule:         gasSchedule, WasmVMChangeLocker: &sync.RWMutex{}, VMOutputCacher: txcache.NewDisabledCache(),
	})
	require.NoError(t, err)
	return contracts, kinds, recorder
}

// qualLanetP43Bootstrap adds the guarded-account handler to the SP2-22
// bootstrap components (a synthetic collaborator, the same on every node).
type qualLanetP43Bootstrap struct{ *qualSP222Bootstrap }

func (b *qualLanetP43Bootstrap) GuardedAccountHandler() process.GuardedAccountHandler {
	return &guardianMocks.GuardedAccountHandlerStub{}
}

// qualLanetP43BuiltIns is each test node's metachain built-in container.
var qualLanetP43BuiltIns = map[*processComponentsFactory]vmcommon.BuiltInFunctionContainer{}

// qualLanetP43MetaTxs is one metachain node's transaction processor: the
// metachain transaction processor over the smart-contract processor (V2), the
// installed system VM and the node's own built-in container and accounts. It
// returns a function that processes one cross-shard transaction and what the
// node emitted, so state, results and logs are the node's own.
func qualLanetP43MetaTxs(t *testing.T, node *qualSP225Node) (func(*transaction.Transaction) (vmcommon.ReturnCode, error), *qualLanetP43Recorder) {
	t.Helper()
	vms := containers.NewVirtualMachinesContainer()
	require.NoError(t, vms.Add(processFactory.SystemVirtualMachine, node.system))
	shards, err := sharding.NewMultiShardCoordinator(3, core.MetachainShardId)
	require.NoError(t, err)
	builtIns, found := qualLanetP43BuiltIns[node.pcf]
	require.True(t, found, "the node's built-in container")
	contracts, kinds, recorder := qualLanetP43SCProcessor(t, node.user, node.hook, builtIns, vms, shards, node.pcf.gasSchedule)
	transactions, err := nativeValidation.NewMetaTxProcessor(nativeValidation.ArgsNewMetaTxProcessor{
		Hasher: blake2b.NewBlake2b(), Marshalizer: &marshal.GogoProtoMarshalizer{}, Accounts: node.user,
		PubkeyConv: testscommon.NewPubkeyConverterMock(32), ShardCoordinator: shards,
		ScProcessor: contracts, TxTypeHandler: kinds, EconomicsFee: qualLanetP43Fees(), EnableEpochsHandler: qualLanetP43Flags(),
		GuardianChecker: &guardianMocks.GuardedAccountHandlerStub{}, TxVersionChecker: &testscommon.TxVersionCheckerStub{},
	})
	require.NoError(t, err)
	return transactions.ProcessTransaction, recorder
}

// qualLanetP43TxOf is the transaction carrying an ESDT system contract call.
func qualLanetP43TxOf(input *vmcommon.ContractCallInput, nonce uint64) *transaction.Transaction {
	call := input.Function
	for _, argument := range input.Arguments {
		call += "@" + qualLanetP43Hex(argument)
	}
	return &transaction.Transaction{Nonce: nonce, SndAddr: bytes.Clone(input.CallerAddr), RcvAddr: bytes.Clone(input.RecipientAddr),
		Value: new(big.Int).Set(input.CallValue), GasPrice: 1, GasLimit: 60_000_000, Data: []byte(call), ChainID: []byte("inert-chain"), Version: 1}
}

// qualLanetP43IssueOnTheMetachain processes the ordinary fungible issue (supply
// 1000, 2 decimals) as a cross-shard transaction on one metachain node and
// returns what it emitted.
func qualLanetP43IssueOnTheMetachain(t *testing.T, node *qualSP225Node, issuer []byte) *qualLanetP43Recorder {
	t.Helper()
	process, recorder := qualLanetP43MetaTxs(t, node)
	input := qualSP225ESDTCall("issue", []byte("OrdFungible"), []byte("ORDFNG"), big.NewInt(1000).Bytes(), []byte{2},
		[]byte("canChangeOwner"), []byte("true"))
	input.CallerAddr, input.CallValue = bytes.Clone(issuer), big.NewInt(1000)
	code, err := process(qualLanetP43TxOf(input, 0))
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code, "the ordinary issue is accepted on the metachain")
	return recorder
}

func qualLanetP43Hex(value []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, 2*len(value))
	for _, b := range value {
		out = append(out, digits[b>>4], digits[b&0x0f])
	}
	return string(out)
}

// qualLanetP43InitialSupply is the ESDTTransfer result of the ESDT system
// contract among what the metachain emitted: the issue's initial supply.
func qualLanetP43InitialSupply(t *testing.T, recorder *qualLanetP43Recorder) *smartContractResult.SmartContractResult {
	t.Helper()
	var found *smartContractResult.SmartContractResult
	for i, result := range recorder.results {
		if scr, isSCR := result.(*smartContractResult.SmartContractResult); isSCR {
			t.Logf("emitted %d: snd %x rcv %x value %s data %q", i, scr.SndAddr, scr.RcvAddr, scr.Value, scr.Data)
		}
		scr, isSCR := result.(*smartContractResult.SmartContractResult)
		if !isSCR || !bytes.Equal(scr.SndAddr, core.ESDTSCAddress) {
			continue
		}
		if bytes.HasPrefix(scr.Data, []byte(core.BuiltInFunctionESDTTransfer+"@")) {
			require.Nil(t, found, "exactly one initial-supply transfer")
			found = scr
		}
	}
	require.NotNil(t, found, "the metachain emitted the initial-supply transfer")
	return found
}

// TestQualLanetP43ShardHalfOfIssueEqualsTheNodeWithoutDRWA: the fungible issue
// with a non-zero initial supply. The metachain half emits the same results on
// the node without DRWA and on the fully installed one; the initial-supply
// result, exactly as emitted, is then consumed by the shard's
// ProcessSmartContractResult on the shard node without DRWA and on the fully
// installed enforced shard node: return code, error, emitted results, logs and
// committed root are equal.
func TestQualLanetP43ShardHalfOfIssueEqualsTheNodeWithoutDRWA(t *testing.T) {
	metaEnabled, metaNative := qualLanetP43MetaNode(t, true), qualLanetP43MetaNode(t, false)
	require.NoError(t, metaEnabled.owner.BeginExecution())
	issuer := bytes.Repeat([]byte{1}, 32)
	emittedNative := qualLanetP43IssueOnTheMetachain(t, metaNative, issuer)
	emittedEnabled := qualLanetP43IssueOnTheMetachain(t, metaEnabled, issuer)
	require.Equal(t, emittedNative.results, emittedEnabled.results, "the metachain half emits the same results on both nodes")
	require.Equal(t, emittedNative.logs, emittedEnabled.logs)
	supply := qualLanetP43InitialSupply(t, emittedNative)
	enabledSupply := qualLanetP43InitialSupply(t, emittedEnabled)
	require.Equal(t, supply, enabledSupply)
	require.Equal(t, issuer, supply.RcvAddr)
	fields := strings.Split(string(supply.Data), "@")
	require.Len(t, fields, 3)
	tokenBytes, err := hex.DecodeString(fields[1])
	require.NoError(t, err)
	require.NotEmpty(t, tokenBytes)
	token := string(tokenBytes)
	quantity, ok := new(big.Int).SetString(fields[2], 16)
	require.True(t, ok)
	require.Equal(t, big.NewInt(1000), quantity)
	t.Logf("initial-supply result: data %q value %s gas %d", supply.Data, supply.Value, supply.GasLimit)

	shardEnabled, shardNative := qualLanetP43ShardNode(t, true), qualLanetP43ShardNode(t, false)
	nativeStart, err := shardNative.store.RootHash()
	require.NoError(t, err)
	enabledStart, err := shardEnabled.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, nativeStart, enabledStart)

	consume := func(n *qualSP222Shard, supply *smartContractResult.SmartContractResult) (vmcommon.ReturnCode, error, *qualLanetP43Recorder) {
		t.Helper()
		shards := n.pcf.bootstrapComponents.ShardCoordinator()
		contracts, _, recorder := qualLanetP43SCProcessor(t, n.store, n.hook, n.builtIns, containers.NewVirtualMachinesContainer(), shards,
			n.pcf.gasSchedule)
		scr := *supply
		code, processErr := contracts.ProcessSmartContractResult(&scr)
		return code, processErr, recorder
	}
	require.Zero(t, shardNative.balance(t, issuer, token))
	require.Zero(t, shardEnabled.balance(t, issuer, token))
	nativeCode, nativeErr, nativeOut := consume(shardNative, supply)
	enabledCode, enabledErr, enabledOut := consume(shardEnabled, enabledSupply)
	require.NoError(t, nativeErr)
	require.NoError(t, enabledErr)
	require.Equal(t, vmcommon.Ok, nativeCode)
	require.Equal(t, vmcommon.Ok, enabledCode)
	require.Equal(t, int64(1000), shardNative.balance(t, issuer, token))
	require.Equal(t, int64(1000), shardEnabled.balance(t, issuer, token))
	require.Equal(t, nativeErr, enabledErr)
	require.Equal(t, nativeCode, enabledCode)
	require.Equal(t, nativeOut.results, enabledOut.results, "the same results emitted on the shard")
	require.Equal(t, nativeOut.logs, enabledOut.logs, "the same logs on the shard")
	t.Logf("shard consumption: code %s error %v results %d logs %d", nativeCode, nativeErr, len(nativeOut.results), len(nativeOut.logs))

	nativeRoot, err := shardNative.store.Commit()
	require.NoError(t, err)
	enabledRoot, err := shardEnabled.store.Commit()
	require.NoError(t, err)
	require.Equal(t, nativeRoot, enabledRoot, "identical state after the initial supply on the shard")
	require.NoError(t, shardEnabled.handler.Committed())
	// The metachain half's state, committed on both nodes before the enabled
	// node's import owner records the block as committed.
	metaNativeRoot, err := metaNative.user.Commit()
	require.NoError(t, err)
	metaEnabledRoot, err := metaEnabled.user.Commit()
	require.NoError(t, err)
	_, err = metaEnabled.peer.Commit()
	require.NoError(t, err)
	require.Equal(t, metaNativeRoot, metaEnabledRoot, "identical metachain state after the issue")
	require.NoError(t, metaEnabled.owner.Committed())
}
