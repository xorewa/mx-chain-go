package processing

import (
	"bytes"
	"encoding/binary"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/config"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon"
	consensusMock "github.com/multiversx/mx-chain-go/testscommon/consensus"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SP2-38: the metachain node of a DRWA deployment gives every registration
// candidate its funding owner and its effects owner, both built by the
// production factory over the node's own account store. A node that is not a
// deployment, and an execution shard, get neither. Installing them does not
// open the registration ingress and changes no ordinary call.

func qualSP238Owners(t *testing.T, node *qualSP225Node) *drwaMetaFinalityImport {
	t.Helper()
	node.pcf.gasSchedule = testscommon.NewGasScheduleNotifierMock(qualSP279CarrierSchedule())
	node.pcf.drwaHeaderProofVerifier = &consensusMock.HeaderSigVerifierMock{}
	node.pcf.config.StateTriesConfig.MaxStateTrieLevelInMemory = 5
	// The import owner's own dependencies, as the SP2-79 installation test supplies them.
	node.pcf.bootstrapComponents = &qualSP222Bootstrap{coordinator: &testscommon.ShardsCoordinatorMock{NoShards: 3, CurrentShard: core.MetachainShardId}}
	startup := *node.pcf.drwaInitialProgrammeStartup
	startup.Limits = config.DRWAInitialProgrammeLimits{RecordBytes: 4096, AggregateBytes: 1 << 16, Records: 100, RetainedBytes: 1 << 20,
		NewRecordsPerEpoch: 10, AdmissionRole: startup.Limits.AdmissionRole, IndependentRole: startup.Limits.IndependentRole}
	node.pcf.drwaInitialProgrammeStartup = &startup
	node.pcf.coreData.(*factoryMock.CoreComponentsMock).EnableEpochsHandlerField = enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	owner, err := node.pcf.newDRWAFinalityImport(node.user, &processMocks.HeaderValidatorMock{})
	require.NoError(t, err)
	installed, isMeta := owner.(*drwaMetaFinalityImport)
	require.True(t, isMeta)
	return installed
}

// Fixtures that first construct a host without authority-body bounds
// install its actual family source when those bounds are supplied.
func qualSP238BindBootstrapReadiness(t *testing.T, node *qualSP225Node, owners *drwaMetaFinalityImport) {
	t.Helper()
	binding, err := node.pcf.installDRWABootstrapReadinessOrigin(node.user, owners.DRWAConvergenceHost())
	require.NoError(t, err)
	require.NotNil(t, binding)
	owners.bootstrapReadiness = binding
}

func TestQualSP238RegistrationOwnersAreInstalledOnTheMetachainOfADeployment(t *testing.T) {
	enabled := qualSP225MetaNode(t, true, qualSP225GenesisStore(t, qualSP225Regulated))
	native := qualSP225MetaNode(t, false, qualSP225GenesisStore(t, qualSP225Regulated))
	owners := qualSP238Owners(t, enabled)
	require.NotNil(t, owners.DRWARegistrationEffects())
	require.NotNil(t, owners.DRWACarrierFunding())
	require.NotNil(t, owners.registrationDrivers)
	// Owner decision 69: the node's one open-effect accumulator is constructed
	// with the owners and already held by the admin-effect origin.
	require.NotNil(t, owners.DRWAOpenEffects())
	require.ErrorIs(t, owners.DRWAAdminEffects().SetOpenEffects(owners.DRWAOpenEffects()), drwa.ErrInvalidAdminEffect, "the origin holds it")

	// A node without DRWA has no classification owner and no import owner:
	// nothing is installed and nothing is refused.
	require.Nil(t, native.owner)
	require.NoError(t, installDRWARegistrationOwners(native.owner, nil))
	require.NoError(t, installDRWARegistrationOwners(nil, owners))
	require.NoError(t, installDRWARegistrationOwners(enabled.owner, nil), "an import owner that is not the metachain's installs nothing")

	require.NoError(t, installDRWARegistrationOwners(enabled.owner, owners))
	// Once: a second installation is refused.
	require.ErrorIs(t, installDRWARegistrationOwners(enabled.owner, owners), drwa.ErrInvalidRegistryRegistration)
	require.ErrorIs(t, enabled.owner.SetRegistrationEffects(owners.DRWARegistrationEffects()), drwa.ErrInvalidRegistryRegistration)
	require.ErrorIs(t, enabled.owner.SetRegistrationEffects(nil), drwa.ErrInvalidRegistryRegistration)
	require.ErrorIs(t, enabled.owner.SetRegistrationOpenEffects(owners.DRWAOpenEffects()), drwa.ErrInvalidRegistryRegistration,
		"the registrations of this node hold the accumulator")
	require.ErrorIs(t, enabled.owner.SetRegistrationOpenEffects(nil), drwa.ErrInvalidRegistryRegistration)
	require.NoError(t, enabled.owner.BeginExecution())

	// The ingress is still closed: both reserved functions are not executable.
	for _, function := range []string{"DRWARegisterToken", "DRWARegisterBootstrapIntent"} {
		output, err := enabled.system.RunSmartContractCall(qualSP225ESDTCall(function, []byte("argument")))
		if err == nil {
			require.NotEqual(t, vmcommon.Ok, output.ReturnCode, function)
		}
		enabled.requireUntouched(t)
	}

	// Ordinary calls of the ESDT system contract: the node without DRWA.
	run := func(label string, input func() *vmcommon.ContractCallInput) *vmcommon.VMOutput {
		t.Helper()
		expected, nativeErr := native.system.RunSmartContractCall(input())
		actual, enabledErr := enabled.system.RunSmartContractCall(input())
		require.Equal(t, nativeErr, enabledErr, label)
		require.Equal(t, expected, actual, label)
		return actual
	}
	issued := run("issue", func() *vmcommon.ContractCallInput {
		input := qualSP225ESDTCall("issue", []byte("OrdinaryToken"), []byte("ORDINARY"), big.NewInt(1000).Bytes(), []byte{2},
			[]byte("canPause"), []byte("true"), []byte("canFreeze"), []byte("true"))
		input.CallValue = big.NewInt(1000)
		return input
	})
	require.Equal(t, vmcommon.Ok, issued.ReturnCode, issued.ReturnMessage)
	for _, function := range qualSP225PublicMutations {
		run(function, func() *vmcommon.ContractCallInput { return qualSP225PublicCall(function, qualSP225Ordinary) })
	}
	nativeRoot, err := native.user.Commit()
	require.NoError(t, err)
	enabledRoot, err := enabled.user.Commit()
	require.NoError(t, err)
	require.Equal(t, nativeRoot, enabledRoot)

	// DEFECTS item 29: the calls above are raw system-VM calls whose output
	// no one applies, so the two roots above are the roots the nodes started
	// from; the comparison of the VM outputs stands. The comparison of the
	// committed state is made on the transaction route: the same ordinary
	// matrix through each node's own metachain transaction processor, the
	// enforced node carrying every installation of this row in the node's
	// own order (the registration owners among them) - equal per
	// transaction, roots equal and moved.
	qualSP225OrdinaryMatrixAsTransactions(t)
}

// qualSP238Callback is the callback of a member's delta from one shard, as the
// metachain processor hands it to the ESDT system contract.
func qualSP238Callback(token string, ordinal uint64, shard uint8, gas uint64) *vmcommon.ContractCallInput {
	caller := bytes.Clone(core.SystemAccountAddress)
	caller[len(caller)-1] = shard
	return &vmcommon.ContractCallInput{
		VMInput: vmcommon.VMInput{CallerAddr: caller, CallValue: big.NewInt(0), GasProvided: gas, CallType: vmData.AsynchronousCallBack,
			Arguments: [][]byte{{byte(vmcommon.Ok)}, []byte(token), binary.BigEndian.AppendUint64(nil, ordinal)}},
		RecipientAddr: bytes.Clone(core.ESDTSCAddress), Function: "callBack"}
}

// The callback entry of the metachain ESDT system contract, through the
// system VM the production factory builds: each shard's callback sets its bit
// once; the member is acknowledged when every shard answered; anything that is
// not the acknowledgement of a member this node holds gets the contract's own
// answer, the one a node without DRWA gives.
func TestQualSP238AcknowledgementThroughTheMetachainSystemVM(t *testing.T) {
	const token = "FRESH-abcdef"
	// This callback member has already been registered before its drivers run.
	enabled := qualSP225MetaNode(t, true, qualSP238HRegisteredStore(t,
		qualSP225GenesisStore(t, qualSP225Regulated), token))
	native := qualSP225MetaNode(t, false, qualSP225GenesisStore(t, qualSP225Regulated, token))
	// The two owners over the node's store, with a block source that names an
	// executing block: the production block source answers only inside an open
	// block of the import owner (their production construction is the
	// test above).
	prices, err := drwa.NewGasScheduleCarrierPricing(testscommon.NewGasScheduleNotifierMock(qualSP279CarrierSchedule()))
	require.NoError(t, err)
	limits := drwa.RegistrationResourceLimits{Records: 100, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 10}
	funding, err := drwa.NewCarrierFunding(drwa.ArgsCarrierFunding{Accounts: enabled.user, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: blake2b.NewBlake2b(), Block: &qualSP238Block{}, Prices: prices, Limits: limits, RecordBytes: 4096})
	require.NoError(t, err)
	effects, err := drwa.NewRegistrationEffectsOwner(drwa.ArgsRegistrationEffects{Accounts: enabled.user, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: blake2b.NewBlake2b(), Block: &qualSP238Block{}, Funding: funding, Gas: func() uint64 { return 0 }, Shards: 3,
		Limits: limits, RecordBytes: 4096})
	require.NoError(t, err)
	require.NoError(t, enabled.owner.SetRegistrationCarrierFunding(funding))
	require.NoError(t, enabled.owner.SetRegistrationEffects(effects))
	require.NoError(t, enabled.owner.BeginExecution())

	// A member as a registration leaves it: funded for three shards, recorded
	// with its ordinal. (The registration itself is still refused on this node.)
	member := binary.BigEndian.AppendUint64([]byte(token), 1)
	_, err = funding.Accept(drwa.RegistryDeltaCarrierClass, member, 3, 4000+3*60000)
	require.NoError(t, err)
	require.NoError(t, effects.Withhold(enabled.user, []byte(token), 1, nil))
	_, err = enabled.user.Commit()
	require.NoError(t, err)

	run := func(node *qualSP225Node, input *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
		return node.system.RunSmartContractCall(input)
	}
	// What the contract answers to a callback on a node without DRWA.
	baseline, baselineErr := run(native, qualSP238Callback(token, 1, 0, 60000))
	require.NoError(t, baselineErr)
	require.NotEqual(t, vmcommon.Ok, baseline.ReturnCode)

	direct := qualSP238Callback(token, 1, 0, 60000)
	direct.CallType = vmData.DirectCall
	stranger := qualSP238Callback(token, 1, 0, 60000)
	stranger.CallerAddr = bytes.Repeat([]byte{7}, 32)
	failed := qualSP238Callback(token, 1, 0, 60000)
	failed.Arguments[0] = []byte{byte(vmcommon.UserError)}
	for label, input := range map[string]*vmcommon.ContractCallInput{
		"a direct call that names the callback": direct,
		"a callback from another address":       stranger,
		"the callback of a refused delta":       failed,
		"another ordinal than the member's":     qualSP238Callback(token, 2, 0, 60000),
		"a token this node holds no member for": qualSP238Callback("OTHER-abcdef", 1, 0, 60000),
		"a shard the network does not have":     qualSP238Callback(token, 1, 3, 60000),
		"less gas than the retained completion": qualSP238Callback(token, 1, 0, 50999),
	} {
		expected, nativeErr := run(native, input)
		actual, enabledErr := run(enabled, input)
		require.Equal(t, nativeErr, enabledErr, label)
		require.Equal(t, expected, actual, label+": the contract's own answer")
		enabled.requireUntouched(t)
	}
	acknowledged, err := effects.MemberAcknowledged([]byte(token))
	require.NoError(t, err)
	require.False(t, acknowledged)

	// The driver operations through the same system VM. The readiness and
	// admin-effect owners are the production-built ones; the member owner is
	// the one above.
	production := qualSP238Owners(t, enabled)
	families, err := systemSmartContracts.NewDRWABurnRoleReader(enabled.user, &marshal.GogoProtoMarshalizer{})
	require.NoError(t, err)
	drivers, err := drwa.NewRegistrationDrivers(drwa.ArgsRegistrationDrivers{Members: effects, Readiness: production.DRWABurnForAllReadiness(),
		Effects: production.DRWAAdminEffects(), Families: families})
	require.NoError(t, err)
	require.NoError(t, enabled.owner.SetRegistrationDrivers(drivers))
	shardTwo := binary.BigEndian.AppendUint32(nil, 2)
	// Opening readiness before every shard acknowledged the member: refused.
	refusedOpen, err := run(enabled, qualSP225ESDTCall(drwa.RegistrationReadinessFunctionName, []byte(token)))
	require.NoError(t, err)
	require.Equal(t, vmcommon.UserError, refusedOpen.ReturnCode)
	require.Equal(t, "DRWA registration driver operation refused", refusedOpen.ReturnMessage)
	enabled.requireUntouched(t)
	// The delta of a shard that did not answer is sent again, paid by the call.
	redrive := qualSP225ESDTCall(drwa.RegistryDeltaRedriveFunctionName, []byte(token), shardTwo)
	redriven, err := run(enabled, redrive)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, redriven.ReturnCode, redriven.ReturnMessage)
	sent := 0
	for _, account := range redriven.OutputAccounts {
		for _, transfer := range account.OutputTransfers {
			sent++
			require.True(t, bytes.HasPrefix(transfer.Data, []byte(drwa.RegistryDeltaFunctionName+"@")))
			require.EqualValues(t, 60000, transfer.GasLimit, "the retained leg")
			require.EqualValues(t, 2, account.Address[len(account.Address)-1])
		}
	}
	require.Equal(t, 1, sent)
	require.EqualValues(t, redrive.GasProvided-4000-60000, redriven.GasRemaining, "the retained source work and one leg")
	_, err = enabled.user.Commit()
	require.NoError(t, err)
	// A node without DRWA has no such function.
	absent, err := run(native, qualSP225ESDTCall(drwa.RegistryDeltaRedriveFunctionName, []byte(token), shardTwo))
	require.NoError(t, err)
	require.Equal(t, vmcommon.FunctionNotFound, absent.ReturnCode)

	for i, shard := range []uint8{1, 1, 0, 2} {
		output, callErr := run(enabled, qualSP238Callback(token, 1, shard, 60000))
		require.NoError(t, callErr)
		require.Equal(t, vmcommon.Ok, output.ReturnCode, output.ReturnMessage)
		for _, account := range output.OutputAccounts {
			require.Empty(t, account.OutputTransfers, "an acknowledgement sends nothing")
		}
		if i == 1 {
			require.EqualValues(t, 60000, output.GasRemaining, "a repeated acknowledgement is charged nothing")
		} else {
			require.EqualValues(t, 60000-51000, output.GasRemaining, "the retained completion entry")
		}
		acknowledged, err = effects.MemberAcknowledged([]byte(token))
		require.NoError(t, err)
		require.Equal(t, i == 3, acknowledged, "after callback %d", i)
	}
}

// qualSP238Block is a block source that names a block in execution.
type qualSP238Block struct{}

func (b *qualSP238Block) IsInterfaceNil() bool { return b == nil }
func (b *qualSP238Block) ExecutingBlock() ([]byte, []byte, uint32, error) {
	return []byte("block hash"), []byte("header"), 12, nil
}

// Owner decision 53, condition 1: a call to the reserved manager identity gets
// the system VM's answer for an address without a system contract, on a node
// with DRWA and on one without.
func TestQualSP238CallToTheReservedManagerFindsNoSystemContract(t *testing.T) {
	for name, node := range map[string]*qualSP225Node{
		"DRWA node":     qualSP225MetaNode(t, true, qualSP225GenesisStore(t, qualSP225Regulated)),
		"ordinary node": qualSP225MetaNode(t, false, qualSP225GenesisStore(t, qualSP225Regulated)),
	} {
		for _, function := range []string{"setSpecialRole", "issue", "DRWARegisterToken", ""} {
			input := qualSP225ESDTCall(function, []byte("FRESH-abcdef"))
			input.RecipientAddr = drwa.ReservedManagerAddress()
			output, err := node.system.RunSmartContractCall(input)
			require.ErrorIs(t, err, vm.ErrUnknownSystemSmartContract, "%s %q", name, function)
			require.Nil(t, output, "%s %q", name, function)
		}
		node.requireUntouched(t)
	}
}

// A metachain node of a DRWA deployment knows the carrier functions by name,
// so that its result processing hands their legs on; a node without DRWA gets
// nothing. The names are entries only: nothing executes on the metachain.
func TestQualSP238MetachainKnowsTheCarrierFunctionsByName(t *testing.T) {
	store := qualSP225GenesisStore(t, qualSP225Regulated)
	for deployment, want := range map[bool]bool{true: true, false: false} {
		pcf := qualSP225Factory(t, core.MetachainShardId, deployment, store, integrationtests.CreateInMemoryShardAccountsDB())
		builtIns := qualSP225BuiltIns(t, pcf, store).BuiltInFunctionContainer()
		before := builtIns.Len()
		require.NoError(t, pcf.installDRWAMetachainCarrierNames(builtIns))
		for _, name := range drwa.MetachainCarrierFunctionNames() {
			function, err := builtIns.Get(name)
			if !want {
				require.Error(t, err, name)
				continue
			}
			require.NoError(t, err, name)
			_, err = function.ProcessBuiltinFunction(nil, nil, &vmcommon.ContractCallInput{})
			require.ErrorIs(t, err, drwa.ErrCarrierNotExecutableOnMetachain, name)
		}
		if want {
			require.Equal(t, before+len(drwa.MetachainCarrierFunctionNames()), builtIns.Len())
			require.Len(t, drwa.MetachainCarrierFunctionNames(), 7)
			require.ErrorIs(t, pcf.installDRWAMetachainCarrierNames(builtIns), drwa.ErrCarrierNotExecutableOnMetachain, "once")
		} else {
			require.Equal(t, before, builtIns.Len(), "an ordinary node's container is as upstream builds it")
		}
	}
}
