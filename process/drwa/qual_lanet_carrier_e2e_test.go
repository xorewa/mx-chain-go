package drwa

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common/enablers"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/block/postprocess"
	"github.com/multiversx/mx-chain-go/process/coordinator"
	"github.com/multiversx/mx-chain-go/process/guardian"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
)

// Measurement (Lane T, Lane E's answer to Lane T's open gap): one accepted
// registration end to end, as a network carries it.
//
//  1. The metachain: the original through metaTxProcessor.ProcessTransactionWithDRWA
//     (lanetMetaOf), and the results the processor hands on.
//  2. Each execution shard: the handed-on registry delta through a real shard
//     smart-contract processor (qualNativeContext) into the real registry
//     delta built-in (ShardRegistry.DeltaFunction), recorded at the built-in.
//  3. The metachain again: each shard's callback through the world's real
//     smart-contract processor, and what the registration owner then records.
//
// Lane E's two conditions for a world in which the registration hands on its
// registry delta: (a) the metachain half composed (SetCarrierFunding and
// SetRegistrationEffects, sp238Registration.compose), (b) the carrier names
// installed as built-ins on the metachain (InstallMetachainCarrierNames).
// Lane T's earlier worlds (lanetCases, qual_lanet_lease_fee_nonce_test.go)
// built the registration with install() only: neither (a) nor (b).

// lanetE2EHanded is one result the metachain processor handed on, as recorded.
type lanetE2EHanded struct {
	function string
	args     []string
	callType vmData.CallType
	gas      uint64
	value    string
	shard    uint32
	scr      *smartContractResult.SmartContractResult
}

func lanetE2EHandedOf(t *testing.T, results []data.TransactionHandler) []lanetE2EHanded {
	t.Helper()
	coordinator, err := sharding.NewMultiShardCoordinator(3, core.MetachainShardId)
	require.NoError(t, err)
	var out []lanetE2EHanded
	for _, result := range results {
		scr, isResult := result.(*smartContractResult.SmartContractResult)
		require.True(t, isResult, "%T", result)
		parts := strings.Split(string(scr.Data), "@")
		out = append(out, lanetE2EHanded{function: parts[0], args: parts[1:], callType: scr.CallType, gas: scr.GasLimit,
			value: scr.Value.String(), shard: coordinator.ComputeId(scr.RcvAddr), scr: scr})
	}
	return out
}

// lanetE2EMeta is lanetMetaOf's metachain processing with its smart-contract
// processor exposed, so that the shards' callbacks are processed by the same
// processor (and at the same epoch, hence the same processor version) as the
// original. It is a copy of lanetMetaOf (qual_lanet_lease_fee_nonce_test.go),
// which keeps that processor local.
//
// Observed while building this test, not pinned: the lease world's own
// processor (closingLeaseWorld.processor) moves its epoch notifier only inside
// execute; when execute was never called its processor proxy is still on the
// V1 processor (SCProcessorV2EnableEpoch is 1), whose createVMCallInput
// (process/smartContract/vmInput.go L73) does not separate a callback's four
// async arguments. The registration owner then receives seven arguments,
// ParseRegistryAcknowledgment refuses them and the system contract answers
// "function not found". On the V2 processor at the header's epoch the owner
// receives the three it reads.
type lanetE2EMeta struct {
	process  func(tx *nativeTx.Transaction, receipt *nativeValidation.NativeValidationReceipt) (vmcommon.ReturnCode, error)
	results  func() []data.TransactionHandler
	callback func(scr *smartContractResult.SmartContractResult) (vmcommon.ReturnCode, error)
}

func lanetE2EMetaOf(t *testing.T, w *closingLeaseWorld) *lanetE2EMeta {
	t.Helper()
	ec := qualCandidateEpochs(t, qualDRWACandidateFixtures["enableEpochs.toml"].body).EnableEpochs
	notifier := forking.NewGenericEpochNotifier()
	guarded, err := guardian.NewGuardedAccount(&marshal.GogoProtoMarshalizer{}, notifier, qualNativeGuardianDelay)
	require.NoError(t, err)
	coordinatorMeta, err := sharding.NewMultiShardCoordinator(3, core.MetachainShardId)
	require.NoError(t, err)
	hook, isHook := w.hook.(*hooks.BlockChainHookImpl)
	require.True(t, isHook, "the world's header-time source is its blockchain hook")
	runtime := w.runtime
	container := &mock.VMContainerMock{GetCalled: func([]byte) (vmcommon.VMExecutionHandler, error) { return runtime, nil }}
	fees := postprocess.NewFeeAccumulator()
	res, err := qualNativeCreateTxProcessorWithOneSCExecutorWithVMs(w.store, container, hook, fees, coordinatorMeta, ec, testscommon.GetDefaultRoundsConfig(),
		&sync.RWMutex{}, nil, notifier, guarded, forking.NewGenericRoundNotifier(), &testscommon.ChainHandlerStub{}, 0.5, true)
	require.NoError(t, err)
	flags, err := enablers.NewEnableEpochsHandler(ec, notifier)
	require.NoError(t, err)
	esdtTransferParser, err := parsers.NewESDTTransferParser(integrationtests.TestMarshalizer)
	require.NoError(t, err)
	txTypeHandler, err := coordinator.NewTxTypeHandler(coordinator.ArgNewTxTypeHandler{
		PubkeyConverter: qualNativeHexConverter, ShardCoordinator: coordinatorMeta, BuiltInFunctions: hook.GetBuiltinFunctionsContainer(),
		ArgumentParser: parsers.NewCallArgsParser(), ESDTTransferParser: esdtTransferParser, EnableEpochsHandler: flags,
	})
	require.NoError(t, err)
	scProcessor, isProcessor := res.NativeSC.(process.SmartContractProcessor)
	require.True(t, isProcessor)
	results, isResults := res.NativeSC.(interface {
		ProcessSmartContractResult(scr *smartContractResult.SmartContractResult) (vmcommon.ReturnCode, error)
	})
	require.True(t, isResults)
	meta, err := nativeValidation.NewMetaTxProcessor(nativeValidation.ArgsNewMetaTxProcessor{
		Hasher: integrationtests.TestHasher, Marshalizer: integrationtests.TestMarshalizer, Accounts: w.store, PubkeyConv: qualNativeHexConverter,
		ShardCoordinator: coordinatorMeta, ScProcessor: scProcessor, TxTypeHandler: txTypeHandler, EconomicsFee: res.EconomicsHandler,
		EnableEpochsHandler: flags, TxVersionChecker: versioning.NewTxVersionChecker(qualNativeMinTransactionVersion), GuardianChecker: guarded,
	})
	require.NoError(t, err)
	inter := res.IntermediateTxProc.(interface {
		GetIntermediateTransactions() []data.TransactionHandler
	})
	return &lanetE2EMeta{
		process: func(tx *nativeTx.Transaction, receipt *nativeValidation.NativeValidationReceipt) (vmcommon.ReturnCode, error) {
			notifier.CheckEpoch(w.header)
			return meta.ProcessTransactionWithDRWA(tx, receipt)
		},
		results: inter.GetIntermediateTransactions,
		callback: func(scr *smartContractResult.SmartContractResult) (vmcommon.ReturnCode, error) {
			notifier.CheckEpoch(w.header)
			return results.ProcessSmartContractResult(scr)
		},
	}
}

// lanetE2ERun builds one accepted registration with or without each of Lane
// E's conditions and processes its original on the metachain.
func lanetE2ERun(t *testing.T, compose, names bool) (*sp238Registration, *lanetE2EMeta, []lanetE2EHanded, *CarrierFunding, *RegistrationEffectsOwner) {
	t.Helper()
	r := sp238RegistrationNew(t, 1000, nil)
	r.install()
	var funding *CarrierFunding
	var effects *RegistrationEffectsOwner
	if compose {
		funding, effects = r.compose()
	}
	if names {
		require.NoError(t, InstallMetachainCarrierNames(r.w.builtIns))
	}
	m := lanetE2EMetaOf(t, r.w)
	code, err := m.process(r.w.tx, r.w.receipt)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code, "the registration is accepted")
	require.EqualValues(t, 1, r.count(), "the registration took place")
	return r, m, lanetE2EHandedOf(t, m.results()), funding, effects
}

func lanetE2EToken(t *testing.T, r *sp238Registration) []byte {
	t.Helper()
	records, err := newRegistrationRecords(r.w.store, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
	require.NoError(t, err)
	intent, err := records.intent(r.ctx.intentID)
	require.NoError(t, err)
	require.Equal(t, "CONSUMED", intent.status)
	return intent.tokenID
}

func lanetE2EFunctions(handed []lanetE2EHanded) map[string]int {
	out := map[string]int{}
	for _, h := range handed {
		out[h.function]++
	}
	return out
}

// The cause of Lane T's open gap, run: the metachain hands on the registry
// delta only when both of Lane E's conditions hold.
func TestQualLanetCarrierE2EConditions(t *testing.T) {
	for _, c := range []struct {
		name           string
		compose, names bool
		deltas         int
	}{
		{"neither (Lane T's earlier world)", false, false, 0},
		{"names only", false, true, 3},
		{"composed only", true, false, 0},
		{"composed and names", true, true, 3},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, _, handed, _, _ := lanetE2ERun(t, c.compose, c.names)
			functions := lanetE2EFunctions(handed)
			t.Logf("LANETE2E condition=%q handed=%d functions=%v", c.name, len(handed), functions)
			require.Equal(t, c.deltas, functions[RegistryDeltaFunctionName])
			if c.compose {
				require.Len(t, handed, c.deltas, "with the effects owner composed nothing but the registry delta is handed on")
			}
		})
	}
}

// lanetE2EShard is one execution shard: a real shard smart-contract
// processor over its own accounts, with the real registry delta built-in,
// recorded at the built-in.
type lanetE2EShard struct {
	ctx      *qualNativeVMContext
	registry *ShardRegistry
	recorded []*vmcommon.ContractCallInput
	errs     []error
}

type lanetE2ERecordingBuiltIn struct {
	vmcommon.BuiltinFunction
	shard *lanetE2EShard
}

// IsDRWANativeCarrier forwards the recorded carrier's marker (owner entry 331
// option C): the recorder stands in for the carrier in the container, so the
// native-carrier classifier must see it as the carrier it records.
func (b *lanetE2ERecordingBuiltIn) IsDRWANativeCarrier() bool {
	carrier, ok := b.BuiltinFunction.(NativeCarrier)
	return ok && carrier.IsDRWANativeCarrier()
}

func (b *lanetE2ERecordingBuiltIn) ProcessBuiltinFunction(sender, destination vmcommon.UserAccountHandler, input *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
	copied := *input
	copied.Arguments = nil
	for _, argument := range input.Arguments {
		copied.Arguments = append(copied.Arguments, bytes.Clone(argument))
	}
	if input.AsyncArguments != nil {
		async := *input.AsyncArguments
		copied.AsyncArguments = &async
	}
	output, err := b.BuiltinFunction.ProcessBuiltinFunction(sender, destination, input)
	b.shard.recorded = append(b.shard.recorded, &copied)
	b.shard.errs = append(b.shard.errs, err)
	return output, err
}

func lanetE2EShardNew(t *testing.T, w *closingLeaseWorld, shard uint32) *lanetE2EShard {
	t.Helper()
	ec := qualCandidateEpochs(t, qualDRWACandidateFixtures["enableEpochs.toml"].body).EnableEpochs
	coordinator, err := sharding.NewMultiShardCoordinator(3, shard)
	require.NoError(t, err)
	ctx, err := qualNativeContext(ec, coordinator, 0.5)
	require.NoError(t, err)
	t.Cleanup(ctx.Close)
	ctx.EpochNotifier.CheckEpoch(&block.Header{Epoch: w.header.Epoch})
	registry, err := NewShardRegistry(ctx.Accounts, shard)
	require.NoError(t, err)
	require.NoError(t, registry.BeginExecution())
	s := &lanetE2EShard{ctx: ctx, registry: registry}
	hook, isHook := ctx.BlockchainHook.(*hooks.BlockChainHookImpl)
	require.True(t, isHook)
	require.NoError(t, hook.GetBuiltinFunctionsContainer().Add(RegistryDeltaFunctionName, &lanetE2ERecordingBuiltIn{BuiltinFunction: registry.DeltaFunction(), shard: s}))
	return s
}

func (s *lanetE2EShard) created() []data.TransactionHandler {
	return s.ctx.ScForwarder.(interface {
		GetIntermediateTransactions() []data.TransactionHandler
	}).GetIntermediateTransactions()
}

// One accepted registration, composed and with the carrier names, from the
// metachain's transaction processor through each shard's processor into the
// registry delta built-in and back as each shard's callback.
func TestQualLanetCarrierE2ERegistryDelta(t *testing.T) {
	r, m, handed, funding, effects := lanetE2ERun(t, true, true)
	token := lanetE2EToken(t, r)
	ordinal := binary.BigEndian.AppendUint64(nil, 0)
	member := append(bytes.Clone(token), ordinal...)

	// Step 1: what the metachain handed on.
	require.Len(t, handed, 3)
	shards := map[uint32]lanetE2EHanded{}
	for _, h := range handed {
		t.Logf("LANETE2E handed shard=%d function=%s args=%v calltype=%v gas=%d value=%s", h.shard, h.function, h.args, h.callType, h.gas, h.value)
		require.Equal(t, RegistryDeltaFunctionName, h.function)
		require.Equal(t, vmData.AsynchronousCall, h.callType)
		require.EqualValues(t, sp279Delta.Success+sp279Delta.Completion, h.gas, "the funded leg")
		require.Equal(t, "0", h.value)
		require.Equal(t, registryDeltaSystemAddress(h.shard), h.scr.RcvAddr)
		delivery := append(bytes.Clone(member), uint8(h.shard))
		require.Equal(t, []string{hex.EncodeToString(token), hex.EncodeToString(ordinal),
			hex.EncodeToString(binary.BigEndian.AppendUint64(nil, sp279Delta.Destination)), hex.EncodeToString(delivery), hex.EncodeToString(member), ""}, h.args,
			"token, ordinal, the retained destination work (DEFECTS 80), the two async arguments, the empty locked gas")
		shards[h.shard] = h
	}
	require.Len(t, shards, 3, "one leg per execution shard")
	withheldOrdinal, withheld, err := effects.Withheld(token)
	require.NoError(t, err)
	require.Zero(t, withheldOrdinal)
	require.Len(t, withheld, 9, "the creator's own messages are withheld, not handed on")
	t.Logf("LANETE2E withheld=%d", len(withheld))
	acknowledged, err := effects.MemberAcknowledged(token)
	require.NoError(t, err)
	require.False(t, acknowledged)

	// Step 2 and 3, per shard.
	for shard := uint32(0); shard < 3; shard++ {
		h := shards[shard]
		s := lanetE2EShardNew(t, r.w, shard)
		code, err := s.ctx.ScProcessor.ProcessSmartContractResult(h.scr)
		t.Logf("LANETE2E shard=%d deliver code=%v err=%v reached=%d", shard, code, err, len(s.recorded))
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, code)
		require.Len(t, s.recorded, 1, "the built-in is reached once")
		got := s.recorded[0]
		require.NoError(t, s.errs[0])
		require.Equal(t, RegistryDeltaFunctionName, got.Function)
		require.Equal(t, vmData.AsynchronousCall, got.CallType)
		require.Equal(t, [][]byte{token, ordinal, binary.BigEndian.AppendUint64(nil, sp279Delta.Destination)}, got.Arguments,
			"the built-in receives exactly the token, the ordinal and the retained destination work (DEFECTS 80)")
		require.NotNil(t, got.AsyncArguments)
		require.Equal(t, append(bytes.Clone(member), uint8(shard)), got.AsyncArguments.CallID)
		require.Equal(t, member, got.AsyncArguments.CallerCallID)
		t.Logf("LANETE2E shard=%d builtin args=%x callID=%x caller=%x gasProvided=%d", shard, got.Arguments, got.AsyncArguments.CallID, got.AsyncArguments.CallerCallID, got.GasProvided)
		regulated, err := s.registry.ClassifyToken(token)
		require.NoError(t, err)
		require.True(t, regulated, "the member is applied on shard %d", shard)

		var callback *smartContractResult.SmartContractResult
		for _, created := range s.created() {
			scr, isResult := created.(*smartContractResult.SmartContractResult)
			if isResult && bytes.Equal(scr.RcvAddr, core.ESDTSCAddress) && scr.CallType == vmData.AsynchronousCallBack {
				require.Nil(t, callback, "one callback")
				callback = scr
			}
		}
		require.NotNil(t, callback, "shard %d returns its callback to the metachain", shard)
		t.Logf("LANETE2E shard=%d callback data=%q gas=%d value=%s", shard, callback.Data, callback.GasLimit, callback.Value)

		// The input the ESDT system contract hands to the registration owner,
		// recorded: the candidate offers a callback first to the outcome reader
		// named by its second argument (registrationCandidate.go
		// AcknowledgeDRWARegistryDelta); the recorder is registered under the
		// token, records the input and forwards it to the effects owner.
		var handedInput *vmcommon.ContractCallInput
		var ownerErr error
		r.w.candidate.extensions = &dispatchExtensions{drivers: map[string]DriverOperation{}, outcomes: map[string]CarrierOutcomeReader{
			string(token): func(input *vmcommon.ContractCallInput) (uint64, error) {
				copied := *input
				handedInput = &copied
				_, result, acknowledgeErr := effects.Acknowledge(input)
				ownerErr = acknowledgeErr
				return result.Completion, acknowledgeErr
			}}}
		before := len(m.results())
		code, err = m.callback(callback)
		t.Logf("LANETE2E shard=%d callback on metachain code=%v err=%v handed=%d", shard, code, err, len(m.results())-before)
		for _, out := range m.results()[before:] {
			t.Logf("LANETE2E shard=%d callback result to=%x data=%q value=%s", shard, out.GetRcvAddr(), out.GetData(), out.GetValue())
		}
		if handedInput == nil {
			t.Logf("LANETE2E shard=%d the system contract handed the callback to no owner", shard)
		} else {
			t.Logf("LANETE2E shard=%d owner input function=%s calltype=%v caller=%x args=%x gasProvided=%d value=%s owner err=%v", shard,
				handedInput.Function, handedInput.CallType, handedInput.CallerAddr, handedInput.Arguments, handedInput.GasProvided, handedInput.CallValue, ownerErr)
		}
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, code)
		record, err := funding.Read(RegistryDeltaCarrierClass, registryDeltaEffect(token, 0))
		require.NoError(t, err)
		require.NotNil(t, record)
		t.Logf("LANETE2E shard=%d funding phase=%d outcomes=%x", shard, record.Phase, record.Outcomes)
	}
	acknowledged, err = effects.MemberAcknowledged(token)
	require.NoError(t, err)
	t.Logf("LANETE2E member acknowledged=%v", acknowledged)
	require.True(t, acknowledged, "every shard's callback recorded")
	record, err := funding.Read(RegistryDeltaCarrierClass, registryDeltaEffect(token, 0))
	require.NoError(t, err)
	require.Equal(t, CarrierTerminal, record.Phase, "each leg got its one outcome")
}
