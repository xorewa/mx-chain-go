package drwa

import (
	"bytes"
	"encoding/binary"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	builtInFunctions "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

type x58RootPhaseEmissionFault struct {
	out *vmcommon.VMOutput
	err error
}

func (f *x58RootPhaseEmissionFault) IsInterfaceNil() bool { return f == nil }
func (f *x58RootPhaseEmissionFault) BuildRootPhase(RootSelectedRecord, RootFencePhase, uint64) (*vmcommon.VMOutput, error) {
	return f.out, f.err
}

func TestX58R50RootGasPhaseRefusesUnpayableEmission(t *testing.T) {
	node := newSP222Node(t, core.MetachainShardId, true)
	source, _ := x54TestOnlyRootSelection(t)
	writer, _ := x54RootWriter(t, node.store, source)
	b, err := writer.selected()
	require.NoError(t, err)
	fault := &x58RootPhaseEmissionFault{err: ErrCarrierFunding}
	gas, err := NewRootGasPhaseOwner(writer, &x43R5Quote{}, fault, 4096)
	require.NoError(t, err)
	_, err = gas.emit(b, 0, 300)
	require.ErrorIs(t, err, ErrCarrierFunding)
	fault.err = nil
	fault.out, err = NewRootNativePhaseEmitter().BuildRootPhase(source.selected, RootFenceDisseminating, 300)
	require.NoError(t, err)
	shard := source.selected.Shards[0]
	fault.out.OutputAccounts[string(registryDeltaSystemAddress(shard))] = nil
	_, err = gas.emit(b, 0, 300)
	require.ErrorIs(t, err, ErrCarrierFunding)
}

func TestX58R50RootGasInstallRefusesReservedDriverSlots(t *testing.T) {
	for _, reserved := range []string{RootGasStartFunctionName, RootGasAdvanceFunctionName} {
		t.Run(reserved, func(t *testing.T) {
			node := newSP222Node(t, core.MetachainShardId, true)
			source, _ := x54TestOnlyRootSelection(t)
			writer, _ := x54RootWriter(t, node.store, source)
			gas, err := NewRootGasPhaseOwner(writer, &x43R5Quote{}, NewRootNativePhaseEmitter(), 4096)
			require.NoError(t, err)
			require.NoError(t, gas.BindRetrySource(&x43R6RetrySource{}))
			classification := &MetaClassification{stores: []state.AccountsAdapter{node.store},
				extensions: &dispatchExtensions{drivers: map[string]DriverOperation{reserved: nil}}}
			require.ErrorIs(t, InstallRootGasPhaseOwner(classification, gas), ErrInvalidRegistryRegistration)
		})
	}
}

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// The selection is a test source; the emitter and writer are production native owners.
func TestC8NativeRootPhaseEmitterBindsEachShard(t *testing.T) {
	source, _ := x54TestOnlyRootSelection(t)
	emitter := NewRootNativePhaseEmitter()
	require.NotNil(t, emitter)
	phase := RootFenceTargetReadiness
	_, err := (*RootNativePhaseEmitter)(nil).BuildRootPhase(source.selected, phase, 300)
	require.ErrorIs(t, err, ErrRootEffectivity)
	unordered := source.selected
	unordered.Shards = append([]uint32(nil), source.selected.Shards...)
	require.GreaterOrEqual(t, len(unordered.Shards), 2)
	unordered.Shards[0], unordered.Shards[1] = unordered.Shards[1], unordered.Shards[0]
	_, err = emitter.BuildRootPhase(unordered, phase, 300)
	require.ErrorIs(t, err, ErrRootEffectivity, "a reordered shard set cannot emit a canonical replica")
	out, err := emitter.BuildRootPhase(source.selected, phase, 300)
	require.NoError(t, err)
	require.Len(t, out.OutputAccounts, len(source.selected.Shards))
	for _, shard := range source.selected.Shards {
		account := out.OutputAccounts[string(registryDeltaSystemAddress(shard))]
		require.NotNil(t, account)
		require.Len(t, account.OutputTransfers, 1)
		leg := account.OutputTransfers[0]
		require.Equal(t, vmData.AsynchronousCall, leg.CallType)
		require.Equal(t, uint64(300), leg.GasLimit)
		require.Zero(t, leg.Value.Sign())
		require.Equal(t, core.ESDTSCAddress, leg.SenderAddress)
		require.Equal(t, rootNativeReplicaData(source.selected.TransitionID, phase, shard), leg.Data)
		require.Equal(t, rootNativeReplicaAsyncData(source.selected.TransitionID, phase, shard), leg.AsyncData)
		require.True(t, bytes.Contains(leg.Data, []byte(hexEncode(source.selected.TransitionID))))
	}
}

func TestC8RootPhasePayerAttributionRejectsRelayer(t *testing.T) {
	meta := newSP222Node(t, core.MetachainShardId, true)
	source, _ := x54TestOnlyRootSelection(t)
	writer, boundary := x54RootWriter(t, meta.store, source)
	require.NoError(t, writer.WriteInitial())
	_, _, err := boundary.Commit()
	require.NoError(t, err)
	writer, _ = x54RootWriter(t, meta.store, source)
	quote := &x43R5Quote{value: RootGasQuote{PriceIdentity: bytes.Repeat([]byte{0x19}, common.HashSize)}}
	for i := range quote.value.Phases {
		quote.value.Phases[i] = RootGasPhaseQuote{Source: 1000, Destination: 40, Success: 20, Refund: 20, Completion: 40}
	}
	quote.value.Phases[4] = RootGasPhaseQuote{Source: 1000}
	owner, err := NewRootGasPhaseOwner(writer, quote, NewRootNativePhaseEmitter(), 4096)
	require.NoError(t, err)
	require.ErrorIs(t, InstallRootGasPhaseOwner(&MetaClassification{stores: []state.AccountsAdapter{meta.store}}, owner),
		ErrInvalidRegistryRegistration, "a source phase cannot be published without the paid retry reader")
	input := x43R5GasInput(source.selected, RootGasStartFunctionName, nil, 1300, 0x51)
	input.RelayerAddr = bytes.Repeat([]byte{0x62}, len(core.ESDTSCAddress))
	_, _, err = owner.Drive(input, 1300)
	require.ErrorIs(t, err, ErrCarrierFunding, "unselected relayer cannot be treated as the recorded payer")
	quote.expectedPayer = bytes.Repeat([]byte{0x31}, len(core.ESDTSCAddress))
	input.RelayerAddr = nil
	input.CallerAddr = bytes.Repeat([]byte{0x32}, len(core.ESDTSCAddress))
	_, _, err = owner.Drive(input, 1300)
	require.ErrorIs(t, err, ErrCarrierFunding, "unselected source payer cannot start a protected root")
	_, err = writer.ReadProgress()
	require.ErrorIs(t, err, ErrRootEffectivity)
}

type x43R6PaidReplicaSource struct {
	*x54TestOnlyNativeAckSource
	original []byte
	result   []byte
	payer    []byte
	price    RootGasPhaseQuote
	phase    RootFencePhase
}

type x43R6RetrySource struct {
	budget               RootGasRetryBudget
	original, payer      []byte
	identity, transition []byte
	phase                RootFencePhase
	shard                uint32
}

func (s *x43R6RetrySource) IsInterfaceNil() bool { return s == nil }
func (s *x43R6RetrySource) PinnedRootRetryBudget(selected RootSelectedRecord, identity []byte,
	phase RootFencePhase) (RootGasRetryBudget, error) {
	if len(identity) != common.HashSize || phase < RootFenceDisseminating || phase > RootFenceClearConvergence ||
		(len(s.identity) != 0 && !bytes.Equal(identity, s.identity)) ||
		(len(s.transition) != 0 && !bytes.Equal(selected.TransitionID, s.transition)) {
		return RootGasRetryBudget{}, ErrCarrierFunding
	}
	return s.budget, nil
}
func (s *x43R6RetrySource) VerifyPaidRootRetry(selected RootSelectedRecord, phase RootFencePhase,
	shard uint32, original, payer []byte) error {
	if len(s.original) == 0 && len(s.payer) == 0 {
		return nil // TEST-ONLY budget source; no authentic original is claimed.
	}
	if !bytes.Equal(original, s.original) || !bytes.Equal(payer, s.payer) ||
		phase != s.phase || shard != s.shard ||
		!bytes.Equal(selected.TransitionID, s.transition) {
		return ErrRootEffectivity
	}
	return nil
}

func (s *x43R6PaidReplicaSource) VerifyPaidRootResult(selected RootSelectedRecord, phase RootFencePhase,
	shard uint32, original, result []byte) (RootGasPhaseQuote, []byte, error) {
	if !bytes.Equal(selected.TransitionID, s.selected.TransitionID) || phase != s.phase ||
		shard >= uint32(len(s.shards)) || !bytes.Equal(original, s.original) ||
		!bytes.Equal(result, s.result) {
		return RootGasPhaseQuote{}, nil, ErrRootEffectivity
	}
	return s.price, bytes.Clone(s.payer), nil
}

func TestC8NativeRootReplicaSpendsPinnedDestination(t *testing.T) {
	meta := newSP222Node(t, core.MetachainShardId, true)
	base, _ := x54TestOnlyRootSelection(t)
	auth := &x54TestOnlyNativeAckSource{x54TestOnlyRootSource: base, meta: meta.store}
	for shard := range auth.shards {
		auth.shards[shard] = newSP222Node(t, uint32(shard), true).store
	}
	source := &x43R6PaidReplicaSource{auth, bytes.Repeat([]byte{0x41}, common.HashSize),
		bytes.Repeat([]byte{0x42}, common.HashSize),
		bytes.Repeat([]byte{0x31}, len(core.ESDTSCAddress)),
		RootGasPhaseQuote{Destination: 40, Success: 20, Refund: 20, Completion: 40}, RootFenceDisseminating}
	writer, boundary := x54RootWriter(t, meta.store, source)
	require.NoError(t, writer.WriteInitial())
	_, _, err := boundary.Commit()
	require.NoError(t, err)
	for shard := range source.shards {
		replica, owned := x54ReplicaWriter(t, source.shards[shard], source, uint32(shard))
		require.NoError(t, replica.WriteInitial())
		_, _, err = owned.Commit()
		require.NoError(t, err)
	}
	writer, boundary = x54RootWriter(t, meta.store, source)
	require.NoError(t, writer.Start())
	_, _, err = boundary.Commit()
	require.NoError(t, err)
	replica, owned := x54ReplicaWriter(t, source.shards[0], source, 0)
	carrier, err := NewRootNativeReplicaCarrier(replica)
	require.NoError(t, err)
	container := builtInFunctions.NewBuiltInFunctionContainer()
	require.ErrorIs(t, InstallRootNativeReplicaCarrier(container, meta.store, carrier),
		ErrRootEffectivity, "a carrier cannot be installed over another shard's store")
	require.NoError(t, InstallRootNativeReplicaCarrier(container, source.shards[0], carrier))
	require.Error(t, InstallRootNativeReplicaCarrier(container, source.shards[0], carrier),
		"the selected native function can be installed only once")
	installed, err := container.Get(RootNativeReplicaFunctionName)
	require.NoError(t, err)
	require.Same(t, carrier, installed)
	input := &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{
		CallType: vmData.AsynchronousCall, CallerAddr: bytes.Clone(core.ESDTSCAddress),
		CallValue: big.NewInt(0), GasProvided: 300,
		OriginalTxHash: bytes.Clone(source.original), OriginalCallerAddr: bytes.Clone(source.payer),
		CurrentTxHash: bytes.Repeat([]byte{0x42}, common.HashSize),
		AsyncArguments: &vmcommon.AsyncArguments{CallID: bytes.Clone(source.selected.TransitionID),
			CallerCallID: binary.BigEndian.AppendUint32([]byte{byte(RootFenceDisseminating)}, 0)},
		Arguments: [][]byte{bytes.Clone(source.selected.TransitionID), {byte(RootFenceDisseminating)}, binary.BigEndian.AppendUint32(nil, 0)}},
		RecipientAddr: registryDeltaSystemAddress(0), Function: RootNativeReplicaFunctionName}
	bad := *input
	bad.VMInput = input.VMInput
	bad.Arguments = [][]byte{bytes.Repeat([]byte{0x7d}, len(source.selected.TransitionID)),
		{byte(RootFenceDisseminating)}, binary.BigEndian.AppendUint32(nil, 0)}
	_, _, err = carrier.Drive(&bad, 300)
	require.ErrorIs(t, err, ErrRootEffectivity, "a different selected transition cannot consume this shard leg")
	bad.VMInput = input.VMInput
	bad.OriginalTxHash = bytes.Repeat([]byte{0x43}, common.HashSize)
	_, _, err = carrier.Drive(&bad, 300)
	require.ErrorIs(t, err, ErrRootEffectivity, "foreign paying original cannot apply a replica")
	bad.VMInput = input.VMInput
	bad.CurrentTxHash = bytes.Repeat([]byte{0x46}, common.HashSize)
	_, _, err = carrier.Drive(&bad, 300)
	require.ErrorIs(t, err, ErrRootEffectivity, "a noncanonical result cannot apply the replica")
	bad.VMInput = input.VMInput
	bad.OriginalCallerAddr = bytes.Repeat([]byte{0x44}, len(core.ESDTSCAddress))
	_, _, err = carrier.Drive(&bad, 300)
	require.ErrorIs(t, err, ErrRootEffectivity, "the original payer must match the authenticated source")
	bad.VMInput = input.VMInput
	bad.AsyncArguments = &vmcommon.AsyncArguments{CallID: bytes.Repeat([]byte{0x45}, common.HashSize),
		CallerCallID: binary.BigEndian.AppendUint32([]byte{byte(RootFenceDisseminating)}, 0)}
	_, _, err = carrier.Drive(&bad, 300)
	require.ErrorIs(t, err, ErrRootEffectivity, "an unrelated asynchronous leg cannot apply the replica")
	_, _, err = carrier.Drive(input, 99)
	require.ErrorIs(t, err, ErrCarrierUnderfunded, "destination must retain the callback partition")
	selectedPrice := source.price
	source.price.Destination = ^uint64(0)
	_, _, err = carrier.Drive(input, 300)
	require.ErrorIs(t, err, ErrCarrierFunding, "an overflowing selected partition cannot apply a replica")
	source.price = selectedPrice
	out, err := installed.ProcessBuiltinFunction(nil, nil, input)
	require.NoError(t, err)
	require.Equal(t, uint64(260), out.GasRemaining)
	require.Equal(t, [][]byte{[]byte(RootNativeReplicaFunctionName), source.selected.TransitionID, {byte(RootFenceDisseminating)}}, out.ReturnData)
	_, _, err = owned.Commit()
	require.NoError(t, err)
	key, expected, err := convergenceAckItem(replica.base.codec, source.selected.PhaseBindings[0], 0)
	require.NoError(t, err)
	require.Equal(t, expected, qualRegistryValue(t, source.shards[0], string(key)))
}

func TestC8RootCallbackCreditsOnlyPinnedOriginalAndCanonicalProof(t *testing.T) {
	meta := newSP222Node(t, core.MetachainShardId, true)
	selected, _ := x54TestOnlyRootSelection(t)
	x54TestOnlyAssignCreditKeys(&selected.selected)
	selected.selected.Bounds.proofBytes = 1 << 20 // TEST-ONLY proof ceiling, not a selected tariff.
	base := &x54TestOnlyRootSource{selected: selected.selected, initial: true, start: true, terminal: true}
	host := sp223New(t, sp223Ample())
	quote := &x43R5Quote{value: RootGasQuote{PriceIdentity: bytes.Repeat([]byte{0x19}, common.HashSize)}}
	for i := range quote.value.Phases {
		quote.value.Phases[i] = RootGasPhaseQuote{Source: 1000, Destination: 40, Success: 20, Refund: 20, Completion: 40}
	}
	quote.value.Phases[4] = RootGasPhaseQuote{Source: 1000}
	retry := &x43R6RetrySource{budget: RootGasRetryBudget{Source: 500, AckSource: 200},
		original:   bytes.Repeat([]byte{0x60}, common.HashSize),
		payer:      bytes.Repeat([]byte{0x31}, len(core.ESDTSCAddress)),
		identity:   bytes.Repeat([]byte{0x19}, common.HashSize),
		transition: bytes.Clone(base.selected.TransitionID), phase: RootFenceDisseminating, shard: 2}
	newOwner := func() (*RootNativeWriter, *RollbackContainment, *RootNativeAckCredit, *RootGasPhaseOwner) {
		source, e := NewRootCanonicalAckSource(base)
		require.NoError(t, e)
		writer, boundary := x54RootWriter(t, meta.store, source)
		credit, e := NewRootNativeAckCredit(writer, host.host)
		require.NoError(t, e)
		gas, e := NewRootGasPhaseOwner(writer, quote, NewRootNativePhaseEmitter(), 4096)
		require.NoError(t, e)
		require.NoError(t, gas.BindRetrySource(retry))
		return writer, boundary, credit, gas
	}
	writer, boundary, _, _ := newOwner()
	require.NoError(t, writer.WriteInitial())
	_, _, err := boundary.Commit()
	require.NoError(t, err)
	_, boundary, _, gas := newOwner()
	_, _, err = gas.Drive(x43R5GasInput(base.selected, RootGasStartFunctionName, nil, 1300, 0x42), 1300)
	require.NoError(t, err)
	_, _, err = boundary.Commit()
	require.NoError(t, err)
	_, _, _, gas = newOwner()
	retryInput := x43R5GasInput(base.selected, RootGasRetryFunctionName,
		[]byte{byte(RootFenceDisseminating)}, 600, 0x60)
	retryInput.Arguments = append(retryInput.Arguments, binary.BigEndian.AppendUint32(nil, 2))
	built, err := gas.writer.selected()
	require.NoError(t, err)
	beforeRetryRefusal, retryJournal := qualSP224State(t, meta.store)
	for _, badArgs := range [][][]byte{
		retryInput.Arguments[:2],
		{retryInput.Arguments[0], {0xff}, retryInput.Arguments[2]},
		{retryInput.Arguments[0], {byte(RootFenceTargetReadiness)}, retryInput.Arguments[2]},
	} {
		bad := *retryInput
		bad.VMInput = retryInput.VMInput
		bad.Arguments = badArgs
		_, _, err = gas.driveRetry(&bad, 600, built)
		require.ErrorIs(t, err, ErrCarrierFunding)
		after, journal := qualSP224State(t, meta.store)
		require.Equal(t, beforeRetryRefusal, after)
		require.Equal(t, retryJournal, journal)
	}
	priorOriginal := x43R5GasInput(base.selected, RootGasRetryFunctionName,
		[]byte{byte(RootFenceDisseminating)}, 600, 0x42)
	priorOriginal.Arguments = append(priorOriginal.Arguments, binary.BigEndian.AppendUint32(nil, 2))
	_, _, err = gas.Drive(priorOriginal, 600)
	require.ErrorIs(t, err, ErrCarrierFunding, "the prior source original cannot pay a second retry")
	foreignRetry := x43R5GasInput(base.selected, RootGasRetryFunctionName,
		[]byte{byte(RootFenceDisseminating)}, 600, 0x61)
	foreignRetry.Arguments = append(foreignRetry.Arguments, binary.BigEndian.AppendUint32(nil, 2))
	_, _, err = gas.Drive(foreignRetry, 600)
	require.ErrorIs(t, err, ErrCarrierFunding, "an unselected new original cannot fund a retry")
	_, _, err = gas.Drive(retryInput, 599)
	require.ErrorIs(t, err, ErrCarrierUnderfunded)
	retryOut, retryRemaining, err := gas.Drive(retryInput, 600)
	require.NoError(t, err)
	require.Zero(t, retryRemaining)
	require.Len(t, retryOut.OutputAccounts, 1, "a paid retry sends the exact still-missing shard")
	require.Contains(t, retryOut.OutputAccounts, string(registryDeltaSystemAddress(2)))
	evidence := &x43RootAckEvidence{bundles: make([]RootAckEvidence, 3)}
	acks := make([]*sp223Ack, 3)
	for shard := uint32(0); shard < 3; shard++ {
		writer, _, _, _ = newOwner()
		ack, _ := x54RootCanonicalAck(t, base.selected, RootFenceDisseminating, shard)
		acks[shard] = ack
		key, _, e := convergenceAckItem(writer.codec, base.selected.PhaseBindings[0], shard)
		require.NoError(t, e)
		bundle := RootAckEvidence{Ack: x54RootItemEvidence(t, ack, key),
			Marker: x54RootItemEvidence(t, ack, base.selected.Keys.History)}
		for _, stateKey := range [][]byte{base.selected.Keys.OldVersion, base.selected.Keys.OldIdentity,
			base.selected.Keys.Current, base.selected.Keys.Fence} {
			bundle.State = append(bundle.State, x54RootItemEvidence(t, ack, stateKey))
		}
		evidence.bundles[shard] = bundle
	}
	evidence.activate = func(shard uint32) { host.enter(acks[shard]) }
	for shard := uint32(0); shard < 3; shard++ {
		writer, boundary, credit, gas := newOwner()
		outcome, e := NewRootGasPhaseAckOutcome(gas, credit, evidence)
		require.NoError(t, e)
		if shard == 0 {
			classification := &MetaClassification{stores: []state.AccountsAdapter{meta.store}}
			require.NoError(t, InstallRootGasPhaseAckOutcome(classification, outcome))
			require.ErrorIs(t, InstallRootGasPhaseAckOutcome(classification, outcome),
				ErrInvalidRegistryRegistration, "the callback reader can be installed only once")
			legacy, legacyErr := NewRootPaidAckCarrier(writer, credit, evidence,
				&x43RootAckPrices{price: CarrierPrice{Source: 1}})
			require.NoError(t, legacyErr)
			legacyInput := x43R5GasInput(base.selected, RootAckCreditFunctionName,
				[]byte{byte(RootFenceDisseminating)}, 1, 0x46)
			_, _, legacyErr = legacy.Drive(legacyInput, 1)
			require.ErrorIs(t, legacyErr, ErrCarrierUnderfunded,
				"the active quote cannot bypass the pinned late ACK price")
		}
		input := &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{
			CallType: vmData.AsynchronousCallBack, CallerAddr: registryDeltaSystemAddress(shard),
			CallValue: big.NewInt(0), GasProvided: 60,
			OriginalCallerAddr: bytes.Repeat([]byte{0x31}, len(core.ESDTSCAddress)),
			OriginalTxHash:     bytes.Repeat([]byte{0x42}, common.HashSize),
			CurrentTxHash:      bytes.Repeat([]byte{byte(0x50 + shard)}, common.HashSize),
			AsyncArguments: &vmcommon.AsyncArguments{CallID: bytes.Clone(base.selected.TransitionID),
				CallerCallID: binary.BigEndian.AppendUint32([]byte{byte(RootFenceDisseminating)}, shard)},
			Arguments: [][]byte{{byte(vmcommon.Ok)}, []byte(RootNativeReplicaFunctionName),
				bytes.Clone(base.selected.TransitionID), {byte(RootFenceDisseminating)}}},
			RecipientAddr: bytes.Clone(core.ESDTSCAddress), Function: RegistryAcknowledgmentFunctionName}
		if shard == 2 {
			input.OriginalTxHash = bytes.Clone(retry.original)
		}
		if shard == 0 {
			var absent *RootGasPhaseAckOutcome
			_, e = absent.Outcome(input)
			require.ErrorIs(t, e, ErrRootEffectivity)
			bad := *input
			bad.VMInput = input.VMInput
			bad.Arguments = append([][]byte(nil), input.Arguments...)
			bad.Arguments[2] = bytes.Repeat([]byte{0x7f}, len(base.selected.TransitionID))
			_, e = outcome.Outcome(&bad)
			require.ErrorIs(t, e, ErrRootEffectivity, "a different transition cannot use the callback")
			bad.VMInput = input.VMInput
			bad.Arguments = append([][]byte(nil), input.Arguments...)
			bad.Arguments[3] = []byte{0xff}
			_, e = outcome.Outcome(&bad)
			require.ErrorIs(t, e, ErrRootEffectivity, "an unallocated phase cannot use the callback")
			bad.VMInput = input.VMInput
			bad.CallerAddr = registryDeltaSystemAddress(3)
			_, e = outcome.Outcome(&bad)
			require.ErrorIs(t, e, ErrRootEffectivity, "an unallocated shard cannot use the callback")
		}
		wrong := *input
		wrong.VMInput = input.VMInput
		wrong.OriginalTxHash = bytes.Repeat([]byte{0x44}, common.HashSize)
		_, e = outcome.Outcome(&wrong)
		require.ErrorIs(t, e, ErrRootEffectivity, "another original cannot spend this phase callback")
		wrong.VMInput = input.VMInput
		wrong.AsyncArguments = &vmcommon.AsyncArguments{CallID: bytes.Repeat([]byte{0x45}, common.HashSize),
			CallerCallID: binary.BigEndian.AppendUint32([]byte{byte(RootFenceDisseminating)}, shard)}
		_, e = outcome.Outcome(&wrong)
		require.ErrorIs(t, e, ErrRootEffectivity, "another asynchronous route cannot spend the callback")
		wrong.VMInput = input.VMInput
		wrong.GasProvided = 59
		_, e = outcome.Outcome(&wrong)
		require.ErrorIs(t, e, ErrCarrierUnderfunded, "callback must carry the pinned outcome and completion gas")
		wrong.VMInput = input.VMInput
		wrong.Arguments = append([][]byte(nil), input.Arguments...)
		wrong.Arguments[0] = []byte{byte(vmcommon.UserError)}
		charged, e := outcome.Outcome(&wrong)
		require.NoError(t, e)
		require.Equal(t, uint64(60), charged)
		evidence.fail = &shard
		_, e = outcome.Outcome(input)
		require.ErrorIs(t, e, ErrRootEffectivity, "callback success without canonical final proof is no ACK")
		evidence.fail = nil
		charged, e = outcome.Outcome(input)
		require.NoError(t, e)
		require.Equal(t, uint64(60), charged)
		_, _, e = boundary.Commit()
		require.NoError(t, e)
		if shard < 2 {
			_, e = credit.ReadCompletedPhase(base.selected, RootFenceDisseminating)
			require.ErrorIs(t, e, ErrRootEffectivity, "partial shard set cannot advance the root")
		}
	}
	writer, _, credit, _ := newOwner()
	_, err = credit.ReadCompletedPhase(base.selected, RootFenceDisseminating)
	require.NoError(t, err)
	_, _, err = gas.Drive(retryInput, 600)
	require.ErrorIs(t, err, ErrCarrierFunding, "credited shard cannot be retried")
	_ = writer

	// A later signed original may present canonical ACKs when a callback
	// arrived before their final evidence. It pays the retained old schedule.
	_, boundary, _, gas = newOwner()
	advance := x43R5GasInput(base.selected, RootGasAdvanceFunctionName, []byte{0}, 1300, 0x43)
	_, _, err = gas.Drive(advance, 1300)
	require.NoError(t, err)
	_, _, err = boundary.Commit()
	require.NoError(t, err)
	quote.value.PriceIdentity = bytes.Repeat([]byte{0x20}, common.HashSize)
	quote.value.Phases[1].Source = 999999 // changed active quote cannot reprice accepted phase.
	phase := RootFenceTargetReadiness
	late := &x43RootAckEvidence{bundles: make([]RootAckEvidence, 3)}
	lateAcks := make([]*sp223Ack, 3)
	for shard := uint32(0); shard < 3; shard++ {
		writer, _, _, _ = newOwner()
		ack, _ := x54RootCanonicalAck(t, base.selected, phase, shard)
		lateAcks[shard] = ack
		key, _, e := convergenceAckItem(writer.codec, base.selected.PhaseBindings[1], shard)
		require.NoError(t, e)
		bundle := RootAckEvidence{Ack: x54RootItemEvidence(t, ack, key),
			Marker: x54RootItemEvidence(t, ack, base.selected.Keys.History)}
		for _, stateKey := range [][]byte{base.selected.Keys.OldVersion, base.selected.Keys.OldIdentity,
			base.selected.Keys.Current, base.selected.Keys.Fence, base.selected.Keys.TargetVersion,
			base.selected.Keys.TargetIdentity} {
			bundle.State = append(bundle.State, x54RootItemEvidence(t, ack, stateKey))
		}
		late.bundles[shard] = bundle
	}
	late.activate = func(shard uint32) { host.enter(lateAcks[shard]) }
	writer, boundary, credit, _ = newOwner()
	paid, err := NewRootPaidAckCarrier(writer, credit, late, &x43RootAckPrices{price: CarrierPrice{Source: 1}})
	require.NoError(t, err)
	presentation := x43R5GasInput(base.selected, RootAckCreditFunctionName, []byte{byte(phase)}, 200, 0x63)
	quote.expectedPayer = bytes.Repeat([]byte{0x31}, len(core.ESDTSCAddress))
	wrongPayer := *presentation
	wrongPayer.VMInput = presentation.VMInput
	wrongPayer.CallerAddr = bytes.Repeat([]byte{0x32}, len(core.ESDTSCAddress))
	_, _, err = paid.Drive(&wrongPayer, 200)
	require.ErrorIs(t, err, ErrCarrierFunding, "late ACK must bind its own paying original")
	_, remaining, err := paid.Drive(presentation, 200)
	require.NoError(t, err)
	require.Zero(t, remaining)
	_, _, err = boundary.Commit()
	require.NoError(t, err)
	_, err = credit.ReadCompletedPhase(base.selected, phase)
	require.NoError(t, err)
	_, _, err = paid.Drive(presentation, 200)
	require.ErrorIs(t, err, ErrRootEffectivity, "a completed presentation cannot spend again")
}
