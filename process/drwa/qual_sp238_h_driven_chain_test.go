package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-go/vmhost/contexts"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
)

// drive sends one driver call as a transaction of any account to the
// metachain ESDT system contract through the world's real processor, and
// returns the results the processor handed on because of it.
func (j *sp238Joined) drive(t *testing.T, gas uint64, function string, arguments ...[]byte) (vmcommon.ReturnCode, []data.TransactionHandler, error) {
	t.Helper()
	w := j.e.r.w
	callData := function
	for _, argument := range arguments {
		callData += "@" + hexEncode(argument)
	}
	before := len(w.results())
	tx := &nativeTx.Transaction{Nonce: w.tx.Nonce + 1, Value: big.NewInt(0), RcvAddr: bytes.Clone(core.ESDTSCAddress),
		SndAddr: bytes.Repeat([]byte{0x5d}, 32), GasPrice: w.tx.GasPrice, GasLimit: gas, Data: []byte(callData), ChainID: w.tx.ChainID,
		Version: w.tx.Version}
	code, err := w.processor.ExecuteSmartContractTransaction(tx, nil, w.target(t))
	return code, w.results()[before:], err
}

// ONE world, driven as a network would drive it (SP2-38): every step after
// the shards' native state is ready is a transaction or a result through the
// world's real processor and the real ESDT system contract — the replication
// of the bootstrap state by DRWAReplicateBootstrapState, each shard's call
// applied on the shard, each shard's callback read by the producer's outcome
// reader, each shard credited by DRWAAcknowledgePhase from the evidence of
// both of its items, then the issuer's activation transaction funding the
// activation's original replication to the shards in that same transaction,
// each shard storing the five kinds of record, and each shard's callback.
func TestQualSP238ChainByDriverOperationsThroughTheProcessor(t *testing.T) {
	j := sp238JoinedOf(t, &sp238Joined{byDrivers: true})
	w, c := j.e.r.w, j.chain
	drivers, err := NewPhaseDrivers(c.origin, c.presenter)
	require.NoError(t, err)
	require.NoError(t, drivers.SetHeaderTimeSource(w.hook))
	require.NoError(t, drivers.SetAcknowledgePrice(sp238AcknowledgePrice))
	// The registrations of the node's dispatch, as MetaClassification's
	// SetDriverOperation and SetCarrierOutcome leave them on a candidate.
	extensions := &dispatchExtensions{drivers: map[string]DriverOperation{}, outcomes: map[string]CarrierOutcomeReader{}}
	for _, name := range PhaseDriverFunctionNames() {
		extensions.drivers[name] = drivers.Drive
	}
	extensions.outcomes[BootstrapStateFunctionName] = func(input *vmcommon.ContractCallInput) (uint64, error) {
		_, _, result, outcomeErr := c.origin.Outcome(input)
		return result.Completion, outcomeErr
	}
	// The producer of the activation-state call, with its class priced.
	activationFunding, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: w.store, Marshaller: c.origin.args.Phase.codec.marshaller,
		Hasher: c.meta.hasher, Block: c.meta.block, Prices: &sp238ActivationPrices{}, Limits: sp223Ample(), RecordBytes: 4096})
	require.NoError(t, err)
	activation, err := NewActivationStateOrigin(j.phaseOver(t), activationFunding)
	require.NoError(t, err)
	require.NoError(t, drivers.SetActivation(activation))
	extensions.outcomes[ActivationStateFunctionName] = func(input *vmcommon.ContractCallInput) (uint64, error) {
		_, _, result, outcomeErr := activation.Outcome(input)
		return result.Completion, outcomeErr
	}
	w.candidate.extensions = extensions

	// The block's epoch is confirmed before its first transaction, as the
	// block processor does: the processor proxy runs the epoch's version.
	w.confirmEpoch()
	// The metachain node knows the carrier functions by name (the factory's
	// installDRWAMetachainCarrierNames): without the names the epoch's
	// processor treats a zero-value result to a shard's system address as
	// informative only and hands nothing on (DEFECTS items 23 and 23a).
	require.NoError(t, InstallMetachainCarrierNames(w.builtIns))
	code, results, err := j.drive(t, 10_000_000, BootstrapStateReplicateFunctionName, j.e.token)
	t.Logf("SP2-38_DRIVEN replicate: code=%v err=%v results=%d", code, err, len(results))
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	var legs []*smartContractResult.SmartContractResult
	for _, result := range results {
		scr, isResult := result.(*smartContractResult.SmartContractResult)
		if isResult && bytes.HasPrefix(scr.Data, []byte(BootstrapStateFunctionName+"@")) {
			legs = append(legs, scr)
		}
	}
	require.Len(t, legs, 3, "one call for each execution shard, handed on by the processor")
	for shard := uint32(0); shard < 3; shard++ {
		var leg *smartContractResult.SmartContractResult
		for _, candidate := range legs {
			if bytes.Equal(candidate.RcvAddr, registryDeltaSystemAddress(shard)) {
				leg = candidate
			}
		}
		require.NotNil(t, leg, "shard %d", shard)
		require.Equal(t, core.ESDTSCAddress, leg.SndAddr)
		require.Equal(t, vmData.AsynchronousCall, leg.CallType)
		require.NotZero(t, leg.GasLimit)
		// The processor appended one argument to the call's data: the locked
		// gas of a cross-shard asynchronous call (upstream
		// processorV2/processV2.go, "lastArgAsGasLocked"), here empty, which
		// the destination's processor removes before the function sees its
		// arguments (vmInputV2.go, getAsyncCallGasLockFromTxData). The test
		// removes it the same way; everything before it is the producer's
		// own call.
		// The result as the epoch's processor (version 2) forms it for a
		// cross-shard asynchronous call: the producer's own call data, the
		// transfer's two async arguments (delivery and effect), and the
		// locked-gas argument, here zero and so empty (upstream
		// processorV2/processV2.go, AppendTransferAsyncDataToCallData and
		// "lastArgAsGasLocked"). The destination's processor removes the last
		// one, then the two async arguments, before the function sees its
		// arguments (vmInputV2.go: getAsyncCallGasLockFromTxData,
		// separateAsyncArguments); the test does the same.
		own, admitErr := c.origin.admit(&vmcommon.VMOutput{}, j.e.token, true)
		require.NoError(t, admitErr)
		effect := sp238BootstrapEffect(c.binding)
		// DEFECTS item 80: the leg's last argument is its retained Destination
		// entry (sp238BootstrapPrice), before the async arguments.
		ownData := string(own.data) + "@" + hexEncode(sp280Limit(sp238BootstrapPrice.Destination))
		require.Equal(t, ownData+"@"+hexEncode(append(bytes.Clone(effect), uint8(shard)))+"@"+hexEncode(effect)+"@", string(leg.Data),
			"shard %d: call data, two async arguments, the locked-gas argument", shard)
		leg.Data = []byte(ownData)
		// The shard applies the call the processor handed on.
		require.NoError(t, c.deliver(shard, vmcommon.OutputTransfer{Data: leg.Data, GasLimit: leg.GasLimit}), "shard %d", shard)
		c.shards[shard].settle()
	}
	// Each shard's callback, as the destination's processor forms it from the
	// function's outcome (upstream processorV2/processV2.go,
	// addVMOutputResultsToSCR and createAsyncCallBackSCRFromVMOutput): the
	// return code, the function's return data, then the callback's async
	// arguments, made here by upstream's own function from the call's two.
	effect := sp238BootstrapEffect(c.binding)
	for shard := uint32(0); shard < 3; shard++ {
		callbackData, dataErr := contexts.AppendAsyncArgumentsToCallbackCallData(hooks.NewVMCryptoHook(),
			[]byte("@00@"+hexEncode([]byte(BootstrapStateFunctionName))+"@"+hexEncode(j.e.token)),
			&vmcommon.AsyncArguments{CallID: append(bytes.Clone(effect), uint8(shard)), CallerCallID: effect}, w.parser.ParseArguments)
		require.NoError(t, dataErr)
		callback := &smartContractResult.SmartContractResult{Value: big.NewInt(0), SndAddr: registryDeltaSystemAddress(shard),
			RcvAddr: bytes.Clone(core.ESDTSCAddress), CallType: vmData.AsynchronousCallBack, GasPrice: w.tx.GasPrice,
			GasLimit: sp238BootstrapPrice.Success + sp238BootstrapPrice.Completion, PrevTxHash: []byte("leg"), OriginalTxHash: []byte("driver"),
			Data: callbackData}
		code, err = w.processor.ProcessSmartContractResult(callback)
		t.Logf("SP2-38_DRIVEN callback shard %d: code=%v err=%v", shard, code, err)
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, code)
	}
	record, err := c.funding.Read(BootstrapStateCarrierClass, sp238BootstrapEffect(c.binding))
	require.NoError(t, err)
	require.NotNil(t, record)
	require.Equal(t, CarrierTerminal, record.Phase, "each leg got its one outcome from its callback")

	// No shard is credited by a callback: activation is still an ordinary denial.
	status, credited := c.status()
	require.Equal(t, "PENDING", status)
	require.Zero(t, credited)

	// Each shard's acknowledgement, presented by any account with the
	// evidence of both items.
	for shard := uint32(0); shard < 3; shard++ {
		arguments := j.presentation(t, shard)
		code, results, err = j.drive(t, 10_000_000, PhaseAcknowledgeFunctionName, arguments...)
		t.Logf("SP2-38_DRIVEN acknowledge shard %d: code=%v err=%v results=%d", shard, code, err, len(results))
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, code, "shard %d", shard)
		_, credited = c.status()
		require.Equal(t, int(shard)+1, credited)
	}
	// A presentation with the evidence of another shard's item is a denial of
	// the call, not a failure of the block.
	wrong := j.presentation(t, 1)
	wrong[3] = sp238Index(2)
	code, _, err = j.drive(t, 10_000_000, PhaseAcknowledgeFunctionName, wrong...)
	require.NoError(t, err)
	require.Equal(t, vmcommon.UserError, code)

	// The issuer's activation transaction.
	firstActivationResult := len(w.results())
	code, err = j.e.r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	activationResults := append([]data.TransactionHandler(nil), w.results()[firstActivationResult:]...)
	fields := qualA38Split(j.e.value(append([]byte(registrationActivationPrefix), j.e.token...)))
	require.Len(t, fields, 4)
	require.Equal(t, "Active", string(fields[2]))
	phase := qualA38Split(j.e.value(j.e.phaseKey))
	require.Equal(t, "COMPLETE", string(phase[1]))
	require.Equal(t, phase[4], fields[3])

	// D1 A: the original's replication to the shards, using the materials of
	// the genesis body's manifest/profile and other dependencies.
	token := j.e.token
	materials := j.e.ceb.materials[len(j.e.ceb.body.authorities):]
	// The former separate payer refuses, regardless of budget or material.
	code, results, err = j.drive(t, 100, ActivationStateReplicateFunctionName, append([][]byte{token}, materials...)...)
	require.NoError(t, err)
	require.Equal(t, vmcommon.UserError, code)
	require.Empty(t, results)
	code, _, err = j.drive(t, 10_000_000, ActivationStateReplicateFunctionName, token, materials[0], materials[1], []byte("another material"))
	require.NoError(t, err)
	require.Equal(t, vmcommon.UserError, code)
	code, results, err = j.drive(t, 10_000_000, ActivationStateReplicateFunctionName, append([][]byte{token}, materials...)...)
	require.NoError(t, err)
	require.Equal(t, vmcommon.UserError, code)
	require.Empty(t, results)
	results = activationResults
	activeRecord := j.e.value(append([]byte(registrationActivationPrefix), token...))
	call := ActivationStateFunctionName
	// DEFECTS item 80: the retained Destination entry (sp232Price) last.
	for _, argument := range append(append([][]byte{token, c.binding, activeRecord, j.e.ceb.raw}, materials...), sp280Limit(sp232Price().Destination)) {
		call += "@" + hexEncode(argument)
	}
	activationEffect := qualA38Hash(qualRecordFrame([]byte(activationStateEffectTag), token, j.e.ceb.hash))
	epoch := qualA38U64(1)
	delivered := 0
	// What the activation-state callbacks must not change (Lane S's model
	// C-R4, owed item 9): the bootstrap phase's record and its credits, the
	// metachain's Activation record and its lifecycle record.
	lifecycleKey := append([]byte(lifecycleRecordPrefix), qualRecordFrame(token)...)
	phaseBefore, lifecycleBefore := j.e.value(j.e.phaseKey), j.e.value(lifecycleKey)
	statusBefore, creditedBefore := c.status()
	for _, result := range results {
		scr, isResult := result.(*smartContractResult.SmartContractResult)
		if !isResult || !bytes.HasPrefix(scr.Data, []byte(ActivationStateFunctionName+"@")) {
			continue
		}
		shard := uint32(scr.RcvAddr[len(scr.RcvAddr)-1])
		require.Equal(t, registryDeltaSystemAddress(shard), scr.RcvAddr)
		require.Equal(t, call+"@"+hexEncode(append(bytes.Clone(activationEffect), uint8(shard)))+"@"+hexEncode(activationEffect)+"@", string(scr.Data),
			"shard %d: the call framed by the test, two async arguments, the locked-gas argument", shard)
		s := c.shards[shard]
		owner, ownerErr := NewActivationState(ArgsActivationState{Accounts: s.store, Marshaller: c.origin.args.Phase.codec.marshaller,
			Hasher: c.meta.hasher, Shard: shard, Shards: 3, RecordBytes: 4096, Dependencies: c.owners[shard].args.Dependencies})
		require.NoError(t, ownerErr)
		applied, applyErr := owner.Function().ProcessBuiltinFunction(nil, nil, &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{
			CallerAddr: bytes.Clone(core.ESDTSCAddress), CallValue: big.NewInt(0), GasProvided: scr.GasLimit, CallType: vmData.AsynchronousCall,
			// DEFECTS item 80: the retained Destination entry (sp232Price) last.
			Arguments: append(append([][]byte{token, c.binding, activeRecord, j.e.ceb.raw}, materials...), sp280Limit(sp232Price().Destination))},
			RecipientAddr: registryDeltaSystemAddress(shard),
			Function:      ActivationStateFunctionName})
		require.NoError(t, applyErr, "shard %d", shard)
		require.Equal(t, [][]byte{[]byte(ActivationStateFunctionName), token}, applied.ReturnData)
		// The five kinds of record, with the metachain's bytes.
		require.Equal(t, activeRecord, s.value(core.SystemAccountAddress, append([]byte(registrationActivationPrefix), token...)))
		require.Equal(t, j.e.ceb.raw, s.value(core.SystemAccountAddress, append([]byte(currentLocalBodyPrefix), qualRecordFrame(token, epoch)...)))
		require.Equal(t, qualRecordFrame(epoch, j.e.ceb.hash), s.value(core.SystemAccountAddress, append([]byte(currentLocalPointerPrefix), qualRecordFrame(token)...)))
		require.Equal(t, qualRecordFrame(token, epoch, []byte("SETUP")), s.value(core.SystemAccountAddress, append([]byte(lifecycleRecordPrefix), qualRecordFrame(token)...)))
		// The shard's callback, formed as the destination's processor forms it.
		callbackData, dataErr := contexts.AppendAsyncArgumentsToCallbackCallData(hooks.NewVMCryptoHook(),
			[]byte("@00@"+hexEncode([]byte(ActivationStateFunctionName))+"@"+hexEncode(token)),
			&vmcommon.AsyncArguments{CallID: append(bytes.Clone(activationEffect), uint8(shard)), CallerCallID: activationEffect}, w.parser.ParseArguments)
		require.NoError(t, dataErr)
		code, err = w.processor.ProcessSmartContractResult(&smartContractResult.SmartContractResult{Value: big.NewInt(0),
			SndAddr: registryDeltaSystemAddress(shard), RcvAddr: bytes.Clone(core.ESDTSCAddress), CallType: vmData.AsynchronousCallBack,
			GasPrice: w.tx.GasPrice, GasLimit: sp232Price().Success + sp232Price().Completion, PrevTxHash: []byte("leg"),
			OriginalTxHash: []byte("driver"), Data: callbackData})
		require.NoError(t, err, "shard %d", shard)
		require.Equal(t, vmcommon.Ok, code, "shard %d", shard)
		delivered++
	}
	require.Equal(t, 3, delivered, "one activation-state call for each shard")
	// The callbacks credited no shard and advanced no phase: every phase
	// record and lifecycle state of the token on the metachain is as before.
	statusAfter, creditedAfter := c.status()
	require.Equal(t, statusBefore, statusAfter, "no phase advanced by a callback")
	require.Equal(t, creditedBefore, creditedAfter, "no shard credited by a callback")
	require.Equal(t, phaseBefore, j.e.value(j.e.phaseKey))
	require.Equal(t, activeRecord, j.e.value(append([]byte(registrationActivationPrefix), token...)))
	require.Equal(t, lifecycleBefore, j.e.value(lifecycleKey))
	funded, err := activationFunding.Read(ActivationStateCarrierClass, activationEffect)
	require.NoError(t, err)
	require.NotNil(t, funded)
	require.Equal(t, CarrierTerminal, funded.Phase, "each leg of the activation's replication got its one outcome")
	// Replicated once.
	code, _, err = j.drive(t, 10_000_000, ActivationStateReplicateFunctionName, append([][]byte{token}, materials...)...)
	require.NoError(t, err)
	require.Equal(t, vmcommon.UserError, code)
}

func sp238BootstrapEffect(binding []byte) []byte {
	return qualA38Hash(qualRecordFrame([]byte(bootstrapStateEffectTag), binding))
}

// presentation builds the arguments of DRWAAcknowledgePhase for one shard:
// family, phase, token, shard, the executed header's hash, the evidence of
// the phase's item, then the evidence of the shard's second item and the four
// values read from the shard's own state.
func (j *sp238Joined) presentation(t *testing.T, shard uint32) [][]byte {
	t.Helper()
	c := j.chain
	s := c.shards[shard]
	h := qualA38Hash
	ackKey := append([]byte(convergenceAckPrefix), h(c.binding)...)
	stateKey := append([]byte(bootstrapStateAckPrefix), h(c.binding)...)
	typeKey := append([]byte(adminTokenKeyPrefix), c.token...)
	ids, err := c.readiness.Effects(c.token)
	require.NoError(t, err)
	var applied [][]byte
	for _, id := range ids {
		key, value, appliedErr := s.function.AppliedLeg(id)
		require.NoError(t, appliedErr)
		applied = append(applied, key, value)
	}
	// The metachain block in execution names this shard's finalized header.
	c.meta.block.hash, c.meta.block.header = s.f.bHash, s.f.w.Consumer
	return [][]byte{[]byte(ConvergenceFamilyBootstrap), []byte(bootstrapReadinessPhase), c.token, sp238Index(shard),
		s.f.hash(s.f.w.Account.ExecutedHeader), sp223Evidence(t, s.witness(ackKey)), sp223Evidence(t, s.witness(stateKey)),
		h(qualRecordFrame(typeKey, s.value(core.SystemAccountAddress, typeKey))), {0}, qualRecordFrame(applied...),
		h(qualRecordFrame(shardMemberKey(c.token), []byte{1}))}
}
