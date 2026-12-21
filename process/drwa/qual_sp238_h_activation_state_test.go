package drwa

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/vm"
)

// sp238Replicated is the joined world after its activation ran through the
// processor, with the producer of the activation-state call over the
// metachain's store and the owner of that call on each of the three shards,
// over the shard's own store and gate.
type sp238Replicated struct {
	*sp238Joined
	t         *testing.T
	origin    *ActivationStateOrigin
	funding   *CarrierFunding
	owners    []*ActivationState
	materials [][]byte
	initial   *vmcommon.VMOutput
	available uint64
}

const sp238ActivationTotal = uint64(1 << 20)

// sp238ActivationPrices prices the activation-state class only.
type sp238ActivationPrices struct{}

func (*sp238ActivationPrices) IsInterfaceNil() bool { return false }
func (*sp238ActivationPrices) CarrierPrice(class string) (CarrierPrice, error) {
	if class != ActivationStateCarrierClass {
		return CarrierPrice{}, ErrCarrierFunding
	}
	return sp232Price(), nil
}

func sp238ReplicatedNew(t *testing.T, activate bool) *sp238Replicated {
	t.Helper()
	r := &sp238Replicated{sp238Joined: sp238JoinedNew(t, false), t: t}
	m, meta := &marshal.GogoProtoMarshalizer{}, r.chain.meta
	var err error
	r.funding, err = NewCarrierFunding(ArgsCarrierFunding{Accounts: r.e.r.w.store, Marshaller: m, Hasher: meta.hasher,
		Block: &sp223Block{epoch: r.e.r.w.header.Epoch, hash: meta.block.hash, header: meta.block.header}, Prices: &sp238ActivationPrices{},
		Limits: sp223Ample(), RecordBytes: 4096})
	require.NoError(t, err)
	r.origin, err = NewActivationStateOrigin(r.phase, r.funding)
	require.NoError(t, err)
	require.False(t, r.origin.IsInterfaceNil())
	for _, shard := range r.chain.shards {
		owner, ownerErr := NewActivationState(ArgsActivationState{Accounts: shard.store, Marshaller: m, Hasher: meta.hasher, Shard: shard.id,
			Shards: 3, RecordBytes: 4096, Dependencies: r.chain.owners[shard.id].args.Dependencies})
		require.NoError(t, ownerErr)
		require.False(t, owner.IsInterfaceNil())
		r.owners = append(r.owners, owner)
		_, ownerErr = shard.store.Commit()
		require.NoError(t, ownerErr)
	}
	// The materials of the manifest/profile and the other dependencies, in
	// the body's order: the CEB's reference list after its authority sets.
	r.materials = r.e.ceb.materials[len(r.e.ceb.body.authorities):]
	if activate {
		code, err := r.runActivation()
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, code)
		require.NotNil(t, r.initial)
		require.Len(t, sp232Transfers(r.initial), 3)
		_, err = r.e.r.w.store.Commit()
		require.NoError(t, err)
	}
	return r
}

// runActivation captures the original's output at the lease boundary before
// the native processor consumes its GasRemaining and forwards the transfers.
func (r *sp238Replicated) runActivation() (vmcommon.ReturnCode, error) {
	operations := r.e.r.w.candidate.operations.run
	original := operations[vm.DRWAActivationFunction]
	operations[vm.DRWAActivationFunction] = func(call LeaseOperationCall) (*vmcommon.VMOutput, error) {
		r.available = call.Input.GasProvided - r.e.gas
		output, err := original(call)
		if output != nil {
			snapshot := *output
			snapshot.OutputAccounts = make(map[string]*vmcommon.OutputAccount, len(output.OutputAccounts))
			for key, account := range output.OutputAccounts {
				copied := *account
				copied.OutputTransfers = append([]vmcommon.OutputTransfer(nil), account.OutputTransfers...)
				for i := range copied.OutputTransfers {
					transfer := &copied.OutputTransfers[i]
					transfer.Data = bytes.Clone(transfer.Data)
					transfer.AsyncData = bytes.Clone(transfer.AsyncData)
					transfer.Value = new(big.Int).Set(transfer.Value)
				}
				snapshot.OutputAccounts[key] = &copied
			}
			r.initial = &snapshot
		}
		return output, err
	}
	defer func() { operations[vm.DRWAActivationFunction] = original }()
	return r.e.r.run()
}

func (r *sp238Replicated) installReplicationOwner() {
	r.e.args.Replication = r.origin
	entry, err := NewActivationIngress(r.e.args)
	require.NoError(r.t, err)
	r.e.r.w.candidate.operations.run[vm.DRWAActivationFunction] = entry.Operation()
}

func sp238Arguments(t *testing.T, transfer vmcommon.OutputTransfer) (string, [][]byte) {
	t.Helper()
	fields := strings.Split(string(transfer.Data), "@")
	arguments := make([][]byte, len(fields)-1)
	for i, field := range fields[1:] {
		var err error
		arguments[i], err = hex.DecodeString(field)
		require.NoError(t, err)
	}
	return fields[0], arguments
}

func (r *sp238Replicated) call(shard uint32, arguments ...[]byte) *vmcommon.ContractCallInput {
	return &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(core.ESDTSCAddress), CallValue: big.NewInt(0),
		GasProvided: 700, CallType: vmData.AsynchronousCall, Arguments: arguments}, RecipientAddr: registryDeltaSystemAddress(shard),
		Function: ActivationStateFunctionName}
}

func (r *sp238Replicated) shardValue(shard uint32, key []byte) []byte {
	return r.chain.shards[shard].value(core.SystemAccountAddress, key)
}

func (r *sp238Replicated) refusedOn(label string, shard uint32, input *vmcommon.ContractCallInput) {
	r.t.Helper()
	store := r.chain.shards[shard].store
	root, journal := qualSP224State(r.t, store)
	output, err := r.owners[shard].Function().ProcessBuiltinFunction(nil, nil, input)
	require.ErrorIs(r.t, err, ErrActivationState, label)
	require.EqualError(r.t, err, "DRWA activation state refused", label)
	require.Nil(r.t, output, label)
	require.NoError(r.t, store.RevertToSnapshot(journal), label)
	after, _ := qualSP224State(r.t, store)
	require.Equal(r.t, root, after, label)
}

// The activation of a token, from the metachain to every shard, in the one
// world of the joined test. After the activation transaction ran through the
// processor, the producer sends each shard the metachain's own Activation
// record and genesis CEB body with the materials the driver supplies; each
// shard, which acknowledged the bootstrap state and holds the programme
// authority material from it, stores exactly five kinds of record: the body,
// the materials of the manifest/profile and the other dependencies, the
// current pointer, the first lifecycle record and the Activation record with
// the metachain's bytes. The shard's own dependency gate then finds the
// token's current CEB complete. The same call again writes nothing, also
// after the token's lifecycle moved on.
func TestQualSP238ActivationIsReplicatedToEveryShard(t *testing.T) {
	// Before the activation there is nothing to replicate.
	before := sp238ReplicatedNew(t, false)
	_, err := before.origin.Replicate(&vmcommon.VMOutput{}, before.e.token, before.materials, sp238ActivationTotal)
	require.ErrorIs(t, err, ErrActivationState)

	r := sp238ReplicatedNew(t, true)
	token, e := r.e.token, r.e
	metaRecord := e.value(append([]byte(registrationActivationPrefix), token...))
	epoch := qualA38U64(1)
	bodyKey := append([]byte(currentLocalBodyPrefix), qualRecordFrame(token, epoch)...)
	pointerKey := append([]byte(currentLocalPointerPrefix), qualRecordFrame(token)...)
	lifecycleKey := append([]byte(lifecycleRecordPrefix), qualRecordFrame(token)...)
	replicaKey := append([]byte(registrationActivationPrefix), token...)

	output := r.initial
	require.Less(t, output.GasRemaining, r.available)
	legs := sp232Transfers(output)
	require.Len(t, legs, 3)
	_, err = e.r.w.store.Commit()
	require.NoError(t, err)
	name, arguments := sp238Arguments(t, legs[0])
	require.Equal(t, ActivationStateFunctionName, name)
	// DEFECTS item 80: the retained Destination entry (sp232Price, 40) last.
	require.Equal(t, append(append([][]byte{token, e.binding, metaRecord, e.ceb.raw}, r.materials...), sp280Limit(sp232Price().Destination)), arguments,
		"the call carries the metachain's own record and body")

	for shard := uint32(0); shard < 3; shard++ {
		s := r.chain.shards[shard]
		require.Empty(t, r.shardValue(shard, replicaKey))
		_, callArguments := sp238Arguments(t, legs[shard])
		result, callErr := r.owners[shard].Function().ProcessBuiltinFunction(nil, nil, r.call(shard, callArguments...))
		require.NoError(t, callErr, "shard %d", shard)
		require.Equal(t, vmcommon.Ok, result.ReturnCode)
		// DEFECTS item 80 (before: 700, all the gas given): the call keeps its
		// leg's retained Destination entry, sp232Price's 40, of the 700.
		require.Equal(t, uint64(700)-sp232Price().Destination, result.GasRemaining)
		require.Equal(t, [][]byte{[]byte(ActivationStateFunctionName), token}, result.ReturnData)
		root, commitErr := s.store.Commit()
		require.NoError(t, commitErr)
		// The five kinds of record, each with the metachain's bytes.
		require.Equal(t, metaRecord, r.shardValue(shard, replicaKey), "the Activation record replica")
		require.Equal(t, e.ceb.raw, r.shardValue(shard, bodyKey))
		require.Equal(t, e.value(bodyKey), r.shardValue(shard, bodyKey))
		require.Equal(t, e.value(pointerKey), r.shardValue(shard, pointerKey))
		require.Equal(t, qualRecordFrame(epoch, e.ceb.hash), r.shardValue(shard, pointerKey))
		require.Equal(t, e.value(lifecycleKey), r.shardValue(shard, lifecycleKey))
		require.Equal(t, qualRecordFrame(token, epoch, []byte("SETUP")), r.shardValue(shard, lifecycleKey))
		for i, reference := range e.ceb.references[len(e.ceb.body.authorities):] {
			key := append([]byte(currentLocalDependencyPrefix), qualRecordFrame(reference.Kind, reference.ID, reference.Version)...)
			require.Equal(t, r.materials[i], r.shardValue(shard, key))
		}
		// The shard's own gate: the current CEB and every dependency.
		gate := r.owners[shard].args.Dependencies
		dependencies, depErr := LocalDependencyCommitment(r.chain.meta.hasher, e.ceb.references)
		require.NoError(t, depErr)
		require.NoError(t, gate.VerifyCurrent(token, 1, e.ceb.hash, dependencies))
		// The same call again writes nothing.
		again, callErr := r.owners[shard].Function().ProcessBuiltinFunction(nil, nil, r.call(shard, callArguments...))
		require.NoError(t, callErr)
		require.Equal(t, result.ReturnData, again.ReturnData)
		after, commitErr := s.store.Commit()
		require.NoError(t, commitErr)
		require.Equal(t, root, after)
	}

	// The lifecycle of the token moved on (the seal's record): the same call
	// is still a repeat and leaves the newer record alone; other bytes under
	// the applied activation are refused.
	sealed := qualRecordFrame(token, epoch, []byte("SETUP_SEALED"))
	qualRecordPut(t, r.chain.shards[1].store, lifecycleKey, sealed)
	_, err = r.chain.shards[1].store.Commit()
	require.NoError(t, err)
	_, callArguments := sp238Arguments(t, legs[1])
	_, err = r.owners[1].Function().ProcessBuiltinFunction(nil, nil, r.call(1, callArguments...))
	require.NoError(t, err)
	require.Equal(t, sealed, r.shardValue(1, lifecycleKey))
	changed := append([][]byte(nil), callArguments...)
	changed[2] = qualRecordFrame(token, e.r.ctx.intentID, []byte("Active"), qualA38Hash([]byte("another commitment")))
	r.refusedOn("another Activation record after the first was applied", 1, r.call(1, changed...))

	// The metachain: an activation is replicated once; a shard whose outcome
	// has not arrived is served again with the same call; the callback of a
	// shard gives its leg its one outcome.
	_, err = r.origin.Replicate(&vmcommon.VMOutput{}, token, r.materials, sp238ActivationTotal)
	require.Error(t, err, "replicated once")
	require.NoError(t, e.r.w.store.RevertToSnapshot(0))
	again := &vmcommon.VMOutput{}
	_, err = r.origin.Redrive(again, token, 2, r.materials, sp238ActivationTotal)
	require.NoError(t, err)
	redriven := sp232Transfers(again)
	require.Len(t, redriven, 1)
	require.Equal(t, legs[2].Data, redriven[0].Data)
	_, err = e.r.w.store.Commit()
	require.NoError(t, err)
	_, err = r.origin.Redrive(&vmcommon.VMOutput{}, token, 3, r.materials, sp238ActivationTotal)
	require.Error(t, err, "a shard the network has not")
	require.NoError(t, e.r.w.store.RevertToSnapshot(0))
	callback := func(shard uint32) *vmcommon.ContractCallInput {
		return &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: registryDeltaSystemAddress(shard), CallValue: big.NewInt(0),
			GasProvided: sp232Price().Success + sp232Price().Completion, CallType: vmData.AsynchronousCallBack,
			Arguments: [][]byte{{byte(vmcommon.Ok)}, []byte(ActivationStateFunctionName), token}},
			RecipientAddr: bytes.Clone(core.ESDTSCAddress), Function: RegistryAcknowledgmentFunctionName}
	}
	for label, change := range map[string]func(*vmcommon.ContractCallInput){
		"not a callback":               func(i *vmcommon.ContractCallInput) { i.CallType = vmData.DirectCall },
		"another function name":        func(i *vmcommon.ContractCallInput) { i.Arguments[1] = []byte(BootstrapStateFunctionName) },
		"a failed call":                func(i *vmcommon.ContractCallInput) { i.Arguments[0] = []byte{byte(vmcommon.UserError)} },
		"no token":                     func(i *vmcommon.ContractCallInput) { i.Arguments = i.Arguments[:2] },
		"a token never activated":      func(i *vmcommon.ContractCallInput) { i.Arguments[2] = []byte("OTHER-abcdef") },
		"not a shard's system address": func(i *vmcommon.ContractCallInput) { i.CallerAddr = bytes.Repeat([]byte{5}, 32) },
		"a shard the network has not":  func(i *vmcommon.ContractCallInput) { i.CallerAddr = registryDeltaSystemAddress(3) },
		"a callback with value":        func(i *vmcommon.ContractCallInput) { i.CallValue = big.NewInt(1) },
		"another recipient":            func(i *vmcommon.ContractCallInput) { i.RecipientAddr = bytes.Clone(core.SystemAccountAddress) },
	} {
		input := callback(0)
		change(input)
		_, _, _, outcomeErr := r.origin.Outcome(input)
		require.Error(t, outcomeErr, label)
		require.NoError(t, e.r.w.store.RevertToSnapshot(0), label)
	}
	_, _, _, err = r.origin.Outcome(nil)
	require.ErrorIs(t, err, ErrActivationState)
	for shard := uint32(0); shard < 3; shard++ {
		from, outcomeToken, result, outcomeErr := r.origin.Outcome(callback(shard))
		require.NoError(t, outcomeErr, "shard %d", shard)
		require.Equal(t, shard, from)
		require.Equal(t, token, outcomeToken)
		require.True(t, result.Applied)
		require.Equal(t, shard == 2, result.Terminal)
		_, err = e.r.w.store.Commit()
		require.NoError(t, err)
	}
	// A leg has one outcome: the same callback again changes nothing (the
	// funding owner's rule).
	root := qualSP224Root(t, e.r.w.store)
	_, _, _, err = r.origin.Outcome(callback(1))
	require.NoError(t, err)
	_, err = e.r.w.store.Commit()
	require.NoError(t, err)
	require.Equal(t, root, qualSP224Root(t, e.r.w.store))
}

// Every part of the call, and every part of the shard's own state it rests
// on: with any of them different the shard stores nothing.
func TestQualSP238ActivationStateRefusedWhenAnyPartDiffers(t *testing.T) {
	r := sp238ReplicatedNew(t, true)
	token, e := r.e.token, r.e
	output := r.initial
	_, emitted := sp238Arguments(t, sp232Transfers(output)[0])
	// DEFECTS item 80: the leg's last argument is its retained Destination
	// entry; every variant below changes the call's own arguments and keeps
	// that entry last.
	limit := emitted[len(emitted)-1]
	require.Equal(t, sp280Limit(sp232Price().Destination), limit)
	good := emitted[:len(emitted)-1]
	with := func(index int, value []byte) [][]byte {
		arguments := append([][]byte(nil), good...)
		arguments[index] = value
		return arguments
	}
	fields := qualA38Split(e.binding)
	binding := func(index int, value []byte) []byte {
		changed := append([][]byte(nil), fields...)
		changed[index] = value
		return qualRecordFrame(changed...)
	}
	record := qualA38Split(good[2])
	other := sp238NewCEB(t, "OTHER-abcdef", 1, string(e.ceb.body.closurePlan), func(b *cebBody) { b.authorities = e.ceb.body.authorities })
	later := sp238NewCEB(t, string(token), 2, string(e.ceb.body.closurePlan), func(b *cebBody) { b.authorities = e.ceb.body.authorities })
	foreign := sp238NewCEB(t, string(token), 1, string(e.ceb.body.closurePlan), nil)
	for label, arguments := range map[string][][]byte{
		"another token":                                       with(0, []byte("OTHER-abcdef")),
		"a binding that is none":                              with(1, []byte("binding")),
		"a binding of another family":                         with(1, binding(0, []byte(ConvergenceFamilySetup))),
		"a binding of another phase":                          with(1, binding(3, []byte("OTHER_PHASE"))),
		"a binding of another version":                        with(1, binding(5, qualA38U64(2))),
		"a binding of another token":                          with(1, binding(4, []byte("OTHER-abcdef"))),
		"a binding of two shards":                             with(1, binding(9, qualRecordFrame([]byte{0, 0, 0, 0}, []byte{0, 0, 0, 1}))),
		"a binding this shard did not acknowledge":            with(1, binding(6, qualA38Hash([]byte("another target")))),
		"a record that is none":                               with(2, []byte("record")),
		"the record of BootstrapDeny":                         with(2, qualRecordFrame(token, record[1], []byte("BootstrapDeny"))),
		"a record not Active":                                 with(2, qualRecordFrame(record[0], record[1], []byte("Retired"), record[3])),
		"a record of another token":                           with(2, qualRecordFrame([]byte("OTHER-abcdef"), record[1], record[2], record[3])),
		"a record of another intent":                          with(2, qualRecordFrame(record[0], qualA38Hash([]byte("intent")), record[2], record[3])),
		"a record with a short commitment":                    with(2, qualRecordFrame(record[0], record[1], record[2], record[3][:31])),
		"a body that is none":                                 with(3, []byte("body")),
		"the body of another token":                           with(3, other.raw),
		"a body of a later epoch":                             with(3, later.raw),
		"a body with authority sets this shard does not hold": with(3, foreign.raw),
		"no materials":                                        good[:4],
		"one material missing":                                good[:len(good)-1],
		"one material too many":                               append(append([][]byte(nil), good...), []byte("material")),
		"another material":                                    with(len(good)-1, []byte("another material")),
		"the materials in another order":                      append(append([][]byte(nil), good[:4]...), good[len(good)-1], good[5], good[4]),
	} {
		r.refusedOn(label, 0, r.call(0, append(append([][]byte(nil), arguments...), limit)...))
	}
	require.Len(t, good, 7, "token, binding, record, body and three materials")
	// The call itself.
	for label, change := range map[string]func(*vmcommon.ContractCallInput){
		"a user transaction": func(i *vmcommon.ContractCallInput) {
			i.CallerAddr, i.CallType = bytes.Repeat([]byte{5}, 32), vmData.DirectCall
		},
		"a direct call":           func(i *vmcommon.ContractCallInput) { i.CallType = vmData.DirectCall },
		"another caller":          func(i *vmcommon.ContractCallInput) { i.CallerAddr = bytes.Repeat([]byte{5}, 32) },
		"a call with value":       func(i *vmcommon.ContractCallInput) { i.CallValue = big.NewInt(1) },
		"no value field":          func(i *vmcommon.ContractCallInput) { i.CallValue = nil },
		"another shard's address": func(i *vmcommon.ContractCallInput) { i.RecipientAddr = registryDeltaSystemAddress(1) },
		"four arguments":          func(i *vmcommon.ContractCallInput) { i.Arguments = append(i.Arguments[:4:4], limit) },
	} {
		input := r.call(0, append(append([][]byte(nil), good...), limit)...)
		change(input)
		r.refusedOn(label, 0, input)
	}
	_, err := r.owners[0].Function().ProcessBuiltinFunction(nil, nil, nil)
	require.ErrorIs(t, err, ErrActivationState)

	// The shard's own state.
	s := r.chain.shards[0]
	plant := func(key, value []byte) func() {
		old := s.value(core.SystemAccountAddress, key)
		qualRecordPut(t, s.store, key, value)
		_, commitErr := s.store.Commit()
		require.NoError(t, commitErr)
		return func() {
			qualRecordPut(t, s.store, key, old)
			_, commitErr = s.store.Commit()
			require.NoError(t, commitErr)
		}
	}
	h := qualA38Hash
	authority := e.ceb.references[0]
	for label, change := range map[string]func() func(){
		"the token is no member here": func() func() { return plant(shardMemberKey(token), nil) },
		"the shard did not acknowledge the bootstrap state": func() func() {
			return plant(append([]byte(bootstrapStateAckPrefix), h(e.binding)...), nil)
		},
		"the shard holds no phase acknowledgement": func() func() { return plant(append([]byte(convergenceAckPrefix), h(e.binding)...), nil) },
		"the shard does not hold an authority set's material": func() func() {
			return plant(append([]byte(currentLocalDependencyPrefix), qualRecordFrame(authority.Kind, authority.ID, authority.Version)...), nil)
		},
		"a lifecycle record of the token already exists": func() func() {
			return plant(append([]byte(lifecycleRecordPrefix), qualRecordFrame(token)...), qualRecordFrame(token, qualA38U64(1), []byte("SETUP")))
		},
		"another body of that epoch is already stored": func() func() {
			return plant(append([]byte(currentLocalBodyPrefix), qualRecordFrame(token, qualA38U64(1))...), foreign.raw)
		},
		"another material under a dependency's identity": func() func() {
			reference := e.ceb.references[len(e.ceb.references)-1]
			return plant(append([]byte(currentLocalDependencyPrefix), qualRecordFrame(reference.Kind, reference.ID, reference.Version)...), []byte("other"))
		},
	} {
		restore := change()
		r.refusedOn(label, 0, r.call(0, append(append([][]byte(nil), good...), limit)...))
		restore()
	}
	// With everything restored the call is applied.
	_, err = r.owners[0].Function().ProcessBuiltinFunction(nil, nil, r.call(0, append(append([][]byte(nil), good...), limit)...))
	require.NoError(t, err)

	// The producer: materials that are not the body's.
	fresh := sp238ReplicatedNew(t, true)
	for label, materials := range map[string][][]byte{
		"no materials":      nil,
		"one missing":       fresh.materials[:2],
		"one too many":      append(append([][]byte(nil), fresh.materials...), []byte("material")),
		"another material":  {fresh.materials[0], fresh.materials[1], []byte("another material")},
		"an empty material": {fresh.materials[0], nil, fresh.materials[2]},
		"in another order":  {fresh.materials[1], fresh.materials[0], fresh.materials[2]},
	} {
		blocked := &vmcommon.VMOutput{}
		_, replicateErr := fresh.origin.Replicate(blocked, fresh.e.token, materials, sp238ActivationTotal)
		require.ErrorIs(t, replicateErr, ErrActivationState, label)
		require.Empty(t, blocked.OutputAccounts, label)
	}
	_, err = fresh.origin.Replicate(nil, fresh.e.token, fresh.materials, sp238ActivationTotal)
	require.ErrorIs(t, err, ErrActivationState)
	_, err = fresh.origin.Replicate(&vmcommon.VMOutput{}, []byte("OTHER-abcdef"), fresh.materials, sp238ActivationTotal)
	require.ErrorIs(t, err, ErrActivationState)
	_, err = fresh.origin.Replicate(&vmcommon.VMOutput{}, fresh.e.token, fresh.materials, 1)
	require.Error(t, err, "the whole fan-out is funded or nothing is sent")

	// Construction.
	_, err = NewActivationStateOrigin(nil, fresh.funding)
	require.ErrorIs(t, err, ErrActivationState)
	_, err = NewActivationStateOrigin(fresh.phase, nil)
	require.ErrorIs(t, err, ErrActivationState)
	_, err = NewActivationStateOrigin(fresh.phase, r.funding)
	require.ErrorIs(t, err, ErrActivationState, "funding of another store")
	args := fresh.owners[0].args
	for label, change := range map[string]func(*ArgsActivationState){
		"no store":             func(a *ArgsActivationState) { a.Accounts = nil },
		"no shards":            func(a *ArgsActivationState) { a.Shards = 0 },
		"a shard beyond":       func(a *ArgsActivationState) { a.Shard = 3 },
		"no gate":              func(a *ArgsActivationState) { a.Dependencies = nil },
		"another store's gate": func(a *ArgsActivationState) { a.Dependencies = fresh.owners[1].args.Dependencies },
		"no record bound":      func(a *ArgsActivationState) { a.RecordBytes = 0 },
	} {
		changed := args
		change(&changed)
		_, constructErr := NewActivationState(changed)
		require.ErrorIs(t, constructErr, ErrActivationState, label)
	}
	f := fresh.owners[0].Function()
	// Owner entry 331 option C: a shard carrier is off the user-callable
	// built-in surface; only its native delivery reaches it.
	require.False(t, f.IsActive())
	require.True(t, f.(NativeCarrier).IsDRWANativeCarrier())
	require.False(t, f.IsInterfaceNil())
	f.SetNewGasConfig(nil)
}

func qualSP224Root(t *testing.T, store interface{ RootHash() ([]byte, error) }) []byte {
	t.Helper()
	root, err := store.RootHash()
	require.NoError(t, err)
	return root
}

// The former initial driver is always refused. Once the signed original
// has funded the three calls, the installed redrive sends one leg again.
func TestQualSP238ActivationStateDriverOperations(t *testing.T) {
	r := sp238ReplicatedNew(t, false)
	presenter, err := NewPhaseAcknowledgements(ArgsPhaseAcknowledgements{Accounts: r.e.r.w.store, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: r.chain.meta.hasher, RecordBytes: 4096, Shards: 3, Host: r.chain.meta.host})
	require.NoError(t, err)
	d, err := NewPhaseDrivers(r.chain.origin, presenter)
	require.NoError(t, err)
	require.NoError(t, d.SetHeaderTimeSource(sp238HIssued{}))
	replicate := func() *vmcommon.ContractCallInput {
		return sp238Call(ActivationStateReplicateFunctionName, append([][]byte{r.e.token}, r.materials...)...)
	}
	redrive := func(shard []byte) *vmcommon.ContractCallInput {
		return sp238Call(ActivationStateRedriveFunctionName, append([][]byte{r.e.token, shard}, r.materials...)...)
	}
	for _, name := range []string{ActivationStateReplicateFunctionName, ActivationStateRedriveFunctionName} {
		require.True(t, IsPhaseDriver(name))
		require.False(t, IsRegistrationDriver(name))
	}
	_, _, err = d.Drive(replicate(), sp238ActivationTotal)
	require.ErrorIs(t, err, ErrPhaseDriver, "no producer yet")
	_, _, err = d.Drive(redrive(sp238Index(0)), sp238ActivationTotal)
	require.ErrorIs(t, err, ErrPhaseDriver, "no producer yet")
	require.ErrorIs(t, d.SetActivation(nil), ErrPhaseDriver)
	require.NoError(t, d.SetActivation(r.origin))
	require.ErrorIs(t, d.SetActivation(r.origin), ErrPhaseDriver, "once")
	var none *PhaseDrivers
	require.ErrorIs(t, none.SetActivation(r.origin), ErrPhaseDriver)

	for label, input := range map[string]*vmcommon.ContractCallInput{
		"replicate, no token":            sp238Call(ActivationStateReplicateFunctionName),
		"replicate, no materials":        sp238Call(ActivationStateReplicateFunctionName, r.e.token),
		"redrive, no shard":              sp238Call(ActivationStateRedriveFunctionName, r.e.token),
		"redrive, short shard":           redrive([]byte{0}),
		"redrive before any replication": redrive(sp238Index(0)),
	} {
		output, remaining, driveErr := d.Drive(input, sp238ActivationTotal)
		require.ErrorIs(t, driveErr, ErrPhaseDriver, label)
		require.Nil(t, output, label)
		require.Zero(t, remaining, label)
		require.NoError(t, r.e.r.w.store.RevertToSnapshot(0), label)
	}
	code, err := r.runActivation()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.Less(t, r.initial.GasRemaining, r.available)
	legs := sp232Transfers(r.initial)
	require.Len(t, legs, 3)
	_, err = r.e.r.w.store.Commit()
	require.NoError(t, err)
	output, remaining, err := d.Drive(replicate(), sp238ActivationTotal)
	require.ErrorIs(t, err, ErrPhaseDriver)
	require.Nil(t, output)
	require.Zero(t, remaining)
	again, _, err := d.Drive(redrive(sp238Index(1)), sp238ActivationTotal)
	require.NoError(t, err)
	require.Equal(t, legs[1].Data, sp232Transfers(again)[0].Data)
	// What the driver sent is what a shard applies.
	_, arguments := sp238Arguments(t, legs[0])
	_, err = r.owners[0].Function().ProcessBuiltinFunction(nil, nil, r.call(0, arguments...))
	require.NoError(t, err)
}

// sp238Faulted wraps a native store so that a chosen read or account load
// fails; it returns the wrapper and a function that restores the store.
func sp238Faulted(store *qualNativeStore, failure error) (*sp238FaultStore, func()) {
	original := store.AccountsAdapter
	fault := &sp238FaultStore{AccountsAdapter: original, failure: failure}
	store.AccountsAdapter = fault
	return fault, func() { store.AccountsAdapter = original }
}

// A store fault at any read or account load of the shard's application of
// an activation refuses it with nothing written; the same call then succeeds.
// A fault of the account save is the error of the call.
func TestQualSP238ActivationStateRefusesOnEveryStoreFault(t *testing.T) {
	failure := errors.New("selected store fault")
	build := func(t *testing.T) (*sp238Replicated, []byte, [][]byte) {
		r := sp238ReplicatedNew(t, true)
		output := r.initial
		_, arguments := sp238Arguments(t, sp232Transfers(output)[0])
		return r, append([]byte(registrationActivationPrefix), r.e.token...), arguments
	}
	// DEFECTS item 80: the leg's last argument is its retained Destination
	// entry, not a material.
	call := func(a [][]byte) activationStateCall {
		return activationStateCall{token: a[0], binding: a[1], record: a[2], body: a[3], materials: a[4 : len(a)-1]}
	}
	probe, _, arguments := build(t)
	fault, _ := sp238Faulted(probe.chain.shards[0].store, failure)
	applied, err := probe.owners[0].Apply(call(arguments))
	require.NoError(t, err)
	require.True(t, applied)
	reads, loads := fault.reads, fault.loads
	require.Greater(t, reads, 8)
	require.Greater(t, loads, 4)
	// Every fault position has a world of its own, so the positions run as
	// parallel subtests; each makes its assertions in the original order on
	// its own test, and the counter shows that every position ran once.
	visits := make([]atomic.Int32, reads+loads+1)
	t.Run("positions", func(t *testing.T) {
		for n := 1; n <= reads+loads; n++ {
			t.Run(fmt.Sprintf("fault %d", n), func(t *testing.T) {
				t.Parallel()
				visits[n].Add(1)
				r, replicaKey, a := build(t)
				store := r.chain.shards[0].store
				f, restore := sp238Faulted(store, failure)
				if n <= reads {
					f.failRead = n
				} else {
					f.failLoad = n - reads
				}
				root, journal := qualSP224State(t, store)
				applied, err := r.owners[0].Apply(call(a))
				require.Error(t, err, "fault %d of %d", n, reads+loads)
				require.False(t, applied)
				restore()
				require.NoError(t, store.RevertToSnapshot(journal))
				after, _ := qualSP224State(t, store)
				require.Equal(t, root, after, "fault %d", n)
				require.Empty(t, r.shardValue(0, replicaKey), "fault %d", n)
				applied, err = r.owners[0].Apply(call(a))
				require.NoError(t, err, "after fault %d", n)
				require.True(t, applied)
			})
		}
	})
	for n := 1; n <= reads+loads; n++ {
		require.Equal(t, int32(1), visits[n].Load(), "fault position %d", n)
	}
	r, _, a := build(t)
	r.chain.shards[0].store.saveErr = failure
	_, err = r.owners[0].Apply(call(a))
	require.ErrorIs(t, err, failure)
}

// A store fault at any read or account load of the metachain's producer
// refuses the replication, the redrive and the outcome with nothing sent.
func TestQualSP238ActivationStateOriginRefusesOnEveryStoreFault(t *testing.T) {
	failure := errors.New("selected store fault")
	callback := func(token []byte) *vmcommon.ContractCallInput {
		return &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: registryDeltaSystemAddress(0), CallValue: big.NewInt(0),
			GasProvided: sp232Price().Success + sp232Price().Completion, CallType: vmData.AsynchronousCallBack,
			Arguments: [][]byte{{byte(vmcommon.Ok)}, []byte(ActivationStateFunctionName), token}},
			RecipientAddr: bytes.Clone(core.ESDTSCAddress), Function: RegistryAcknowledgmentFunctionName}
	}
	steps := map[string]func(r *sp238Replicated, output *vmcommon.VMOutput) error{
		"initial material and funding plan": func(r *sp238Replicated, _ *vmcommon.VMOutput) error {
			_, err := r.origin.initialPlan(r.e.token, r.e.ceb.raw, qualRecordFrame(r.materials...), sp238ActivationTotal)
			return err
		},
		"redrive": func(r *sp238Replicated, output *vmcommon.VMOutput) error {
			_, err := r.origin.Redrive(output, r.e.token, 1, r.materials, sp238ActivationTotal)
			return err
		},
		"outcome": func(r *sp238Replicated, _ *vmcommon.VMOutput) error {
			_, _, _, err := r.origin.Outcome(callback(r.e.token))
			return err
		},
	}
	build := func(step string) *sp238Replicated {
		initial := step == "initial material and funding plan"
		r := sp238ReplicatedNew(t, !initial)
		if initial {
			require.NoError(t, r.origin.SetDependencyLimits(sp223Ample()))
		}
		return r
	}
	for step, run := range steps {
		probe := build(step)
		fault, _ := sp238Faulted(probe.e.r.w.store.qualNativeStore, failure)
		require.NoError(t, run(probe, &vmcommon.VMOutput{}), step)
		reads, loads := fault.reads, fault.loads
		require.Greater(t, reads, 2, step)
		for n := 1; n <= reads+loads; n++ {
			r := build(step)
			store := r.e.r.w.store
			f, restore := sp238Faulted(store.qualNativeStore, failure)
			if n <= reads {
				f.failRead = n
			} else {
				f.failLoad = n - reads
			}
			output := &vmcommon.VMOutput{}
			require.Error(t, run(r, output), "%s: fault %d of %d", step, n, reads+loads)
			require.Empty(t, output.OutputAccounts, "%s: fault %d", step, n)
			restore()
			require.NoError(t, store.RevertToSnapshot(0))
			require.NoError(t, run(r, &vmcommon.VMOutput{}), "%s: after fault %d", step, n)
		}
	}
}

// The route inventory: the two replication calls of SP2-38 carry no public
// identifier, as the registry delta carries none, so the classification gate
// names no token for them and hands them to their functions, which
// authenticate their sender and the token's membership themselves. Neither
// name is an inner effect of an admin leg.
func TestQualSP238ReplicationCallsInTheRouteInventory(t *testing.T) {
	s := sp232ShardNew(t, 0)
	admission := &BuiltInAdmission{classifier: s.registry}
	for _, name := range []string{BootstrapStateFunctionName, ActivationStateFunctionName} {
		input := &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(core.ESDTSCAddress),
			CallValue: big.NewInt(0), Arguments: [][]byte{[]byte(sp232Token)}},
			RecipientAddr: registryDeltaSystemAddress(0), Function: name}
		identifiers, err := builtInIdentifiers(nil, input)
		require.NoError(t, err, name)
		require.Empty(t, identifiers, name)
		// The gate decides these two by the call's name alone; the function
		// object it is given is not consulted for them.
		require.NoError(t, admission.AdmitBuiltIn(s.function, input), name)
		_, known := adminEffectLoci[name]
		require.False(t, known, name)
	}
	input := &vmcommon.ContractCallInput{Function: "DRWAActivationStateX"}
	_, err := builtInIdentifiers(nil, input)
	require.ErrorIs(t, err, errUnknownBuiltIn, "a name beside the two is not in the inventory")
}
