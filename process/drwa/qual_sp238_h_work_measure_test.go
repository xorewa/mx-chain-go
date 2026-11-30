package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// sp238Metered puts the work meter of the seal's measurement over a native
// store and returns it with a function that takes it off again.
func sp238Metered(store *qualNativeStore) (*sp237Meter, func()) {
	original := store.AccountsAdapter
	meter := &sp237Meter{AccountsAdapter: original}
	store.AccountsAdapter = meter
	return meter, func() { store.AccountsAdapter = original }
}

func sp238Callback(function string, token []byte, shard uint32, gas uint64) *vmcommon.ContractCallInput {
	return &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: registryDeltaSystemAddress(shard), CallValue: big.NewInt(0),
		GasProvided: gas, CallType: vmData.AsynchronousCallBack, Arguments: [][]byte{{byte(vmcommon.Ok)}, []byte(function), token}},
		RecipientAddr: bytes.Clone(core.ESDTSCAddress), Function: RegistryAcknowledgmentFunctionName}
}

// MEASUREMENT (owner decisions 50 B1 and 59: provisional values for
// synthetic qualification come from the owning lane's own test runs, by the
// one upstream-derived rule, with measured work, derived estimates and
// unmeasured components kept apart). The store work of the two carrier
// classes of this lane, of a phase acknowledgement and of an activation, in
// the worlds of these tests: three execution shards, an intent with two
// programme authority sets, a genesis CEB with two authority sets, a manifest
// and two other dependencies, record bound 4,096 bytes. The numbers are
// logged for the record of the measurement; they are not pinned, because the
// owners of other rows run inside the same steps.
func TestQualSP238CarrierAndEntryWorkMeasured(t *testing.T) {
	log := func(step string, work sp237Work, extra string) {
		t.Logf("SP2-38_WORK %-58s loads=%d saves=%d reads=%d readBytes=%d writes=%d writtenBytes=%d %s", step, work.Loads, work.Saves, work.Reads,
			work.ReadBytes, work.Writes, work.WrittenBytes, extra)
	}
	total := sp279Total(sp238BootstrapPrice, 3)

	// The BootstrapState class, over the real chain world.
	c := sp238ChainNew(t)
	require.NoError(t, c.records.create(c.tr))
	_, err := c.meta.store.Commit()
	require.NoError(t, err)
	c.ready()
	_, err = c.meta.store.Commit()
	require.NoError(t, err)
	for _, s := range c.shards {
		if len(s.value(core.SystemAccountAddress, shardMemberKey(c.token))) == 0 {
			qualRecordPut(t, s.store, shardMemberKey(c.token), []byte{1})
		}
		s.settle()
	}
	meta, offMeta := sp238Metered(c.meta.store)
	output := &vmcommon.VMOutput{}
	source := meta.measure(t, func() error { _, e := c.origin.Replicate(output, c.token, total); return e })
	legs := sp232Transfers(output)
	log("BootstrapState source: admit, reserve, emit three calls", source, "")
	t.Logf("SP2-38_WORK BootstrapState call data bytes=%d, answer bytes=%d", len(legs[0].Data), 1+len(BootstrapStateFunctionName)+len(c.token))
	offMeta()
	_, err = c.meta.store.Commit()
	require.NoError(t, err)
	shard, offShard := sp238Metered(c.shards[1].store)
	log("BootstrapState destination: one shard applies", shard.measure(t, func() error { return c.deliver(1, legs[1]) }), "")
	log("BootstrapState destination: the same call again", shard.measure(t, func() error { return c.deliver(1, legs[1]) }), "")
	offShard()
	meta, offMeta = sp238Metered(c.meta.store)
	log("BootstrapState completion: one shard's outcome", meta.measure(t, func() error {
		_, _, _, e := c.origin.Outcome(sp238Callback(BootstrapStateFunctionName, c.token, 1, sp238BootstrapPrice.Success+sp238BootstrapPrice.Completion))
		return e
	}), "")
	log("BootstrapState redrive of one shard", meta.measure(t, func() error {
		_, e := c.origin.Redrive(&vmcommon.VMOutput{}, c.token, 2, total)
		return e
	}), "")
	offMeta()

	// One phase acknowledgement (DRWAAcknowledgePhase), over the same world.
	_, err = c.meta.store.Commit()
	require.NoError(t, err)
	c.presenter, err = NewPhaseAcknowledgements(ArgsPhaseAcknowledgements{Accounts: c.meta.store, Marshaller: c.origin.args.Phase.codec.marshaller,
		Hasher: c.meta.hasher, RecordBytes: 4096, Shards: 3, Host: c.meta.host})
	require.NoError(t, err)
	require.NoError(t, c.presenter.SetPhase(ConvergenceFamilyBootstrap, bootstrapReadinessPhase, c.phase, c.origin))
	c.shards[1].settle()
	meta, offMeta = sp238Metered(c.meta.store)
	log("DRWAAcknowledgePhase: one shard credited", meta.measure(t, func() error { return c.present(1) }),
		"(the verification of the two evidences is hashing, not store work: not counted)")
	offMeta()

	// D1: the initial activation and the ActivationState class's source
	// share the signed original; the measurement is their combined work.
	r := sp238ReplicatedNew(t, false)
	lease, offLease := sp238Metered(r.e.r.w.store.qualNativeStore)
	log("D1 original activation combined source: admit, retain, reserve, transition and emit three calls", lease.measure(t, func() error {
		code, e := r.runActivation()
		require.Equal(t, vmcommon.Ok, code)
		return e
	}), "")
	calls := sp232Transfers(r.initial)
	t.Logf("SP2-38_WORK ActivationState call data bytes=%d, answer bytes=%d", len(calls[0].Data), 1+len(ActivationStateFunctionName)+len(r.e.token))
	offLease()
	_, err = r.e.r.w.store.Commit()
	require.NoError(t, err)
	_, arguments := sp238Arguments(t, calls[1])
	shard, offShard = sp238Metered(r.chain.shards[1].store)
	apply := func() error {
		_, e := r.owners[1].Function().ProcessBuiltinFunction(nil, nil, r.call(1, arguments...))
		return e
	}
	log("ActivationState destination: one shard applies", shard.measure(t, apply), "")
	log("ActivationState destination: the same call again", shard.measure(t, apply), "")
	offShard()
	lease, offLease = sp238Metered(r.e.r.w.store.qualNativeStore)
	log("ActivationState completion: one shard's outcome", lease.measure(t, func() error {
		_, _, _, e := r.origin.Outcome(sp238Callback(ActivationStateFunctionName, r.e.token, 1, sp232Price().Success+sp232Price().Completion))
		return e
	}), "")
	log("ActivationState redrive of one shard", lease.measure(t, func() error {
		_, e := r.origin.Redrive(&vmcommon.VMOutput{}, r.e.token, 2, r.materials, sp238ActivationTotal)
		return e
	}), "")
	offLease()

	// An activation through the real processor: everything the transaction
	// does on the metachain's store, the processor's own work included.
	e := sp238EntryNew(t, &sp238Entry{})
	destination := e.r.w.target(t)
	lease, offLease = sp238Metered(e.r.w.store.qualNativeStore)
	log("DRWAActivateProgram through the processor", lease.measure(t, func() error {
		code, runErr := e.r.w.execute(destination)
		require.Equal(t, vmcommon.Ok, code)
		return runErr
	}), "")
	offLease()
	t.Logf("SP2-38_WORK DRWAActivateProgram transaction data bytes=%d", len(e.r.w.tx.Data))
}
