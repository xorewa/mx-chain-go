package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Exactly-once consumption on both sides of a protected admin effect.
//
// Destination (DRWAAdminEffect built-in on an execution shard): the applied
// record is keyed on {domain, effect ID, leg ID} of the carried canonical
// envelope; the envelope is the exact argument of the metachain's protected
// result and the leg is applied only when the shard's state is the envelope's
// predecessor. The call's own fields (result hash, gas) are not part of it.
//
// Metachain (AdminEffects.Acknowledge, the DRWAAdminEffectAcknowledge driver's
// consumer, with CarrierFunding.Outcome): the acknowledgement bit and the
// funding outcome bit are keyed on the effect ID and the leg, which select a
// node-held OpenEffect and its retained envelope; the shard and the applied
// item key come from that envelope, and the item must be canonically final.

// eoAdmin opens the limited-transfer effect over the three shards and applies
// leg 2 on its shard, settled below a consuming metachain block.
type eoAdmin struct {
	w         *sp232World
	id        []byte
	transfers []vmcommon.OutputTransfer
	shard     *sp232Shard
}

func eoAdminNew(t *testing.T) *eoAdmin {
	t.Helper()
	w := sp232New(t)
	id, transfers := w.open(w.limited())
	_, err := w.meta.store.Commit()
	require.NoError(t, err)
	a := &eoAdmin{w: w, id: id, transfers: transfers, shard: w.shards[2]}
	_, err = a.shard.deliver(transfers[2])
	require.NoError(t, err)
	a.shard.settle()
	return a
}

func (a *eoAdmin) present(t *testing.T, leg uint32, w canonicalResultWitness, provided uint64) (AdminEffectProgress, error) {
	t.Helper()
	a.w.meta.block.hash, a.w.meta.block.header = a.shard.f.bHash, a.shard.f.w.Consumer
	return a.w.effects.Acknowledge(a.id, leg, sp223Evidence(t, w), provided)
}

func (a *eoAdmin) acknowledged(t *testing.T) []byte {
	t.Helper()
	open, err := a.w.effects.Read(a.id)
	require.NoError(t, err)
	return open.Acknowledged
}

func TestQualExactlyOnceAdminAcknowledgementDuplicateWritesNothing(t *testing.T) {
	a := eoAdminNew(t)
	progress, err := a.w.acknowledge(a.shard, a.id, 2)
	require.NoError(t, err)
	require.Equal(t, AdminEffectProgress{Applied: true, Remaining: 5}, progress)
	_, err = a.w.meta.store.Commit()
	require.NoError(t, err)
	eoUnchanged(t, a.w.meta.store, "the same evidence again", func() error {
		progress, err = a.w.acknowledge(a.shard, a.id, 2)
		return err
	})
	require.Equal(t, AdminEffectProgress{Remaining: 35}, progress, "authenticated, then nothing charged")
	require.Equal(t, []byte{4}, a.acknowledged(t))
	require.Equal(t, byte(4), a.w.fundingState(a.id).Outcomes[0])
}

func TestQualExactlyOnceAdminAcknowledgementUnboundFieldsNeverApplyAgain(t *testing.T) {
	a := eoAdminNew(t)
	_, err := a.w.acknowledge(a.shard, a.id, 2)
	require.NoError(t, err)
	_, err = a.w.meta.store.Commit()
	require.NoError(t, err)
	good := a.shard.witness(a.w.appliedKey(a.id, 2))

	for label, w := range eoSameIdentity(good) {
		eoUnchanged(t, a.w.meta.store, label, func() error { _, e := a.present(t, 2, w, 35); return e })
	}
	for label, w := range eoWitnessVariants(t, good) {
		eoRefused(t, a.w.meta.store, label, func() error { _, e := a.present(t, 2, w, 35); return e })
	}
	// The presenter's selection: another leg, another effect.
	for _, leg := range []uint32{0, 1, 3} {
		eoRefused(t, a.w.meta.store, "presented for another leg", func() error { _, e := a.present(t, leg, good, 35); return e })
	}
	eoRefused(t, a.w.meta.store, "presented for another effect", func() error {
		a.w.meta.block.hash, a.w.meta.block.header = a.shard.f.bHash, a.shard.f.w.Consumer
		_, e := a.w.effects.Acknowledge(a.w.hash("another effect"), 2, sp223Evidence(t, good), 35)
		return e
	})
	// The gas the presenter provides is content: other amounts are the same
	// duplicate and change nothing.
	for _, provided := range []uint64{0, 1, 1 << 40} {
		eoUnchanged(t, a.w.meta.store, "another provided gas", func() error { _, e := a.present(t, 2, good, provided); return e })
	}
	// The same applied item, final in a later executed header of the shard:
	// the same leg of the same effect, a duplicate.
	a.shard.settle()
	eoUnchanged(t, a.w.meta.store, "the same item in a later executed header", func() error {
		_, e := a.w.acknowledge(a.shard, a.id, 2)
		return e
	})
	require.Equal(t, []byte{4}, a.acknowledged(t))
	require.Equal(t, byte(4), a.w.fundingState(a.id).Outcomes[0])
}

func TestQualExactlyOnceAdminAcknowledgementAfterRestart(t *testing.T) {
	a := eoAdminNew(t)
	_, err := a.w.acknowledge(a.shard, a.id, 2)
	require.NoError(t, err)
	a.w.restart()
	eoUnchanged(t, a.w.meta.store, "the same evidence after restart", func() error {
		_, e := a.w.acknowledge(a.shard, a.id, 2)
		return e
	})
	a.shard.restart()
	a.shard.settle()
	eoUnchanged(t, a.w.meta.store, "after both restarts, from a later header", func() error {
		_, e := a.w.acknowledge(a.shard, a.id, 2)
		return e
	})
	require.Equal(t, []byte{4}, a.acknowledged(t))
	require.Equal(t, byte(4), a.w.fundingState(a.id).Outcomes[0])
}

func TestQualExactlyOnceAdminAcknowledgementAfterRollback(t *testing.T) {
	a := eoAdminNew(t)
	root, snapshot := eoState(t, a.w.meta.store)
	_, err := a.w.acknowledge(a.shard, a.id, 2)
	require.NoError(t, err)
	require.NoError(t, a.w.meta.store.RevertToSnapshot(snapshot))
	after, _ := eoState(t, a.w.meta.store)
	require.Equal(t, root, after)
	require.Equal(t, []byte{0}, a.acknowledged(t))
	require.False(t, a.w.fundingState(a.id).HasOutcome(2))

	progress, err := a.w.acknowledge(a.shard, a.id, 2)
	require.NoError(t, err)
	require.Equal(t, AdminEffectProgress{Applied: true, Remaining: 5}, progress, "exactly one later consumption")
	eoUnchanged(t, a.w.meta.store, "again after the later consumption", func() error {
		progress, err = a.w.acknowledge(a.shard, a.id, 2)
		return err
	})
	require.False(t, progress.Applied)
	require.Equal(t, []byte{4}, a.acknowledged(t))
}

func TestQualExactlyOnceAdminAcknowledgementTwiceInOneBlock(t *testing.T) {
	a := eoAdminNew(t)
	first, err := a.w.acknowledge(a.shard, a.id, 2)
	require.NoError(t, err)
	var second AdminEffectProgress
	eoUnchanged(t, a.w.meta.store, "the second in the same block", func() error {
		second, err = a.w.acknowledge(a.shard, a.id, 2)
		return err
	})
	require.True(t, first.Applied)
	require.False(t, second.Applied)
	_, err = a.w.meta.store.Commit()
	require.NoError(t, err)
	require.Equal(t, []byte{4}, a.acknowledged(t))
	require.Equal(t, byte(4), a.w.fundingState(a.id).Outcomes[0])
}

// After the complete set closed the effect, a late acknowledgement of any
// leg is refused and writes nothing; the retained funding record refuses a
// second opening of the same effect.
func TestQualExactlyOnceAdminAcknowledgementAfterClosure(t *testing.T) {
	a := eoAdminNew(t)
	for shard := uint32(0); shard < 2; shard++ {
		_, err := a.w.shards[shard].deliver(a.transfers[shard])
		require.NoError(t, err)
		a.w.shards[shard].settle()
	}
	for shard := uint32(0); shard < 3; shard++ {
		_, err := a.w.acknowledge(a.w.shards[shard], a.id, shard)
		require.NoError(t, err)
	}
	open, err := a.w.effects.Read(a.id)
	require.NoError(t, err)
	require.Nil(t, open)
	a.w.restart()
	for shard := uint32(0); shard < 3; shard++ {
		eoRefused(t, a.w.meta.store, "late acknowledgement", func() error {
			_, e := a.w.acknowledge(a.w.shards[shard], a.id, shard)
			require.ErrorIs(t, e, ErrAdminEffectNotOpen)
			return e
		})
	}
	eoRefused(t, a.w.meta.store, "the same effect opened again", func() error {
		_, _, e := a.w.effects.Open(&vmcommon.VMOutput{}, a.w.limited(), 1000)
		return e
	})
}

// eoLeg is the call the shard's result processor makes of leg 2, with the
// result hash and gas the call carries.
func (a *eoAdmin) leg(t *testing.T, hash string, gas uint64) *vmcommon.ContractCallInput {
	t.Helper()
	input := sp232Input(t, registryDeltaSystemAddress(2), a.transfers[2], hash)
	input.GasProvided = gas
	return input
}

func (a *eoAdmin) tokenItem(t *testing.T) []byte {
	t.Helper()
	return a.shard.value(core.SystemAccountAddress, append([]byte(adminTokenKeyPrefix), sp232Token...))
}

func TestQualExactlyOnceAdminDestinationDuplicateWritesNothing(t *testing.T) {
	a := eoAdminNew(t) // leg 2 applied and committed
	applied := a.shard.value(core.SystemAccountAddress, a.w.appliedKey(a.id, 2))
	require.NotEmpty(t, applied)
	var output *vmcommon.VMOutput
	eoUnchanged(t, a.shard.store, "the same leg again", func() error {
		var err error
		output, err = a.shard.deliver(a.transfers[2])
		return err
	})
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	require.Equal(t, sp232TokenItem(true), a.tokenItem(t))
	require.Equal(t, applied, a.shard.value(core.SystemAccountAddress, a.w.appliedKey(a.id, 2)))
}

func TestQualExactlyOnceAdminDestinationUnboundFieldsNeverApplyAgain(t *testing.T) {
	a := eoAdminNew(t)
	gas := a.transfers[2].GasLimit
	// The call's own fields are not the leg's identity: the same leg.
	for label, input := range map[string]*vmcommon.ContractCallInput{
		"another result hash": a.leg(t, "another result hash", gas),
		"more gas":            a.leg(t, "leg result hash", gas+1000),
	} {
		eoUnchanged(t, a.shard.store, label, func() error { _, e := a.shard.call(input); return e })
	}
	// The envelope's identity fields altered: no applied record of that leg,
	// and its predecessor is no longer the shard's state, or it does not
	// authenticate at all. Refused, nothing written.
	for label, change := range map[string]func(*adminEffectEnvelope){
		"another effect ID":    func(e *adminEffectEnvelope) { e.effectID = a.w.hash("another effect") },
		"another leg ID":       func(e *adminEffectEnvelope) { e.legID = a.w.hash("another leg") },
		"another target shard": func(e *adminEffectEnvelope) { e.targetShard = 1 },
		"another origin":       func(e *adminEffectEnvelope) { e.origin = a.w.hash("another origin") },
		"another epoch":        func(e *adminEffectEnvelope) { e.cebEpoch++ },
	} {
		e := a.w.envelope(a.transfers[2])
		change(&e)
		input := sp232Input(t, registryDeltaSystemAddress(2), sp232With(a.transfers[2], sp232Frame(sp232Domain, e)), "leg result hash")
		eoRefused(t, a.shard.store, label, func() error { _, err := a.shard.call(input); return err })
	}
	// A caller other than the metachain's ESDT system contract.
	input := a.leg(t, "leg result hash", gas)
	input.CallerAddr = bytes.Repeat([]byte{1}, 32)
	eoRefused(t, a.shard.store, "another caller", func() error { _, err := a.shard.call(input); return err })
	require.Equal(t, sp232TokenItem(true), a.tokenItem(t))
}

func TestQualExactlyOnceAdminDestinationAfterRestart(t *testing.T) {
	a := eoAdminNew(t)
	a.shard.restart()
	eoUnchanged(t, a.shard.store, "the same leg after restart", func() error { _, e := a.shard.deliver(a.transfers[2]); return e })
	require.Equal(t, sp232TokenItem(true), a.tokenItem(t))
}

func TestQualExactlyOnceAdminDestinationAfterRollback(t *testing.T) {
	w := sp232New(t)
	id, transfers := w.open(w.limited())
	shard := w.shards[2]
	root, snapshot := eoState(t, shard.store)
	_, err := shard.deliver(transfers[2])
	require.NoError(t, err)
	require.NoError(t, shard.store.RevertToSnapshot(snapshot))
	after, _ := eoState(t, shard.store)
	require.Equal(t, root, after)
	require.Empty(t, shard.value(core.SystemAccountAddress, w.appliedKey(id, 2)))
	// Exactly one later application.
	_, err = shard.deliver(transfers[2])
	require.NoError(t, err)
	eoUnchanged(t, shard.store, "again after the later application", func() error { _, e := shard.deliver(transfers[2]); return e })
	require.Equal(t, sp232TokenItem(true), shard.value(core.SystemAccountAddress, append([]byte(adminTokenKeyPrefix), sp232Token...)))
}

func TestQualExactlyOnceAdminDestinationTwiceInOneBlock(t *testing.T) {
	w := sp232New(t)
	_, transfers := w.open(w.limited())
	shard := w.shards[2]
	_, err := shard.deliver(transfers[2])
	require.NoError(t, err)
	eoUnchanged(t, shard.store, "the second in the same block", func() error { _, e := shard.deliver(transfers[2]); return e })
	shard.commit()
	require.Equal(t, sp232TokenItem(true), shard.value(core.SystemAccountAddress, append([]byte(adminTokenKeyPrefix), sp232Token...)))
}
