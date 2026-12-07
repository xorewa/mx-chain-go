package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/stretchr/testify/require"
)

// Exactly-once consumption of a shard's acknowledgement through the
// metachain's one presenter of phase acknowledgements (PhaseAcknowledgements,
// the DRWAAcknowledgePhase driver's consumer), for the bootstrap readiness
// family, whose credit also binds the shard's authenticated commitment to its
// local state. The recorded identity is the phase record and the shard's slot,
// both node-held; the credited entry binds the executed header the reader
// authenticated.

func eoSP238Witness(t *testing.T, a *sp238ShardAck, key []byte) canonicalResultWitness {
	t.Helper()
	w := cloneCanonicalResultWitness(a.f.w)
	var err error
	w.Account, err = a.f.reader.accounts.BuildNativeWitness(a.f.s, a.f.hash(a.f.w.Account.Header), a.shard,
		core.SystemAccountAddress, key, a.f.w.Account, 1<<20)
	require.NoError(t, err)
	return w
}

// presentAs presents the evidence w of a's acknowledgement, claimed as shard
// from origin.
func eoPresentAs(p *sp238Presented, a *sp238ShardAck, shard uint32, origin []byte, w canonicalResultWitness, extra [][]byte) error {
	p.meta.block.hash, p.meta.block.header = a.f.bHash, a.f.w.Consumer
	return p.presenter.Acknowledge(ConvergenceFamilyBootstrap, bootstrapReadinessPhase, p.b.call.token, shard, origin,
		sp223Evidence(p.t, w), extra)
}

func eoSP238Entry(p *sp238Presented, index int) []byte {
	p.t.Helper()
	_, progress, err := p.records.observe(p.tr)
	require.NoError(p.t, err)
	return progress.acks[index]
}

func TestQualExactlyOnceBootstrapPresenterDuplicateWritesNothing(t *testing.T) {
	p := sp238PresentedNew(t)
	a := p.shard(1, 41, nil)
	require.NoError(t, p.present(a, p.extra(a)))
	_, err := p.meta.store.Commit()
	require.NoError(t, err)
	entry := eoSP238Entry(p, 1)
	eoUnchanged(t, p.meta.store, "the same acknowledgement again", func() error { return p.present(a, p.extra(a)) })
	require.Equal(t, 1, p.credited())
	require.Equal(t, entry, eoSP238Entry(p, 1))
}

func TestQualExactlyOnceBootstrapPresenterUnboundFieldsNeverCreditAgain(t *testing.T) {
	p := sp238PresentedNew(t)
	a := p.shard(1, 41, nil)
	extra := p.extra(a)
	require.NoError(t, p.present(a, extra))
	_, err := p.meta.store.Commit()
	require.NoError(t, err)
	entry := eoSP238Entry(p, 1)
	good := eoSP238Witness(t, a, p.ackKey())

	for label, w := range eoSameIdentity(good) {
		eoUnchanged(t, p.meta.store, label, func() error { return eoPresentAs(p, a, 1, a.origin, w, extra) })
	}
	for label, w := range eoWitnessVariants(t, good) {
		eoRefused(t, p.meta.store, label, func() error { return eoPresentAs(p, a, 1, a.origin, w, extra) })
		eoRefused(t, p.meta.store, label+", origin of its own bytes", func() error {
			return eoPresentAs(p, a, 1, p.meta.hasher.Compute(string(w.Account.ExecutedHeader)), w, extra)
		})
	}
	for _, shard := range []uint32{0, 2} {
		eoRefused(t, p.meta.store, "claimed as another shard", func() error { return eoPresentAs(p, a, shard, a.origin, good, extra) })
	}
	eoRefused(t, p.meta.store, "another claimed executed header", func() error {
		return eoPresentAs(p, a, 1, p.meta.hasher.Compute("another header"), good, extra)
	})
	// The second item's evidence re-encoded is the same authenticated item.
	second := eoSP238Witness(t, a, p.stateKey())
	reordered := append([][]byte{sp223Evidence(t, eoReordered(second))}, extra[1:]...)
	eoUnchanged(t, p.meta.store, "the second item's evidence reordered", func() error {
		return eoPresentAs(p, a, 1, a.origin, good, reordered)
	})
	// The same items, final in a later executed header of the same shard.
	later := p.shard(1, 43, nil)
	eoRefused(t, p.meta.store, "the same items in a later executed header", func() error { return p.present(later, p.extra(later)) })
	require.Equal(t, 1, p.credited())
	require.Equal(t, entry, eoSP238Entry(p, 1))
}

func TestQualExactlyOnceBootstrapPresenterAfterRestart(t *testing.T) {
	p := sp238PresentedNew(t)
	a := p.shard(1, 41, nil)
	require.NoError(t, p.present(a, p.extra(a)))
	entry := eoSP238Entry(p, 1)
	root, err := p.meta.store.Commit()
	require.NoError(t, err)
	require.NoError(t, p.meta.store.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
	// A fresh presenter and phase records over the reopened store.
	p.presenter, err = NewPhaseAcknowledgements(p.presenter.args)
	require.NoError(t, err)
	origin, err := NewBootstrapStateOrigin(ArgsBootstrapStateOrigin{Phase: p.phase, Funding: eoSP238Funding(t, p),
		Members: p.members, Readiness: p.readiness})
	require.NoError(t, err)
	require.NoError(t, p.presenter.SetPhase(ConvergenceFamilyBootstrap, bootstrapReadinessPhase, p.phase, origin))
	boundary, err := NewRollbackContainment(p.meta.store)
	require.NoError(t, err)
	p.records, err = newConvergenceRecords(p.meta.store, boundary, &marshal.GogoProtoMarshalizer{}, p.meta.hasher, 4096, 3, p.records.host)
	require.NoError(t, err)

	eoUnchanged(t, p.meta.store, "the same acknowledgement after restart", func() error { return p.present(a, p.extra(a)) })
	later := p.shard(1, 43, nil)
	eoRefused(t, p.meta.store, "a later header after restart", func() error { return p.present(later, p.extra(later)) })
	require.Equal(t, 1, p.credited())
	require.Equal(t, entry, eoSP238Entry(p, 1))
}

func eoSP238Funding(t *testing.T, p *sp238Presented) *CarrierFunding {
	t.Helper()
	prices, err := NewGasScheduleCarrierPricing(&sp279Notifier{schedule: sp279Schedule(map[string]CarrierPrice{BootstrapStateCarrierClass: sp238BootstrapPrice})})
	require.NoError(t, err)
	funding, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: p.meta.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: p.meta.hasher,
		Block: p.meta.block, Prices: prices, Limits: p.meta.limits, RecordBytes: 4096})
	require.NoError(t, err)
	return funding
}

func TestQualExactlyOnceBootstrapPresenterAfterRollback(t *testing.T) {
	p := sp238PresentedNew(t)
	first, later := p.shard(1, 41, nil), p.shard(1, 43, nil)
	root, snapshot := eoState(t, p.meta.store)
	require.NoError(t, p.present(first, p.extra(first)))
	require.Equal(t, 1, p.credited())
	require.NoError(t, p.meta.store.RevertToSnapshot(snapshot))
	after, _ := eoState(t, p.meta.store)
	require.Equal(t, root, after)
	require.Zero(t, p.credited())
	require.NoError(t, p.present(later, p.extra(later)), "exactly one later consumption")
	entry := eoSP238Entry(p, 1)
	eoUnchanged(t, p.meta.store, "the later acknowledgement again", func() error { return p.present(later, p.extra(later)) })
	eoRefused(t, p.meta.store, "the first acknowledgement after the later credit", func() error {
		return p.present(first, p.extra(first))
	})
	require.Equal(t, 1, p.credited())
	require.Equal(t, entry, eoSP238Entry(p, 1))
}

func TestQualExactlyOnceBootstrapPresenterTwiceInOneBlock(t *testing.T) {
	p := sp238PresentedNew(t)
	first, later := p.shard(1, 41, nil), p.shard(1, 43, nil)
	require.NoError(t, p.present(first, p.extra(first)))
	eoUnchanged(t, p.meta.store, "the second in the same block", func() error { return p.present(first, p.extra(first)) })
	eoRefused(t, p.meta.store, "another header in the same block", func() error { return p.present(later, p.extra(later)) })
	_, err := p.meta.store.Commit()
	require.NoError(t, err)
	require.Equal(t, 1, p.credited())
}
