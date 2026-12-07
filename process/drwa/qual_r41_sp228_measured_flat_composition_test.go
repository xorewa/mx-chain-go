package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/batch"

	"github.com/stretchr/testify/require"
)

// Measure the two-live-entry construction for independent synthetic classes.
// This is the adopted flat shape, not an authorization for nested recovery.
func TestQualR41SP228MeasuredIndependentComposition(t *testing.T) {
	w := sp228WorldNew(t, 4, 2, 2)
	ordinary := make([][]byte, 0, 2)
	for i := 0; i < 2; i++ {
		id, err := w.ordinaryProposal(sp228Token)
		require.NoError(t, err)
		ordinary = append(ordinary, id)
	}
	meter, off := sp238Metered(w.store)
	var ids [][]byte
	for _, role := range []string{scopedCDA, scopedFCA} {
		work := meter.measure(t, func() error {
			id, err := w.recover(sp228Token, false, role)
			if err == nil {
				ids = append(ids, id)
			}
			return err
		})
		t.Logf("independent admission %s work=%+v", role, work)
	}
	off()
	w.expect(sp228Token, ordinary, ids)
	retained := 0
	var widest uint64
	for _, id := range ids {
		record, key, raw, err := w.g.load(id)
		require.NoError(t, err)
		retained += len(key) + len(raw)
		framed, err := batch.New(record.envelope, record.digest, []byte("IN_PROGRESS"), []byte{1},
			make([]byte, 8), make([]byte, 8), nil).Marshal()
		require.NoError(t, err)
		widest = max(widest, uint64(len(key)+len(framed)))
	}
	aggregateKey := append([]byte(governedActionPrefix+"active@"), qualRecordFrame([]byte("n"), []byte(sp228Token))...)
	aggregate := qualRegistryValue(t, w.store, string(aggregateKey))
	require.Equal(t, qualSP228EncodedLength(t, 2, 2, 32), uint64(len(aggregate)))
	t.Logf("two protected records raw bytes=%d aggregate bytes=%d", retained, len(aggregate))
	// Budget a two-node resource shape with the actual flat fixture's widest
	// entry as its unit. No hypothetical dependency fields or authority are
	// represented: this is a baseline for measuring a future approved schema.
	plan, fits := measureRecoveryNestingCapacity(2, 2, 1, 1, 1, widest, 2*widest, 32, uint64(len(aggregate)))
	require.True(t, fits)
	require.Equal(t, uint64(2), plan.protectedEntries)
	require.Equal(t, 2*widest, plan.protectedRecordBytes)
	require.Equal(t, uint64(len(aggregate)), plan.aggregate.totalBytes)
	t.Logf("two-node resource baseline unit=%d reserved records=%d aggregate=%d (excludes dependency encoding)",
		widest, plan.protectedRecordBytes, plan.aggregate.totalBytes)
	_, _, err := w.boundary.Commit()
	require.NoError(t, err)
	w.store = qualSP224Reopen(t, w.store)
	w.open()
	w.expect(sp228Token, ordinary, ids)
}

// Measure the existing lawful expiry-based sequential alternative when the
// next independent recovery concerns the previous proposal's proposer.
// No active entry is removed by the new recovery; the original unstarted
// entry expires through its existing class cleanup producer.
func TestQualR41SP228MeasuredSequentialProposerRecovery(t *testing.T) {
	w := sp228WorldNew(t, 3, 2, 1)
	first, err := w.recover(sp228Token, false, scopedCDA)
	require.NoError(t, err)
	w.expect(sp228Token, nil, [][]byte{first})
	w.at(w.now + 20)
	meter, off := sp238Metered(w.store)
	cleanup := meter.measure(t, func() error { return w.expire(first) })
	w.expect(sp228Token, nil, nil)
	var next []byte
	work := meter.measure(t, func() error {
		var err error
		next, err = w.recover(sp228Token, false, scopedPR)
		return err
	})
	off()
	w.expect(sp228Token, nil, [][]byte{next})
	record, key, raw, err := w.g.load(first)
	require.NoError(t, err)
	require.Equal(t, "EXPIRED", record.status)
	t.Logf("sequential cleanup=%+v admission=%+v retained prior terminal bytes=%d", cleanup, work, len(key)+len(raw))
}
