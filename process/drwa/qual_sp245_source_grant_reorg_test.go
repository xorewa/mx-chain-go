package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/stretchr/testify/require"
)

// SP2-45 (F06/A01) qualification cases of the existing source-grant component
// that the earlier qualifiers do not exercise. The host stays the synthetic
// development contract of qual_drwa_source_grant_records_test.go: canonical
// projection, non-consumption proof, funding and ACK are NOT native here, and
// no production path constructs sourceGrantRecords (its owning producers are
// named in evidence/sp2_45_lanet_20261129/NOTES.md).

// A block that carried a consumption or an unused closure is reorganized away:
// the record leaves with that block, the grant is OPEN again in the surviving
// fork, and F06's boundary applies afresh there.
func TestQualSP245SourceGrantRecordLeavesWithReorganizedBlock(t *testing.T) {
	for _, name := range []string{"consumption", "stale_closure", "expired_closure"} {
		t.Run(name, func(t *testing.T) {
			f := qualSourceGrantNew(t)
			f.install(t)
			before, _, err := f.owner.Commit()
			require.NoError(t, err)
			f.reopen(t, f.store) // the next block

			switch name {
			case "consumption":
				require.NoError(t, f.consume())
				f.assertState(t, "CONSUMED", "", f.host.effect)
				qualAssertContainmentBalance(t, f.store, 97)
			case "stale_closure":
				require.NoError(t, f.close("STALE_BINDING"))
				f.assertState(t, "CLOSED_UNUSED", "STALE_BINDING", nil)
			case "expired_closure":
				f.context = qualGovernedContext(t, f.clock, 1, 112)
				require.NoError(t, f.close("EXPIRED"))
				f.assertState(t, "CLOSED_UNUSED", "EXPIRED", nil)
			}
			after, _, err := f.owner.Commit()
			require.NoError(t, err)
			require.NotEqual(t, before[0], after[0])

			// Reorganization: the surviving fork is the block before the transition.
			require.NoError(t, f.store.RecreateTrie(holders.NewDefaultRootHashesHolder(before[0])))
			f.reopen(t, f.store)
			f.assertState(t, "OPEN", "", nil)
			qualAssertContainmentBalance(t, f.store, 100)

			// In the surviving fork the grant is still single-use and time-bounded.
			effects := f.host.effectCalls
			f.context = qualGovernedContext(t, f.clock, 1, 113)
			require.ErrorIs(t, f.consume(), errSourceGrant, "t >= E admits no debit in the surviving fork")
			f.assertState(t, "OPEN", "", nil)
			require.Equal(t, effects, f.host.effectCalls)

			f.context = qualGovernedContext(t, f.clock, 1, 111)
			require.NoError(t, f.consume())
			f.assertState(t, "CONSUMED", "", f.host.effect)
			require.Equal(t, effects+1, f.host.effectCalls)
			require.ErrorIs(t, f.close("STALE_BINDING"), errSourceGrant)
		})
	}
}

// A consumed action keeps its truthful outcome after restart and after its
// window ended: a redrive at t >= E executes no second effect, is not
// reclassified as unused, and acknowledges the retained consumption.
func TestQualSP245ConsumedGrantRedriveAfterRestartPastExpiry(t *testing.T) {
	f := qualSourceGrantNew(t)
	f.install(t)
	require.NoError(t, f.consume())
	roots, _, err := f.owner.Commit()
	require.NoError(t, err)

	require.NoError(t, f.store.RecreateTrie(holders.NewDefaultRootHashesHolder(roots[0])))
	f.reopen(t, f.store)
	acks := f.host.ackCalls
	for _, time := range []uint64{112, 113, 10000} {
		f.context = qualGovernedContext(t, f.clock, 1, time)
		require.NoError(t, f.consume(), "redrive of the retained consumption at %d", time)
		require.ErrorIs(t, f.close("EXPIRED"), errSourceGrant, "a debited action is never reclassified as unused at %d", time)
	}
	f.assertState(t, "CONSUMED", "", f.host.effect)
	require.Equal(t, 1, f.host.effectCalls)
	require.Equal(t, acks+3, f.host.ackCalls)
	qualAssertContainmentBalance(t, f.store, 97)
}

// A time context replaced by another block's context is refused and leaves no
// state: the earlier block's capability is not reused for a later decision.
func TestQualSP245SourceGrantContextReplacedByAnotherBlock(t *testing.T) {
	for _, name := range []string{"consume", "expired_closure", "stale_closure"} {
		t.Run(name, func(t *testing.T) {
			f := qualSourceGrantNew(t)
			f.install(t)
			stale := qualGovernedContext(t, f.clock, 1, 111)
			if name == "expired_closure" {
				stale = qualGovernedContext(t, f.clock, 1, 112)
			}
			// Another block begins on the same owner before the operation runs.
			_ = qualGovernedContext(t, f.clock, 1, 111)
			journal := f.store.JournalLen()

			switch name {
			case "consume":
				require.Error(t, f.records.consume(stale, f.p, []byte("synthetic-canonical-proof")))
			case "expired_closure":
				require.Error(t, f.records.closeUnused(stale, f.p, "EXPIRED", []byte("synthetic-canonical-proof")))
			case "stale_closure":
				require.Error(t, f.records.closeUnused(stale, f.p, "STALE_BINDING", []byte("synthetic-canonical-proof")))
			}
			f.assertState(t, "OPEN", "", nil)
			require.Equal(t, journal, f.store.JournalLen())
			require.Zero(t, f.host.effectCalls)
			qualAssertContainmentBalance(t, f.store, 100)
		})
	}
}

// Missing canonical non-consumption evidence keeps the grant truthfully OPEN
// however much time has passed: no elapsed-time closure, no refund, no effect.
func TestQualSP245UnusedClosureNeedsEvidenceAtAnyAge(t *testing.T) {
	f := qualSourceGrantNew(t)
	f.install(t)
	f.host.faults["unused"] = errSourceGrant
	for _, time := range []uint64{112, 113, 1 << 40} {
		f.context = qualGovernedContext(t, f.clock, 1, time)
		require.ErrorIs(t, f.close("EXPIRED"), errSourceGrant)
		f.assertState(t, "OPEN", "", nil)
	}
	require.Zero(t, f.host.effectCalls)
	require.Zero(t, f.host.ackCalls)
	qualAssertContainmentBalance(t, f.store, 100)
}
