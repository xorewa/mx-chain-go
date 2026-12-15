package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// These two settled-leg cases keep the campaign's duplicate and exact
// envelope oracles at the actual metachain acknowledgement consumer.
func TestQualSP269AcknowledgementCampaign(t *testing.T) {
	t.Run("duplicate canonical acknowledgement is inert", func(t *testing.T) {
		w := sp232New(t)
		id, transfers := w.open(w.limited())
		_, err := w.shards[0].deliver(transfers[0])
		require.NoError(t, err)
		w.shards[0].settle()
		first, err := w.acknowledge(w.shards[0], id, 0)
		require.NoError(t, err)
		require.Equal(t, AdminEffectProgress{Applied: true, Remaining: 5}, first)
		open, err := w.effects.Read(id)
		require.NoError(t, err)
		require.True(t, open.HasAcknowledged(0))
		beforeRoot, beforeJournal := w.metaRoot(), w.meta.store.JournalLen()
		beforeFunding := w.fundingState(id)
		duplicate, err := w.acknowledge(w.shards[0], id, 0)
		require.NoError(t, err, "the same canonical ACK is idempotent")
		require.Equal(t, AdminEffectProgress{Remaining: 35}, duplicate, "duplicate ACK does no completion work")
		require.Equal(t, beforeRoot, w.metaRoot(), "duplicate ACK writes no state")
		require.Equal(t, beforeJournal, w.meta.store.JournalLen())
		require.Equal(t, beforeFunding, w.fundingState(id), "duplicate ACK charges no second outcome")
	})

	t.Run("settled item for forged envelope cannot acknowledge", func(t *testing.T) {
		w := sp232New(t)
		grant := w.grant(1, core.ESDTRoleLocalMint)
		grant.Origin = w.hash("SP269 protected origin")
		id, transfers := w.open(grant)
		forged := sp232Mutated(w, transfers[0], func(e *adminEffectEnvelope) {
			e.origin = w.hash("SP269 foreign origin")
		})
		_, err := w.shards[1].deliver(forged)
		require.NoError(t, err, "the destination applies the plausible envelope")
		w.shards[1].settle()
		beforeRoot, beforeJournal := w.metaRoot(), w.meta.store.JournalLen()
		beforeFunding := w.fundingState(id)
		progress, err := w.acknowledge(w.shards[1], id, 0)
		require.ErrorIs(t, err, ErrInvalidAdminEffect, "the ACK must name the exact emitted envelope")
		require.Equal(t, AdminEffectProgress{}, progress)
		require.Equal(t, beforeRoot, w.metaRoot(), "forged ACK writes no state")
		require.Equal(t, beforeJournal, w.meta.store.JournalLen())
		require.Equal(t, beforeFunding, w.fundingState(id), "forged ACK spends no completion funding")
		open, err := w.effects.Read(id)
		require.NoError(t, err)
		require.False(t, open.HasAcknowledged(0))
	})
}
