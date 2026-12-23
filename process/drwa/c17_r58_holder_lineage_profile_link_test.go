package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// C17 (R58 coverage): an unchanged retained profile head is accepted by the
// lineage reader only when its committed profile link still binds this
// shard's association. A link that names another shard, or one that no longer
// decodes, is the same refusal on every node and leaves state untouched.
func TestC17R58CurrentProfileLineageRefusesAChangedCommittedLink(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(t *testing.T, c *claudeHolderWorld, link []byte) []byte
	}{
		{name: "link for another shard", mutate: func(t *testing.T, c *claudeHolderWorld, raw []byte) []byte {
			link, err := c.codec.decodeHolderProfileLink(raw)
			require.NoError(t, err)
			link.shard++
			changed, err := c.codec.encodeHolderProfileLink(link)
			require.NoError(t, err)
			return changed
		}},
		{name: "link that no longer decodes", mutate: func(*testing.T, *claudeHolderWorld, []byte) []byte {
			return []byte("malformed profile link")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newClaudeHolderWorld(t, 0, true)
			_, _, key, promoting, ctx := c.firstFinal(HolderEligibilityDecision)
			c.clock.End(ctx)
			c.n.commit(promoting)
			c.header = c.n.next(false)
			ctx = c.open(c.header)
			raw, profile, err := c.n.imp.Final(key)
			require.NoError(t, err)
			source := &y09ProfileLineageSource{FinalityEvidenceSource: c.n.imp.args.Source}
			c.n.imp.args.Source = source
			defer func() { c.n.imp.args.Source = source.FinalityEvidenceSource }()
			// Control: the committed link is accepted as it stands.
			prior, err := c.n.imp.currentHolderLineage(ctx, key, raw, profile)
			require.NoError(t, err)
			require.Equal(t, raw, prior.encoded)
			c.clock.End(ctx)

			linkKey, err := c.codec.holderProfileBindingKey(profile)
			require.NoError(t, err)
			records := &pendingFinalRecords{codec: c.a.codec}
			link, err := records.read(linkKey)
			require.NoError(t, err)
			require.NotEmpty(t, link)
			qualRecordPut(t, c.n.store, linkKey, tc.mutate(t, c, link))
			_, err = c.n.store.Commit()
			require.NoError(t, err)
			c.header = c.n.next(false)
			ctx = c.open(c.header)
			defer c.clock.End(ctx)

			root, journal := qualSP224State(t, c.n.store)
			got, err := c.n.imp.currentHolderLineage(ctx, key, raw, profile)
			require.ErrorIs(t, err, ErrHolderDecisionAdmission)
			require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
			require.Empty(t, got.encoded)
			require.Zero(t, source.reads, "a profile never falls back to retained history")
			after, at := qualSP224State(t, c.n.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, at)
		})
	}
}
