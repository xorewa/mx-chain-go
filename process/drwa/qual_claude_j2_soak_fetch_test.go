//go:build drwa_soak_qualification

package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The off-node soak form over fetched bytes gives the same result as the
// in-node read on the same committed state, and refuses the same tampering.
func TestQualClaudeJ2SoakFetchedQualifiedHolderFinalHead(t *testing.T) {
	c := newClaudeHolderWorld(t, 0, true)
	req, view, _, b, ctx := c.firstFinal(HolderEligibilityDecision)
	profileKey, err := c.codec.profileKey(req.Holder)
	require.NoError(t, err)
	c.clock.End(ctx)
	c.n.commit(b)
	final, err := c.n.store.RootHash()
	require.NoError(t, err)
	args := c.n.imp.args
	records := &pendingFinalRecords{codec: c.a.codec}
	fetched := map[string][]byte{}
	fetch := func(key []byte) ([]byte, error) { // as the final-state key read returns them
		value, e := records.read(key)
		fetched[string(key)] = value
		return value, e
	}
	for _, key := range [][]byte{view.Key, profileKey} {
		want, e := ReadQualifiedHolderFinalHead(c.n.store, final, args.Marshaller, args.Hasher, args.MaxRecordBytes, args.SelfShardID, key)
		require.NoError(t, e)
		got, e := VerifyFetchedQualifiedHolderFinalHead(fetch, args.Marshaller, args.Hasher, args.MaxRecordBytes, args.SelfShardID, key)
		require.NoError(t, e)
		require.Equal(t, want, got)
	}
	require.Equal(t, 5, len(fetched), "decision head, its record and association; profile head and link (the founding record and association are the decision's)")
	// A tampered fetched record is refused.
	bindingKey, err := c.codec.holderBindingKey(args.Hasher.Compute(string(fetched[string(mustFinalKey(t, c, view.Key))])))
	require.NoError(t, err)
	tampered := func(key []byte) ([]byte, error) {
		if string(key) == string(bindingKey) {
			v := append([]byte(nil), fetched[string(key)]...)
			v[len(v)-1] ^= 1
			return v, nil
		}
		return fetch(key)
	}
	_, err = VerifyFetchedQualifiedHolderFinalHead(tampered, args.Marshaller, args.Hasher, args.MaxRecordBytes, args.SelfShardID, view.Key)
	require.Error(t, err)
}

func mustFinalKey(t *testing.T, c *claudeHolderWorld, logical []byte) []byte {
	key, err := (&pendingFinalRecords{codec: c.a.codec}).key("final", logical)
	require.NoError(t, err)
	return key
}
