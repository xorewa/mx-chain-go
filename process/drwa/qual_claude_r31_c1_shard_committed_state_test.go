package drwa

import (
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// C1-083 / C1-082b (nativeInitialShardHistory.go:136-141): every
// authoritative committed metachain state, not only genesis, must carry the
// unchanged INITIAL minimum inventory and the absent runtime plane head.
func TestQualClaudeR31C1CommittedMetaStateInitialPredicate(t *testing.T) {
	x := newQualR31C1Shard(t, nil)
	localRoot, err := x.local.RootHash()
	require.NoError(t, err)
	journal := x.local.JournalLen()
	require.NoError(t, x.verify(x.previous))
	// Control: an equivalent rebuilt chain over the same roots is accepted.
	require.NoError(t, x.verify(x.metaChain(t, x.chainID, x.legacyRoot, x.originRoot, nil)))

	head := []byte("qual-claude-r31-c1 synthetic runtime plane head bytes")
	withHead := x.committedMetaRoot(t, x.originRoot, func(a state.UserAccountHandler) {
		require.NoError(t, a.SaveKeyValue([]byte(networkPlaneHeadKey), head))
	})
	changedCap := x.committedMetaRoot(t, x.originRoot, func(a state.UserAccountHandler) {
		value := make([]byte, 8)
		binary.BigEndian.PutUint64(value, qualDRWADevelopmentMinimumGenesis(t).maxEverTokens+1)
		require.NoError(t, a.SaveKeyValue([]byte(maxEverTokensKey), value))
	})
	for name, roots := range map[string][2][]byte{
		"runtime-head-present-in-executed-anchor-state": {x.legacyRoot, withHead},
		"runtime-head-present-in-earlier-legacy-state":  {withHead, x.originRoot},
		"minimum-inventory-changed-in-executed-state":   {x.legacyRoot, changedCap},
		"minimum-inventory-changed-in-earlier-state":    {changedCap, x.originRoot},
	} {
		t.Run(name, func(t *testing.T) {
			tip := x.metaChain(t, x.chainID, roots[0], roots[1], nil)
			require.ErrorIs(t, x.verify(tip), ErrFinalityImport)
		})
	}
	require.NoError(t, x.verify(x.previous))
	x.requireUnchangedLocal(t, localRoot, journal)
}
