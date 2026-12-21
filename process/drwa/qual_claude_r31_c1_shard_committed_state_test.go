package drwa

import (
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// C1-083 / C1-082b, re-decided by R-8 M1 (DESIGN_REVIEW_R3 RQ-4, C-2, C-3):
// a shard holds only the metachain genesis state, so its INITIAL history
// check reads the minimum inventory and the absent runtime plane head at
// the metachain genesis root alone. That every LATER committed metachain
// state keeps them is a metachain property: the classified metachain store
// refuses every write to the head and to the minimum keys after genesis,
// and shards accept metachain headers only through consensus and the
// retained hash chain. This test pins both halves: the shard does not open
// a later metachain state, and the frozen metachain store cannot produce
// one with the head present or the minimum changed.
func TestQualClaudeR31C1CommittedMetaStateInitialPredicate(t *testing.T) {
	x := newQualR31C1Shard(t, nil)
	localRoot, err := x.local.RootHash()
	require.NoError(t, err)
	journal := x.local.JournalLen()
	require.NoError(t, x.verify(x.previous))
	// Control: an equivalent rebuilt chain over the same roots is accepted.
	require.NoError(t, x.verify(x.metaChain(t, x.chainID, x.legacyRoot, x.originRoot, nil)))

	head := []byte("qual-claude-r31-c1 synthetic runtime plane head bytes")
	editHead := func(a state.UserAccountHandler) {
		require.NoError(t, a.SaveKeyValue([]byte(networkPlaneHeadKey), head))
	}
	editCap := func(a state.UserAccountHandler) {
		value := make([]byte, 8)
		binary.BigEndian.PutUint64(value, qualDRWADevelopmentMinimumGenesis(t).maxEverTokens+1)
		require.NoError(t, a.SaveKeyValue([]byte(maxEverTokensKey), value))
	}
	// Built without the freeze, as no frozen metachain store could commit them.
	withHead := x.committedMetaRoot(t, x.originRoot, editHead)
	changedCap := x.committedMetaRoot(t, x.originRoot, editCap)
	for name, roots := range map[string][2][]byte{
		"runtime-head-present-in-executed-anchor-state": {x.legacyRoot, withHead},
		"runtime-head-present-in-earlier-legacy-state":  {withHead, x.originRoot},
		"minimum-inventory-changed-in-executed-state":   {x.legacyRoot, changedCap},
		"minimum-inventory-changed-in-earlier-state":    {changedCap, x.originRoot},
	} {
		t.Run(name, func(t *testing.T) {
			// The shard does not read a later metachain state.
			tip := x.metaChain(t, x.chainID, roots[0], roots[1], nil)
			require.NoError(t, x.verify(tip))
		})
	}

	// The metachain premise: under the installed freeze, the same writes
	// are refused before any journal entry, and the root does not move.
	require.NoError(t, x.meta.RecreateTrie(holders.NewDefaultRootHashesHolder(x.originRoot)))
	require.NoError(t, x.meta.EnforceDRWANetworkPlaneHead())
	for name, edit := range map[string]func(state.UserAccountHandler){"head": editHead, "minimum": editCap} {
		a, err := x.meta.LoadAccount(core.SystemAccountAddress)
		require.NoError(t, err)
		edit(a.(state.UserAccountHandler))
		require.ErrorIs(t, x.meta.SaveAccount(a), state.ErrDRWANetworkPlaneHead, name)
		require.Zero(t, x.meta.JournalLen(), name)
		root, err := x.meta.RootHash()
		require.NoError(t, err)
		require.Equal(t, x.originRoot, root, name)
	}
	require.NoError(t, x.verify(x.previous))
	x.requireUnchangedLocal(t, localRoot, journal)
}
