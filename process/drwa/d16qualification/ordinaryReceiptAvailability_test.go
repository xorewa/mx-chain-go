package d16qualification

import (
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/stretchr/testify/require"
)

func TestQualD16OrdinaryReceiptAvailability(t *testing.T) {
	// The report collector may not yet have published an immutable package.
	// Its absence is an unavailable report, not a count of zero.
	ceb, err := FreshCEBFromOwners(nil, "", "", nil)
	require.Error(t, err)
	require.Empty(t, ceb)
	restrictions, err := FreshRestrictionsFromOwners(nil, "", "", nil)
	require.Error(t, err)
	require.Empty(t, restrictions)
	inventory, err := FreshInventoryFromOwners(nil, "", "", nil)
	require.Error(t, err)
	require.Empty(t, inventory)

	// A local collector can receive the account observation before the
	// original-store phase is available, or before its root is populated.
	binding := fixtureBinding(t, "observer1")
	at := time.UnixMilli(1720000000000)
	original := OriginalStore(binding, at, 0)
	account := PreGenesis(binding, at.Add(time.Second), nil, 0)
	pair := freshOwnerRolePair{original: &original, account: &account}
	require.False(t, freshOriginalRole(pair))
	_, available := freshRoleShard(pair)
	require.False(t, available)
	require.Nil(t, account.Classes.CEBs.Count)
	require.Equal(t, "unavailable", account.Classes.CEBs.Availability)

	// Some earlier reports may only contain a different public summary
	// section; without an account-root scope the shard remains unknown.
	report := PreGenesis(binding, at.Add(time.Second), common.EmptyTrieHash, 0)
	report.ClassScopes = []ClassScopeCount{{RootField: "retention_snapshot_sha256"}}
	pair.account = &report
	_, available = freshRoleShard(pair)
	require.False(t, available)
}

func TestQualD16OrdinaryReportDomainSelection(t *testing.T) {
	var coverage [4]bool
	// The report has a fixed four-domain layout, not every possible
	// shard index that a different deployment might use.
	require.False(t, markFreshShard(&coverage, 3))
	require.Equal(t, [4]bool{}, coverage)
	for _, domain := range []uint32{0, 1, 2, core.MetachainShardId} {
		require.True(t, markFreshShard(&coverage, domain))
	}
	require.Equal(t, [4]bool{true, true, true, true}, coverage)
}
