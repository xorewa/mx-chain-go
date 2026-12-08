package d16qualification

import (
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/stretchr/testify/require"
)

// Detached report metadata only. Inputs are deliberately incomplete; the
// report must not claim that any whole-class count has been acquired.
func TestR41OrdinaryIncompleteOwnerClassReports(t *testing.T) {
	at := time.UnixMilli(1720000000000)
	b := fixtureBinding(t, "observer3")
	o := OriginalStore(b, at, 0)
	a := PreGenesis(b, at.Add(time.Second), common.EmptyTrieHash, 0)
	var manifest packageManifest
	manifest.Roles = append(manifest.Roles, struct {
		ID string `json:"id"`
	}{ID: b.Role})
	pairs := map[string]freshOwnerRolePair{b.Role: {original: &o, account: &a}}

	for _, tc := range []struct {
		class  string
		scopes func(uint32) []ClassScopeCount
		owner  string
		shard  uint32
	}{
		{"pending_work", pendingWorkScopes, "governedActionRecords", core.MetachainShardId},
		{"replay", replayScopes, "governedActionRecords", core.MetachainShardId},
		{"pending_work", pendingWorkScopes, "sourceReceiptRecords", 1},
		{"replay", replayScopes, "sourceGrantRecords", 1},
	} {
		t.Run(tc.class+"/"+tc.owner, func(t *testing.T) {
			scopes := tc.scopes(tc.shard)
			var seen bool
			for _, scope := range scopes {
				require.Equal(t, tc.class, scope.ClassID)
				require.Equal(t, tc.shard, scope.ShardID)
				if scope.Owner == tc.owner {
					seen = true
				}
			}
			require.True(t, seen, "expected owner scope declared")
			// Only a single source role was received, so even a complete
			// local list must not become a four-shard count.
			for _, records := range [][]ClassScopeCount{
				nil, scopes[:len(scopes)-1], scopes,
			} {
				a.ClassScopes = records
				result := freshEmptyOwnerClass(manifest, pairs, tc.class, tc.scopes)
				require.Equal(t, "unavailable", result.Availability)
				require.Nil(t, result.Count)
				require.Nil(t, result.Present)
				require.Equal(t, "complete_fresh_"+tc.class+"_owner_join_unavailable", result.Reason)
			}
		})
	}
}
