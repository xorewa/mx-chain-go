package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Compare the former per-shard native invocation with the owning verifier on
// the same already credited, terminal three-shard phase in the existing
// lifecycle fixture. No state, authority, evidence or price is introduced.
func f5MeasureNativeAllShardAdminState(t *testing.T, world *sp238SOps) {
	t.Helper()
	origin := world.m.origin
	admin, ok := world.ops.admin.(*SetupAdminState)
	require.True(t, ok)
	require.Same(t, origin, admin.args.Evidence)
	token, hash := world.i.token, world.m.ceb.hash
	root, journal := qualSP224State(t, world.accounts)
	meter := &sp238Meter{AccountsAdapter: world.accounts}
	gate := origin.args.Seal.args.Dependencies
	// Measure the protected state read owners; the native ESDT admin
	// reader separately executes unchanged in both calls.
	owners := []*protectedState{admin.codec.state, origin.codec.state,
		origin.args.Funding.codec.state, gate.codec.state, gate.current.codec.state, world.effects.codec.state}
	seen := make(map[*protectedState]bool)
	for _, owner := range owners {
		if seen[owner] {
			continue
		}
		seen[owner] = true
		require.Same(t, world.accounts, owner.accounts)
		owner.accounts = meter
	}
	defer func() {
		for owner := range seen {
			owner.accounts = world.accounts
		}
	}()
	baseline := meter.measure(t, func() error {
		expected, err := admin.verifyMetaSetupAdminState(token, 1, hash)
		if err != nil {
			return err
		}
		for shard := uint32(0); shard < admin.args.Shards; shard++ {
			if err = origin.VerifyShardAdminState(token, 1, hash, shard, expected); err != nil {
				return err
			}
		}
		return nil
	})
	actual := meter.measure(t, func() error { return admin.VerifySetupAdminState(token, 1, hash) })
	t.Logf("native all-shard admin protected state: former=%+v current=%+v", baseline, actual)
	require.Less(t, actual.Reads, baseline.Reads)
	require.Less(t, actual.ReadBytes, baseline.ReadBytes)
	require.Less(t, actual.Loads, baseline.Loads)
	require.Zero(t, baseline.Writes+baseline.Saves+actual.Writes+actual.Saves)
	after, afterJournal := qualSP224State(t, world.accounts)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}
