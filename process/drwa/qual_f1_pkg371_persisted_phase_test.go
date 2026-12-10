package drwa

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

// Inert persisted phase fixtures, not evidence of a real phase delivery,
// readiness, terminal attestation or admission. Check the exact local views
// across three independent stores, including the lagging shard, after the
// trie and local seal reader are reopened. This does not drive transitions.
func TestQualF1Pkg371PersistedBothSealPhaseViews(t *testing.T) {
	for _, row := range []struct {
		name, binding string
		epoch         uint64
		phases        [3]string
		closed        [3]bool
	}{
		{"setup delivery in progress", "CURRENT_CEB", 2,
			[3]string{"SETUP_SEALED", "SETUP", "SETUP_SEALED"}, [3]bool{true, false, true}},
		{"open delivery in progress", "CURRENT_CEB", 2,
			[3]string{"OPEN", "SETUP_SEALED", "OPEN"}, [3]bool{true, true, true}},
		{"terminal seal delivery in progress", "TERMINAL", 5,
			[3]string{"WIND_DOWN_SEALED", "WIND_DOWN", "WIND_DOWN_SEALED"}, [3]bool{true, false, true}},
		{"terminal completion view", "TERMINAL", 5,
			[3]string{"RETIRED", "WIND_DOWN_SEALED", "WIND_DOWN_SEALED"}, [3]bool{true, true, true}},
	} {
		t.Run(row.name, func(t *testing.T) {
			var shards [3]*sp232Shard
			var owners [3]*LifecycleSeal
			var roots [3][]byte
			for id, phase := range row.phases {
				s := sp232ShardNew(t, uint32(id))
				shards[id] = s
				owners[id] = sp237Install(t, s)
				sp237Put(t, s, sp232Token, row.epoch, phase)
				roots[id] = s.root()
			}
			for id, s := range shards {
				t.Run(fmt.Sprint(id), func(t *testing.T) {
					s.restart()
					// A fresh reader of the reopened store rather than a
					// retained in-memory phase view.
					owner, err := NewLifecycleSeal(owners[id].args)
					require.NoError(t, err)
					readiness := &sp237Readiness{} // retained test-only dependency
					require.NoError(t, owner.SetSetupReadiness(readiness))
					require.Equal(t, roots[id], s.root())
					journal := s.store.JournalLen()
					epoch, phase, held, err := owner.Phase([]byte(sp232Token))
					require.NoError(t, err)
					require.True(t, held)
					require.Equal(t, row.epoch, epoch)
					require.Equal(t, row.phases[id], phase)
					require.Equal(t, sp237Record(sp232Token, row.epoch, row.phases[id]), s.sp237Held(sp232Token))
					// Only check the known refusal from closed phases; an
					// unsealed phase is not permission for any operation.
					if row.closed[id] {
						require.ErrorIs(t, owner.VerifyAdminEffect(AdminEffect{
							TokenID: []byte(sp232Token), Binding: row.binding, Epoch: row.epoch,
						}), ErrLifecycleSeal)
						require.Empty(t, readiness.asked)
					}
					require.Equal(t, roots[id], s.root())
					require.Equal(t, journal, s.store.JournalLen())
				})
			}
			for id, s := range shards {
				require.Equal(t, roots[id], s.root(), "reading another shard cannot alter this store")
			}
		})
	}
}
