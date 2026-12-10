package drwa

import (
	"fmt"
	"math/rand"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// S13 lines 84-86: observe the existing lawful initialization component's
// final readback. This campaign is limited to inactive baseline observations;
// it performs no incident entry, restriction change, repair or release.
// The existing component fixture supplies all synthetic inception inputs.
func TestQualSP269NominalS13InitialHeadReads(t *testing.T) {
	for _, seed := range []int64{1, 17, 42, 101} {
		t.Run(fmt.Sprintf("seed-%d", seed), func(t *testing.T) {
			rng := rand.New(rand.NewSource(seed))
			evidence := &f1EmergencyEvidence{shards: map[uint32]*EmergencyHeadOwner{}}
			w := f1EmergencyNew(t, core.MetachainShardId, evidence, qualSP227Rosters(t))
			evidence.meta = w.o
			token := []byte("RWA-abcdef")
			subject := EmergencyHeadSubject{Token: token, Scope: EmergencyTokenScope, Subject: token}
			block := w.n.next(false)
			require.NoError(t, w.n.begin(block))
			require.NoError(t, w.stage(w.proposal(subject, EmergencyInitialize, 0)))
			w.finalize(block)
			root, err := w.n.store.RootHash()
			require.NoError(t, err)
			journal := w.n.store.JournalLen()
			for step := 1; step <= 12; step++ {
				// Alternate the two positive public projections of the same
				// already finalized head; neither is an execution authority.
				if rng.Intn(2) == 0 {
					head, err := w.o.CurrentHead(subject)
					require.NoError(t, err)
					require.NotNil(t, head)
					require.Equal(t, subject, head.EmergencyHeadSubject)
					require.Equal(t, "synthetic-profile", string(head.Profile))
					require.Equal(t, uint64(1), head.Version)
					require.Zero(t, head.Mask)
					require.False(t, head.Active)
				} else {
					head, err := w.o.CurrentTokenEmergencyHead(token)
					require.NoError(t, err)
					require.NotNil(t, head)
					require.Equal(t, token, head.Token)
					require.Equal(t, token, head.Subject)
					require.Equal(t, EmergencyTokenScope, head.Scope)
					require.False(t, head.Active)
					require.True(t, head.MaskEmpty)
				}
				after, err := w.n.store.RootHash()
				require.NoError(t, err)
				require.Equal(t, root, after)
				require.Equal(t, journal, w.n.store.JournalLen())
				t.Logf("S13 seed=%d observation=%d token=%s inactive=true", seed, step, token)
			}
		})
	}
}
