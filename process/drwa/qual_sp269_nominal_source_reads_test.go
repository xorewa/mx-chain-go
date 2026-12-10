package drwa

import (
	"fmt"
	"math/rand"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// S11 model lines 53-60. Exercise the existing positive read-only source
// observation fixture over monotonically increasing read times. The fixture
// supplies an already-OPEN record; no value settlement or source consumption
// is attempted. A source observation is not a terminal receipt.
func TestQualSP269NominalS11OpenSourceReads(t *testing.T) {
	for _, seed := range []int64{1, 17, 42, 101} {
		t.Run(fmt.Sprintf("seed-%d", seed), func(t *testing.T) {
			rng := rand.New(rand.NewSource(seed))
			meta, host, id := sp253Executable(t, 1)
			require.NoError(t, meta.g.start(meta.x, id, []byte("synthetic-current-start")))
			source := sp253Source(t, 1, host.projection)
			reader, proof := sp253Witness(t, meta, source, 1)
			root, err := meta.s.RootHash()
			require.NoError(t, err)
			journal := meta.s.JournalLen()
			// Positive canonical observation context as in the retained
			// component case. Times are test values, not lifetime selections.
			time := uint64(200)
			for step := 1; step <= 12; step++ {
				meta.x = qualGovernedContext(t, meta.c, core.MetachainShardId, time)
				read, err := meta.g.observeAdministrativeTransferSource(meta.x, reader, id, proof)
				require.NoError(t, err, "seed=%d prefix=%d", seed, step)
				require.Equal(t, "OPEN", read.status)
				record, _, _, err := meta.g.load(id)
				require.NoError(t, err)
				require.Equal(t, "IN_PROGRESS", record.status)
				meta.count(t, 1)
				after, err := meta.s.RootHash()
				require.NoError(t, err)
				require.Equal(t, root, after)
				require.Equal(t, journal, meta.s.JournalLen())
				t.Logf("S11 seed=%d observation=%d source=OPEN action=IN_PROGRESS time=%d", seed, step, time)
				time += uint64(1 + rng.Intn(3))
			}
		})
	}
}
