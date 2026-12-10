package drwa

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/stretchr/testify/require"
)

// S4: ordinary forward component history with the retained synthetic
// canonical verdict supplier. Only final/pending readback is asserted;
// this is not holder admission or distributed finality.
func TestQualSP269NominalS4FullPendingObservations(t *testing.T) {
	for _, seed := range []int64{42} {
		t.Run(fmt.Sprintf("seed-%d", seed), func(t *testing.T) {
			rng := rand.New(rand.NewSource(seed))
			f := qualPendingFinalNew(t)
			var final, hash []byte
			commit := func() {
				t.Helper()
				roots, _, err := f.o.Commit()
				require.NoError(t, err)
				require.NoError(t, f.s.RecreateTrie(holders.NewDefaultRootHashesHolder(roots[0])))
				f.reopen(t)
			}
			observe := func(step int, pending []byte) {
				t.Helper()
				actual, digest, err := f.r.final(f.c.key)
				require.NoError(t, err)
				require.Equal(t, final, actual)
				require.Equal(t, hash, digest)
				require.Equal(t, pending, qualRegistryValue(t, f.s, string(f.pendingKey)))
				root, err := f.s.RootHash()
				require.NoError(t, err)
				t.Logf("S4 seed=%d observation=%d key=%x candidate_version=%d predecessor=%x origin=%x final=%x digest=%x pending=%x root=%x journal=%d authority=TEST_ONLY monetary=not-supplied-by-record-owner",
					seed, step, f.c.key, f.c.version, f.c.predecessor, f.c.origin, actual, digest, pending, root, f.s.JournalLen())
			}
			for i := 0; i < 4; i++ {
				if i != 0 {
					f.c = pendingFinalCandidate{key: bytes.Clone(f.c.key), version: uint64(i),
						predecessor: bytes.Clone(hash), body: []byte(fmt.Sprintf("synthetic decision %d", rng.Intn(1000))),
						origin: []byte(fmt.Sprintf("synthetic observation origin %d", i))}
				}
				encoded := qualRecordFrame(f.c.key, binary.BigEndian.AppendUint64(nil, uint64(i)), f.c.predecessor, f.c.body, f.c.origin)
				f.h.expected = encoded
				require.NoError(t, f.r.stage(f.c))
				commit()
				observe(2*i+1, encoded)
				require.NoError(t, f.promote())
				commit()
				final = encoded
				hash = blake2b.NewBlake2b().Compute(string(encoded))
				observe(2*i+2, nil)
			}
		})
	}
}
