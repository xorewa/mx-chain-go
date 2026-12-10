package drwa

import (
	"fmt"
	"math/rand"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/stretchr/testify/require"
)

// S2: positive histories over the existing registration-readiness model's
// exact six independently supplied, lawful component acknowledgements.
// The retained suppliers stand for all dependency/authority/finality facts.
func TestQualSP269NominalS2ReadinessHistories(t *testing.T) {
	for _, seed := range []int64{1, 17, 42, 101, 256, 2026} {
		t.Run(fmt.Sprintf("seed-%d", seed), func(t *testing.T) {
			rng := rand.New(rand.NewSource(seed))
			w := sp238DriversNew(t)
			token := []byte(sp232Token)
			accumulator := sp238Open(t, w)
			require.NoError(t, w.effects.SetOpenEffects(accumulator))
			require.NoError(t, accumulator.Initialize(token))
			w.acknowledgeMember(0, 1, 2)
			output, _, err := w.drivers.Drive(sp238Call(RegistrationReadinessFunctionName, token), 1<<20)
			require.NoError(t, err)
			legs := sp232Transfers(output)
			require.Len(t, legs, 6)
			ids, err := w.readiness.Effects(token)
			require.NoError(t, err)
			require.Len(t, ids, 2)
			for shard := uint32(0); shard < 3; shard++ {
				w.apply(shard, legs[shard])
				w.apply(shard, legs[3+shard])
			}
			var observed [2][3]bool
			for index, leg := range rng.Perm(6) {
				effect, shard := leg/3, uint32(leg%3)
				proof := w.evidence(w.shards[shard], ids[effect], shard)
				_, _, err := w.drivers.Drive(sp238Call(AdminEffectAcknowledgeFunctionName, ids[effect], sp238Index(shard), proof), 1<<20)
				require.NoError(t, err, "seed=%d prefix=%d", seed, index+1)
				observed[effect][shard] = true
				var wantCount uint64
				for e := range observed {
					var mask byte
					for s, yes := range observed[e] {
						if yes {
							mask += 1 << s
						}
					}
					rec, err := w.effects.Read(ids[e])
					require.NoError(t, err)
					funding := w.fundingState(ids[e])
					if mask == 7 {
						require.Nil(t, rec)
						require.Equal(t, CarrierTerminal, funding.Phase)
					} else {
						wantCount++
						require.NotNil(t, rec)
						require.Equal(t, []byte{mask}, rec.Acknowledged)
						if mask == 0 {
							require.Equal(t, CarrierOpen, funding.Phase)
						} else {
							require.Equal(t, CarrierOutcome, funding.Phase)
						}
					}
				}
				count, root, err := accumulator.Read(token)
				require.NoError(t, err)
				require.Equal(t, wantCount, count)
				if index == 5 {
					require.Equal(t, common.EmptyTrieHash, root)
					require.NoError(t, w.readiness.Verify(token))
				}
				t.Logf("S2 seed=%d observation=%d completed-leg=%d open-effects=%d", seed, index+1, leg, count)
			}
		})
	}
}
