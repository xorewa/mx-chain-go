package drwa

import (
	"fmt"
	"math/rand"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// S2: positive histories over the existing registration-readiness model's
// exact six independently supplied, lawful component acknowledgements.
// The retained suppliers stand for all dependency/authority/finality facts.
func TestQualSP269NominalS2FullReadinessObservations(t *testing.T) {
	for _, seed := range []int64{42} {
		t.Run(fmt.Sprintf("seed-%d", seed), func(t *testing.T) {
			rng := rand.New(rand.NewSource(seed))
			w := sp238DriversNew(t)
			token := []byte(sp232Token)
			accumulator := sp238Open(t, w)
			require.NoError(t, w.effects.SetOpenEffects(accumulator))
			require.NoError(t, accumulator.Initialize(token))
			w.acknowledgeMember(0, 1, 2)
			output, remaining, err := w.drivers.Drive(sp238Call(RegistrationReadinessFunctionName, token), 1<<20)
			require.NoError(t, err)
			require.LessOrEqual(t, remaining, uint64(1<<20))
			legs := sp232Transfers(output)
			require.Len(t, legs, 6)
			t.Logf("S2 drive gas_provided=%d driver_remaining=%d vm_output_remaining=%d refund=%v outcome=%v root=%x journal=%d authority=TEST_ONLY", 1<<20, remaining, output.GasRemaining, output.GasRefund, output.ReturnCode, w.meta.root(), w.meta.store.JournalLen())
			for i, l := range legs {
				t.Logf("S2 emitted_leg=%d index=%d value=%v gas_limit=%d gas_locked=%d data=%x authority=TEST_ONLY", i, l.Index, l.Value, l.GasLimit, l.GasLocked, l.Data)
			}
			ids, err := w.readiness.Effects(token)
			require.NoError(t, err)
			require.Len(t, ids, 2)
			for shard := uint32(0); shard < 3; shard++ {
				for e := 0; e < 2; e++ {
					leg := legs[e*3+int(shard)]
					s := w.shards[shard]
					out, err := s.deliver(leg)
					require.NoError(t, err)
					require.Equal(t, vmcommon.Ok, out.ReturnCode)
					s.settle()
					key := w.appliedKey(ids[e], shard)
					applied := s.value(core.SystemAccountAddress, key)
					require.NotEmpty(t, applied)
					funding := w.fundingState(ids[e])
					require.Equal(t, CarrierOpen, funding.Phase)
					require.False(t, funding.HasOutcome(shard))
					t.Logf("S2 apply effect=%x shard=%d applied_key=%x applied_record=%x gas_provided=%d gas_remaining=%d refund=%v result=%v root=%x journal=%d authority=TEST_ONLY",
						ids[e], shard, key, applied, leg.GasLimit, out.GasRemaining, out.GasRefund, out.ReturnCode, s.root(), s.store.JournalLen())
				}
			}
			var observed [2][3]bool
			for index, leg := range rng.Perm(6) {
				effect, shard := leg/3, uint32(leg%3)
				proof := w.evidence(w.shards[shard], ids[effect], shard)
				ackOutput, ackRemaining, err := w.drivers.Drive(sp238Call(AdminEffectAcknowledgeFunctionName, ids[effect], sp238Index(shard), proof), 1<<20)
				require.NoError(t, err, "seed=%d prefix=%d", seed, index+1)
				require.LessOrEqual(t, ackRemaining, uint64(1<<20))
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
					t.Logf("S2 step=%d effect=%x record=%+v pricing_id=%x price=%+v legs=%d funding_phase=%d outcomes=%x redrives=%d authority=TEST_ONLY", index+1, ids[e], rec, funding.Identity, funding.Price, funding.Legs, funding.Phase, funding.Outcomes, funding.Redrives)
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
				t.Logf("S2 seed=%d observation=%d completed_leg=%d open_effects=%d effect_root=%x gas_provided=%d driver_remaining=%d vm_output_remaining=%d refund=%v outcome=%v state_root=%x journal=%d",
					seed, index+1, leg, count, root, 1<<20, ackRemaining, ackOutput.GasRemaining, ackOutput.GasRefund, ackOutput.ReturnCode, w.meta.root(), w.meta.store.JournalLen())
			}
		})
	}
}
