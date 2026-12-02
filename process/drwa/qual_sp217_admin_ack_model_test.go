package drwa

import (
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/stretchr/testify/require"
)

// S2/P06 v1, earliest registration readiness consumer. Architecture
// L3312–3316 and L4426–4438 require same-leg evidence and no timeout
// completion. This projection holds dependency and finality premises
// satisfied: two admitted readiness admin effects, each with three
// execution-shard legs. Independently enumerate the six-bit ACK set and
// all its forward edges (64 states, 192 one-leg additions). Each
// nonterminal state has a witnessed continuation; no claim is made about
// availability of a missing proof or complete protected transport.
func TestQualSP217AdminReadinessACKModelV1(t *testing.T) {
	const all = uint8(63)
	run := func(t *testing.T, initial uint8, action int) {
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

		var mask uint8
		check := func() {
			wantCount := uint64(0)
			for i := 0; i < 2; i++ {
				want := (mask >> (3 * i)) & 7
				record, e := w.effects.Read(ids[i])
				require.NoError(t, e)
				funding := w.fundingState(ids[i])
				if want == 7 {
					require.Nil(t, record)
					require.Equal(t, CarrierTerminal, funding.Phase)
				} else {
					wantCount++
					require.NotNil(t, record)
					require.Equal(t, []byte{want}, record.Acknowledged)
					if want == 0 {
						require.Equal(t, CarrierOpen, funding.Phase)
					} else {
						require.Equal(t, CarrierOutcome, funding.Phase)
					}
				}
			}
			count, root, e := accumulator.Read(token)
			require.NoError(t, e)
			require.Equal(t, wantCount, count)
			if mask == all {
				require.Equal(t, common.EmptyTrieHash, root)
				require.NoError(t, w.readiness.Verify(token))
			} else {
				require.Nil(t, root)
				require.Error(t, w.readiness.Verify(token))
			}
		}
		add := func(bit int) {
			require.Zero(t, mask&(1<<bit))
			effect, shard := bit/3, uint32(bit%3)
			proof := w.evidence(w.shards[shard], ids[effect], shard)
			_, _, e := w.drivers.Drive(sp238Call(AdminEffectAcknowledgeFunctionName, ids[effect], sp238Index(shard), proof), 1<<20)
			require.NoError(t, e)
			mask |= 1 << bit
			check()
		}
		check()
		for bit := 0; bit < 6; bit++ {
			if initial&(1<<bit) != 0 {
				add(bit)
			}
		}
		require.Equal(t, initial, mask)
		if action >= 0 {
			add(action)
		}
		// Deliver each remaining canonical ACK: no more than six steps
		// from any initial state. No pending state is credited as ready.
		for bit := 0; bit < 6; bit++ {
			if mask&(1<<bit) == 0 {
				add(bit)
			}
		}
		require.Equal(t, all, mask)
	}
	for initial := uint8(0); initial <= all; initial++ {
		if initial == all {
			t.Run("terminal", func(t *testing.T) { run(t, initial, -1) })
			continue
		}
		for action := 0; action < 6; action++ {
			if initial&(1<<action) == 0 {
				t.Run(fmt.Sprintf("%06b/add_%d", initial, action), func(t *testing.T) { run(t, initial, action) })
			}
		}
	}
}
