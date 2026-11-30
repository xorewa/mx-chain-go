package drwa

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/stretchr/testify/require"
)

// A MEASUREMENT, for owner entry 108 ("for now A, but validate B as well"):
// whether, in the state the shards attest when they seal - which is the state
// at the open - the shards' tracked position quantities add up to the live
// supply at the supply origin. The open does NOT check this sum (option A:
// the sum stays the terminal check of Part A L4552-4553), and this test
// asserts nothing about a refusal.
//
// What it pins is the starting point only: in every world of today both
// sides are zero, because no installed operation issues anything in SETUP.
// Zero equals zero is NOT evidence that the equality holds once a setup
// supply operation exists; that evidence is owed by that operation's own
// tests (an initial mint or create for every family and both closure plans,
// naming any lawful case in which the equality does not hold).
func TestQualSP238SMeasureTrackedQuantitySumAgainstLiveSupplyAtTheSeal(t *testing.T) {
	h := blake2b.NewBlake2b()
	families := []core.ESDTType{core.Fungible, core.NonFungibleV2, core.DynamicNFT, core.SemiFungible, core.MetaFungible, core.DynamicSFT, core.DynamicMeta}
	coord := sp238SCoordinator(t, core.MetachainShardId)
	measured := 0
	for _, family := range families {
		for _, plan := range []string{"burn-and-retire", "preserve-and-close"} {
			label := fmt.Sprintf("%s, %s", family.String(), plan)
			ceb := sp238NewCEB(t, sp238SToken, 1, plan, func(b *cebBody) {
				b.tokenType = uint32(family)
				b.supplyOrigin, b.supplyOriginShard = bytes.Clone(qualContainmentAddress), coord.ComputeId(qualContainmentAddress)
			})
			ready, sealed := sp238SReady(t, ceb), sp238SSealBinding(t, ceb)
			sum, tracking := new(big.Int), 0
			var live *big.Int
			for id := uint32(0); id < 3; id++ {
				n := sp238SShard(t, id, ceb, qualRecordFrame([]byte(sp238SToken), sp226Hash([]byte("intent")), []byte("Active"), sp226Hash([]byte("readiness"))))
				_, err := n.withSetup().Function().ProcessBuiltinFunction(nil, nil, sp238SCall(id, sp238SToken, 1, "SETUP_READY_ACK", ready))
				require.NoError(t, err, label)
				applied, err := sp238SSealOwner(t, n, n.withSetup()).Apply(ceb.body.token, 1, "SETUP_SEALED", sealed)
				require.NoError(t, err, label)
				require.True(t, applied, label)

				// The records the shard's seal state item commits.
				supply := n.value(sp238SOuterKey(supplyStatePrefix, sp238SToken))
				positions := n.value(sp238SOuterKey(positionTrackingPrefix, sp238SToken))
				require.Equal(t, h.Compute(string(qualRecordFrame(sealed, binary.BigEndian.AppendUint32(nil, id), sp238SHashOrNone(supply), sp238SHashOrNone(positions)))),
					n.value(sp238SSealStateKey()), label)
				records, err := newRootLeafRecords(sp238SCodec(t, n.store), 32)
				require.NoError(t, err)
				if len(supply) != 0 {
					require.Nil(t, live, "%s: one supply origin", label)
					state, e := records.decodeSupplyRecord(supply)
					require.NoError(t, e, label)
					live = state.accounting.liveSupply
				}
				if len(positions) != 0 {
					state, e := records.decodePositionRecord(positions)
					require.NoError(t, e, label)
					sum.Add(sum, state.quantity)
					tracking++
				}
			}
			require.NotNil(t, live, label)
			equal := sum.Cmp(live) == 0
			t.Logf("MEASURED %s: shards with a PositionTrackingState %d, sum of tracked quantity %s, live supply %s, equal %v",
				label, tracking, sum.String(), live.String(), equal)
			// The starting point, pinned: nothing issued, both sides zero. A
			// burn-and-retire token has no PositionTrackingState; its sum is
			// over no shard.
			require.Zero(t, live.Sign(), label)
			require.Zero(t, sum.Sign(), label)
			if plan == "preserve-and-close" {
				require.Equal(t, 3, tracking, label)
			} else {
				require.Zero(t, tracking, label)
			}
			measured++
		}
	}
	require.Equal(t, 14, measured, "seven families, two closure plans")
}
