package drwa

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// Detached test-scoped source: each row supplies an already-classified
// quantity effect and independent expected totals. No native transaction,
// role, holder decision, trie root, proof or programme admission is supplied.
// This adds per-nonce/position reconciliation to the existing aggregate-only
// observation and preserves the distinct unique-nonce grammar.
func TestQualR50SP249PerNonceConservation(t *testing.T) {
	_, codec := qualRemainingCodec(t)
	records, err := newRootLeafRecords(codec, 32)
	require.NoError(t, err)
	type step struct {
		op                                               string
		nonce                                            uint64
		quantity                                         int64
		issued, live, origin, recipient                  int64
		firstIssued, firstLive, secondIssued, secondLive int64
	}
	const create = core.BuiltInFunctionESDTNFTCreate
	const add = core.BuiltInFunctionESDTNFTAddQuantity
	const burn = core.BuiltInFunctionESDTNFTBurn
	const move = "detached-position-observation"
	unique := []step{
		{create, 1, 1, 1, 1, 1, 0, 1, 1, 0, 0},
		{create, 2, 1, 2, 2, 2, 0, 1, 1, 1, 1},
		{move, 2, 1, 2, 2, 1, 1, 1, 1, 1, 1},
		{burn, 1, 1, 2, 1, 0, 1, 1, 0, 1, 1},
	}
	quantity := []step{
		{create, 1, 4, 4, 4, 4, 0, 4, 4, 0, 0},
		{create, 2, 3, 7, 7, 7, 0, 4, 4, 3, 3},
		{add, 1, 2, 9, 9, 9, 0, 6, 6, 3, 3},
		{move, 1, 2, 9, 9, 7, 2, 6, 6, 3, 3},
		{burn, 1, 3, 9, 6, 4, 2, 6, 3, 3, 3},
	}
	fungible := []step{
		{core.BuiltInFunctionESDTLocalMint, 0, 4, 4, 4, 4, 0, 0, 0, 0, 0},
		{core.BuiltInFunctionESDTLocalMint, 0, 3, 7, 7, 7, 0, 0, 0, 0, 0},
		{move, 0, 2, 7, 7, 5, 2, 0, 0, 0, 0},
		{core.BuiltInFunctionESDTLocalBurn, 0, 3, 7, 4, 2, 2, 0, 0, 0, 0},
	}
	for _, tc := range []struct {
		family core.ESDTType
		steps  []step
	}{
		{core.Fungible, fungible}, {core.NonFungibleV2, unique}, {core.DynamicNFT, unique},
		{core.SemiFungible, quantity}, {core.MetaFungible, quantity},
		{core.DynamicSFT, quantity}, {core.DynamicMeta, quantity},
	} {
		t.Run(tc.family.String(), func(t *testing.T) {
			const width = 32 // fixture width, not a selected resource value
			cap := big.NewInt(20)
			state := newSupplyAccounting()
			leaf := map[uint64]nonceSupply{}
			positions := map[uint64][2]*big.Int{}
			var expectedNonce uint64
			for _, row := range tc.steps {
				p, ok := positions[row.nonce]
				if !ok {
					p = [2]*big.Int{new(big.Int), new(big.Int)}
				}
				prior := state
				q := big.NewInt(row.quantity)
				credit := func(previous *big.Int, add bool) *big.Int {
					observation := initializedPositionState{family: tc.family, quantity: previous}
					next, e := observation.quantityAfter(add, q, width)
					require.NoError(t, e)
					return next
				}
				if row.op == move {
					p[0], p[1] = credit(p[0], false), credit(p[1], true)
					require.Same(t, prior, state)
				} else {
					increase := row.op != burn && row.op != core.BuiltInFunctionESDTLocalBurn
					next, e := state.advance(expectedNonce, increase, q, cap, width)
					require.NoError(t, e)
					state = next
					expectedNonce++
					p[0] = credit(p[0], increase)
					if tc.family != core.Fungible {
						var predecessor *nonceSupply
						if old, exists := leaf[row.nonce]; exists {
							predecessor = &old
						}
						// Unique-family grammar has no per-nonce quantity cap;
						// the detached programme total still uses its fixture cap.
						var leafCap *big.Int
						if tc.family != core.NonFungibleV2 && tc.family != core.DynamicNFT {
							leafCap = cap
						}
						nextLeaf, e := records.nonceSupplyAfter(tc.family, row.op, predecessor, q, leafCap)
						require.NoError(t, e)
						raw, e := records.nonceValue(tc.family, nextLeaf)
						require.NoError(t, e)
						decoded, e := records.decodeNonceValue(tc.family, raw)
						require.NoError(t, e)
						require.Zero(t, nextLeaf.issued.Cmp(decoded.issued))
						require.Zero(t, nextLeaf.live.Cmp(decoded.live))
						leaf[row.nonce] = decoded
					}
				}
				positions[row.nonce] = p
				var origin, recipient, issued, live big.Int
				for nonce, pair := range positions {
					origin.Add(&origin, pair[0])
					recipient.Add(&recipient, pair[1])
					if v, exists := leaf[nonce]; exists {
						require.Zero(t, v.live.Cmp(new(big.Int).Add(pair[0], pair[1])))
						issued.Add(&issued, v.issued)
						live.Add(&live, v.live)
					}
				}
				require.Zero(t, big.NewInt(row.issued).Cmp(state.cumulativeIssued))
				require.Zero(t, big.NewInt(row.live).Cmp(state.liveSupply))
				require.Equal(t, expectedNonce, state.nextSupplyNonce)
				require.Zero(t, big.NewInt(row.origin).Cmp(&origin))
				require.Zero(t, big.NewInt(row.recipient).Cmp(&recipient))
				require.Zero(t, state.liveSupply.Cmp(new(big.Int).Add(&origin, &recipient)))
				require.Zero(t, big.NewInt(20-row.issued).Cmp(new(big.Int).Sub(cap, state.cumulativeIssued)))
				if tc.family != core.Fungible {
					for _, expected := range []struct {
						key          uint64
						issued, live int64
					}{
						{1, row.firstIssued, row.firstLive}, {2, row.secondIssued, row.secondLive},
					} {
						v, exists := leaf[expected.key]
						if expected.issued == 0 {
							require.False(t, exists)
							continue
						}
						require.True(t, exists)
						require.Zero(t, big.NewInt(expected.issued).Cmp(v.issued))
						require.Zero(t, big.NewInt(expected.live).Cmp(v.live))
					}
					require.Zero(t, state.cumulativeIssued.Cmp(&issued))
					require.Zero(t, state.liveSupply.Cmp(&live))
				}
			}
		})
	}
}
