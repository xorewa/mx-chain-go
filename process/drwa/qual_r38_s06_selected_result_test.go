package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/stretchr/testify/require"
)

// Synthetic P13 component-only observations. Each case builds a detached
// local header sequence through the existing native header/hash fixture.
// No case is a network proof or an admitted scope. All account effects stay
// outside this data-only observer.
func TestQualR38S06SyntheticSelectedResultRefusals(t *testing.T) {
	for _, row := range []struct {
		name                    string
		carrier                 bool
		secondCarrier           bool
		inconsistentCoordinates bool
		want                    error
	}{
		{name: "complete", carrier: true},
		{name: "unavailable carrier", want: errReadmissionHistoryUnavailable},
		{name: "ambiguous carrier", carrier: true, secondCarrier: true, want: ErrFinalityImport},
		{name: "inconsistent native result coordinates", carrier: true, inconsistentCoordinates: true, want: ErrInvalidAccountWitness},
	} {
		t.Run(row.name, func(t *testing.T) {
			n := newSP222Node(t, core.MetachainShardId, true)
			root, e := n.store.RootHash()
			require.NoError(t, e)
			origin := &block.MetaBlockV3{Nonce: 40, Round: 50, Epoch: 4, ChainID: []byte("unit-chain"), RandSeed: []byte{40}, TimestampMs: 100}
			originHash := n.hold(origin)
			res := &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
				HeaderHash: originHash, HeaderNonce: origin.Nonce, HeaderRound: origin.Round, HeaderEpoch: origin.Epoch, RootHash: root,
			}}}
			if row.inconsistentCoordinates {
				res.ExecutionResult.BaseExecutionResult.HeaderNonce++
			}
			raw, e := n.mar.Marshal(res)
			require.NoError(t, e)
			n.src.results[string(originHash)] = raw
			n.src.resultEpoch[string(originHash)] = origin.Epoch
			tip, hash := origin, originHash
			next := func(carry bool) *block.MetaBlockV3 {
				h := &block.MetaBlockV3{Nonce: tip.Nonce + 1, Round: tip.Round + 1, Epoch: tip.Epoch, ChainID: tip.ChainID,
					PrevHash: bytes.Clone(hash), PrevRandSeed: tip.RandSeed, RandSeed: []byte{byte(tip.Nonce + 1)}, TimestampMs: 100}
				if carry {
					h.ExecutionResults = []*block.MetaExecutionResult{res}
				}
				return h
			}
			for i := 0; i < 3; i++ {
				h := next(i == 0 && row.carrier || i == 1 && row.secondCarrier)
				tip, hash = h, n.hold(h)
			}
			executing := next(false)
			args := n.imp.args
			args.RecipientEvidenceBytes = 1 << 20 // synthetic component capacity only
			f, e := NewFinalityImport(args)
			require.NoError(t, e)
			require.NoError(t, f.BeginBlock(executing, n.hash(executing)))
			binding := NativeInitialPlaneBinding{Shard: core.MetachainShardId, Executing: n.hash(executing), Predecessor: hash}
			journal := n.store.JournalLen()
			unchanged := func() {
				t.Helper()
				got, e := n.store.RootHash()
				require.NoError(t, e)
				require.Equal(t, root, got)
				require.Equal(t, journal, n.store.JournalLen())
			}
			got, e := f.verifySelectedScopedWithdrawalResult(binding, 3, root)
			if row.want != nil {
				require.ErrorIs(t, e, row.want)
				require.Empty(t, got)
				unchanged()
				f.EndBlock(false)
				return
			}
			require.NoError(t, e)
			require.Equal(t, originHash, got)
			unchanged()
			for _, bad := range []struct {
				binding NativeInitialPlaneBinding
				depth   uint64
				root    []byte
				want    error
			}{
				{binding: binding, depth: 0, root: root, want: errReadmissionHistoryUnavailable},
				{binding: binding, depth: 3, root: nil, want: errReadmissionHistoryUnavailable},
				{binding: binding, depth: 3, root: n.imp.args.Hasher.Compute("another synthetic root"), want: ErrFinalityImport},
			} {
				got, e = f.verifySelectedScopedWithdrawalResult(bad.binding, bad.depth, bad.root)
				require.ErrorIs(t, e, bad.want)
				require.Empty(t, got)
				unchanged()
			}
			got, e = f.verifySelectedScopedWithdrawalResult(binding, 3, root)
			require.NoError(t, e)
			require.Equal(t, originHash, got)
			unchanged()
			f.EndBlock(false)
		})
	}
}
