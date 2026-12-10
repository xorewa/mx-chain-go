package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/stretchr/testify/require"
)

// only that identifier and the absent reserved field.
type qualR31C1ChainIntegrity struct{ chain []byte }

func (v *qualR31C1ChainIntegrity) IsInterfaceNil() bool             { return v == nil }
func (v *qualR31C1ChainIntegrity) GetVersion(uint32, uint64) string { return "unit" }
func (v *qualR31C1ChainIntegrity) Verify(h data.HeaderHandler) error {
	if !bytes.Equal(h.GetChainID(), v.chain) || len(h.GetReserved()) != 0 {
		return errors.New("qual-claude-r31-c1 integrity oracle rejected")
	}
	return nil
}

// C1-107 / C1-111b / C1-116 / C1-119 / C1-120 / C1-121 / C1-138
// (nativeInitialShardHistory.go:179-260): native header-history variants,
// each supplied as the selected cross-notarized predecessor.
func TestQualClaudeR31C1MetaHistoryVariants(t *testing.T) {
	x := newQualR31C1Shard(t, nil)
	localRoot, err := x.local.RootHash()
	require.NoError(t, err)
	journal := x.local.JournalLen()
	require.NoError(t, x.verify(x.previous))

	t.Run("anchor-at-genesis-nonce-is-valid", func(t *testing.T) {
		first := &block.MetaBlockV3{Nonce: 1, Round: 2, ChainID: x.chainID,
			PrevHash: x.gh, PrevRandSeed: x.genesis.RandSeed, RandSeed: []byte("qual-r31-first"),
			LastExecutionResult: &block.MetaExecutionResultInfo{ExecutionResult: qualR31C1Result(x.genesis, x.gh, x.genesisRoot).ExecutionResult}}
		hash := x.retain(t, first)
		require.NoError(t, x.verify(hash))
		r := &nativeInitialShardMetaReader{owner: x.f, source: x.source, remaining: x.f.args.RecipientEvidenceBytes}
		var roots [][]byte
		require.NoError(t, r.verify(nativeInitialShardHistoryData{binding: x.binding, anchor: &metaRegistryAnchor{
			candidateHash: x.binding.Executing, metaHash: hash, executedHash: x.gh, root: x.genesisRoot,
			nonce: x.genesis.Nonce, round: x.genesis.Round, epoch: x.genesis.Epoch,
		}}, func(root []byte, genesis bool) error {
			require.True(t, genesis)
			roots = append(roots, bytes.Clone(root))
			return nil
		}))
		require.Equal(t, [][]byte{x.genesisRoot}, roots)
	})

	t.Run("non-canonical-tip-encoding", func(t *testing.T) {
		raw := bytes.Clone(x.source.raw[string(x.tip)])
		// Unknown protobuf field 99 (varint 1): decodes to the same header.
		extended := append(raw, 0x98, 0x06, 0x01)
		decoded := &block.MetaBlockV3{}
		require.NoError(t, x.args.Marshaller.Unmarshal(decoded, extended))
		canonical, err := x.args.Marshaller.Marshal(decoded)
		require.NoError(t, err)
		require.Equal(t, raw, canonical)
		hash := x.retainRaw(extended)
		require.ErrorIs(t, x.verify(hash), ErrFinalityImport)
	})

	t.Run("unconsumed-carried-result-at-genesis", func(t *testing.T) {
		hash := x.metaChain(t, x.chainID, x.legacyRoot, x.originRoot, func(tip *block.MetaBlockV3) {
			offChain := &block.MetaBlock{Nonce: 1, Round: 2, ChainID: x.chainID, RandSeed: []byte("qual-r31-off-chain")}
			tip.ExecutionResults = append(tip.ExecutionResults,
				qualR31C1Result(offChain, x.args.Hasher.Compute("qual-claude-r31-c1 off-chain header"), x.legacyRoot))
		})
		require.ErrorIs(t, x.verify(hash), ErrFinalityImport)
	})

	t.Run("chain-id-independent-of-integrity", func(t *testing.T) {
		other := []byte("qual-r31-other-chain")
		saved := x.f.args.Integrity
		defer func() { x.f.args.Integrity = saved }()
		x.f.args.Integrity = &qualR31C1ChainIntegrity{chain: other}
		require.ErrorIs(t, x.verify(x.metaChain(t, other, x.legacyRoot, x.originRoot, nil)), ErrFinalityImport)
		// Control: the same verifier with the configured INITIAL chain.
		x.f.args.Integrity = &qualR31C1ChainIntegrity{chain: x.chainID}
		require.NoError(t, x.verify(x.metaChain(t, x.chainID, x.legacyRoot, x.originRoot, nil)))
	})

	t.Run("integrity-refusal-alone", func(t *testing.T) {
		hash := x.metaChain(t, x.chainID, x.legacyRoot, x.originRoot, func(tip *block.MetaBlockV3) {
			tip.Reserved = []byte("qual-r31 reserved")
		})
		require.Error(t, x.f.args.Integrity.Verify(&block.MetaBlockV3{ChainID: x.chainID, Reserved: []byte("qual-r31 reserved")}))
		require.ErrorIs(t, x.verify(hash), ErrFinalityImport)
	})

	t.Run("legacy-header-above-anchor", func(t *testing.T) {
		above := &block.MetaBlock{Nonce: 3, Round: 4, ChainID: x.chainID, RootHash: x.originRoot,
			PrevHash: x.origin, PrevRandSeed: x.originHeader.RandSeed, RandSeed: []byte("qual-r31-legacy-3")}
		ah := x.retain(t, above)
		executed := qualR31C1Result(x.originHeader, x.origin, x.originRoot)
		tip := &block.MetaBlockV3{Nonce: 4, Round: 5, ChainID: x.chainID,
			PrevHash: ah, PrevRandSeed: above.RandSeed, RandSeed: []byte("qual-r31-tip-4"),
			LastExecutionResult: &block.MetaExecutionResultInfo{ExecutionResult: executed.ExecutionResult},
			ExecutionResults:    []*block.MetaExecutionResult{executed}}
		require.ErrorIs(t, x.verify(x.retain(t, tip)), ErrFinalityImport)
	})

	t.Run("carried-result-nonce-differs-from-header", func(t *testing.T) {
		// Only the carried result changes; the tip's LastExecutionResult (the
		// anchor) is a separate object that keeps the executed header's nonce.
		hash := x.metaChain(t, x.chainID, x.legacyRoot, x.originRoot, func(tip *block.MetaBlockV3) {
			carried := qualR31C1Result(x.originHeader, tip.PrevHash, x.originRoot)
			carried.ExecutionResult.BaseExecutionResult.HeaderNonce = 1
			tip.ExecutionResults = []*block.MetaExecutionResult{carried}
			require.Equal(t, x.originHeader.Nonce, tip.LastExecutionResult.ExecutionResult.BaseExecutionResult.HeaderNonce)
		})
		require.ErrorIs(t, x.verify(hash), ErrFinalityImport)
		// Control: the same separately built result with the header's own
		// nonce is complete history.
		control := x.metaChain(t, x.chainID, x.legacyRoot, x.originRoot, func(tip *block.MetaBlockV3) {
			tip.ExecutionResults = []*block.MetaExecutionResult{qualR31C1Result(x.originHeader, tip.PrevHash, x.originRoot)}
		})
		require.NoError(t, x.verify(control))
	})

	require.NoError(t, x.verify(x.previous))
	x.requireUnchangedLocal(t, localRoot, journal)
}
