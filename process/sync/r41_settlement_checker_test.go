package sync

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/testscommon"
	datamock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/pool"
	"github.com/stretchr/testify/require"
)

func TestR41SettlementProofAvailability(t *testing.T) {
	t.Parallel()
	checker := &shardSettlementChecker{
		headers: &pool.HeadersPoolStub{GetHeaderByNonceAndShardIdCalled: func(nonce uint64, shard uint32) ([]data.HeaderHandler, [][]byte, error) {
			require.Equal(t, core.MetachainShardId, shard)
			switch nonce {
			case 8:
				return nil, nil, errors.New("pool unavailable")
			case 9:
				return []data.HeaderHandler{&block.MetaBlock{Nonce: 9}}, [][]byte{[]byte("not-proofed")}, nil
			default:
				return []data.HeaderHandler{&block.MetaBlock{Nonce: 10}}, [][]byte{[]byte("proofed")}, nil
			}
		}},
		proofs: &datamock.ProofsPoolMock{HasProofCalled: func(shard uint32, hash []byte) bool {
			require.Equal(t, core.MetachainShardId, shard)
			return bytes.Equal(hash, []byte("proofed"))
		}},
	}
	require.False(t, checker.hasProofedMetaHeaderAtNonce(8))
	require.False(t, checker.hasProofedMetaHeaderAtNonce(9))
	require.True(t, checker.hasProofedMetaHeaderAtNonce(10))
}

func TestR41SettlementCanonicalViewUnavailableOrTruncated(t *testing.T) {
	t.Parallel()
	const nonce = uint64(7)
	candidates := []notarizedHeaderCandidate{{nonce: nonce, hash: []byte("one")}, {nonce: nonce, hash: []byte("two")}}
	anchor := &block.MetaBlockV3{Nonce: 20}
	view := &testscommon.MetaFinalityViewStub{}
	tracker := &mock.BlockTrackerMock{
		GetLastCrossNotarizedHeaderCalled: func(_ uint32) (data.HeaderHandler, []byte, error) {
			return &block.HeaderV3{Nonce: 20}, []byte("shard"), nil
		},
	}
	checker := &shardSettlementChecker{blockTracker: tracker, metaFinalityView: view}
	require.Nil(t, checker.resolveNotarizedHeader(nonce, candidates[:1]))
	require.Nil(t, checker.resolveNotarizedHeader(nonce, candidates))
	local, other := checker.settlementVerdict(nonce, candidates[0].hash, candidates[1].hash, 20, 22)
	require.False(t, local)
	require.False(t, other)

	tracker.GetLastCrossNotarizedHeaderCalled = func(_ uint32) (data.HeaderHandler, []byte, error) {
		return anchor, []byte("anchor"), nil
	}
	ready := &block.MetaBlockV3{Nonce: 21, ShardInfoProposal: []block.ShardDataProposal{{ShardID: 0, Nonce: nonce, HeaderHash: candidates[0].hash}}}
	dead := &block.MetaBlockV3{Nonce: 22}
	tracker.ComputeLongestChainCalled = func(_ uint32, _ data.HeaderHandler) ([]data.HeaderHandler, [][]byte) {
		return []data.HeaderHandler{ready, dead}, [][]byte{[]byte("ready"), []byte("dead")}
	}
	view.IsDeadMetaBlockCalled = func(hash []byte, _ uint64) bool { return bytes.Equal(hash, []byte("dead")) }
	view.IsMetaHeaderSettlementReadyCalled = func(_ data.HeaderHandler, hash []byte) bool { return bytes.Equal(hash, []byte("ready")) }
	_, continuation, hashes, ok := checker.canonicalMetaView()
	require.True(t, ok)
	require.Equal(t, []data.HeaderHandler{ready}, continuation)
	require.Equal(t, [][]byte{[]byte("ready")}, hashes)
	require.Equal(t, candidates[0].hash, checker.resolveNotarizedHeader(nonce, candidates))

	// A continuation without a settlement-ready observation supplies no
	// selection, even though its header and hash remain in the pool.
	view.IsMetaHeaderSettlementReadyCalled = func(_ data.HeaderHandler, _ []byte) bool { return false }
	require.Nil(t, checker.resolveNotarizedHeader(nonce, candidates))
}

func TestR41SettlementSelectionRequiresUniqueIndependentReference(t *testing.T) {
	t.Parallel()
	const nonce = uint64(7)
	anchor := &block.MetaBlockV3{Nonce: 20}
	candidates := []notarizedHeaderCandidate{{nonce: nonce, hash: []byte("one")}, {nonce: nonce, hash: []byte("two")}}
	view := &testscommon.MetaFinalityViewStub{
		IsMetaHeaderSettlementReadyCalled: func(data.HeaderHandler, []byte) bool { return true },
		IsShardHeaderIncludedCalled: func(_ data.MetaHeaderHandler, shard uint32, hash []byte, n uint64) bool {
			require.Equal(t, uint32(0), shard)
			require.Equal(t, nonce, n)
			return bytes.Equal(hash, candidates[0].hash) || bytes.Equal(hash, candidates[1].hash)
		},
	}
	checker := &shardSettlementChecker{
		metaFinalityView: view,
		blockTracker: &mock.BlockTrackerMock{GetLastCrossNotarizedHeaderCalled: func(_ uint32) (data.HeaderHandler, []byte, error) {
			return anchor, []byte("anchor"), nil
		}},
	}
	require.Nil(t, checker.resolveNotarizedHeader(nonce, candidates), "ambiguous independent inclusion is not an authority")
	require.False(t, containsNotarizedCandidate(candidates, nonce, []byte("unknown")))
	require.False(t, containsNotarizedCandidate(candidates, nonce+1, candidates[0].hash))
	require.Nil(t, (&metaSettlementChecker{}).resolveNotarizedHeader(nonce, candidates),
		"meta has no external notarization authority")
}
