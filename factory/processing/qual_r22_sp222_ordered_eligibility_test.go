package processing

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/stretchr/testify/require"
)

// Local ordinary native execution-result readiness/ordering only. The
// fixture uses actual installed block, tracker, writer and history-reader
// owners; the local headers are not independent consensus receipts.
func TestQualR22SP222InstalledEligibilityOrder(t *testing.T) {
	r22ClassifiedMetaCarryingResultPublication(t, false, false, r22PublicationOrderedEligibility)
}

func r22InstalledOrderedEligibility(t *testing.T, c *qualF6Chain, p *r22MetaPublication, source *drwaFinalityEvidence,
	s *block.MetaBlockV3, sh []byte, h *block.MetaBlockV3, hh, firstResult []byte, token string, ordinaryRecord []byte) {
	t.Helper()
	encode := func(v interface{}) []byte {
		t.Helper()
		raw, err := source.marshaller.Marshal(v)
		require.NoError(t, err)
		return raw
	}
	user, peer := c.w.node.user, c.w.node.peer
	require.Equal(t, s.Nonce+1, h.Nonce)
	require.Equal(t, sh, h.PrevHash)
	require.Equal(t, hh, p.chain.GetCurrentBlockHeaderHash())
	pending, err := p.tracker.GetPendingExecutionResults()
	require.NoError(t, err)
	require.Empty(t, pending)
	first, err := p.tracker.GetLastNotarizedExecutionResult()
	require.NoError(t, err)
	require.Equal(t, firstResult, encode(first))

	// H was the carrying header for S. Execute its ordinary empty body
	// through the same actual processor to obtain the next origin result.
	result, err := c.blocks.ProcessBlockProposal(h, hh, &block.Body{})
	require.NoError(t, err)
	require.NoError(t, c.blocks.CommitBlockProposalState(h, hh))
	require.Equal(t, hh, result.GetHeaderHash())
	require.Equal(t, h.Nonce, result.GetHeaderNonce())
	require.Equal(t, h.Round, result.GetHeaderRound())
	require.Equal(t, h.Epoch, result.GetHeaderEpoch())
	secondResult := encode(result)
	root, err := user.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, result.GetRootHash())
	peerRoot, err := peer.RootHash()
	require.NoError(t, err)
	journal, peerJournal := user.JournalLen(), peer.JournalLen()
	require.Equal(t, ordinaryRecord, c.esdtRecord(token))

	// J is the next local ordinary carrier. Until the real H result is
	// available from the native tracker, this legitimate readiness request
	// cannot become locally eligible. No test record is written.
	j := &block.MetaBlockV3{
		Nonce: h.Nonce + 1, Round: h.Round + 1, Epoch: h.Epoch,
		TimestampMs: h.TimestampMs + 1000, ChainID: bytes.Clone(h.ChainID),
		PrevHash: bytes.Clone(hh), PrevRandSeed: bytes.Clone(h.RandSeed),
	}
	require.NoError(t, j.SetExecutionResultsHandlers([]data.BaseExecutionResultHandler{result}))
	info, err := process.CreateLastExecutionResultInfoFromExecutionResult(j.Round, result, core.MetachainShardId)
	require.NoError(t, err)
	require.NoError(t, j.SetLastExecutionResultHandler(info))
	jh := c.hashOf(j)
	require.NotEqual(t, hh, jh)

	retained, err := source.retention.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	retained = bytes.Clone(retained)
	writes := append([]r22JoinStorageRecord(nil), p.writes...)
	unchanged := func() {
		t.Helper()
		got, err := user.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, got)
		require.Equal(t, journal, user.JournalLen())
		got, err = peer.RootHash()
		require.NoError(t, err)
		require.Equal(t, peerRoot, got)
		require.Equal(t, peerJournal, peer.JournalLen())
		require.Equal(t, ordinaryRecord, c.esdtRecord(token))
	}
	require.ErrorIs(t, p.verifier.VerifyHeaderExecutionResults(j), process.ErrExecutionResultsNumberMismatch)
	unchanged()
	require.Equal(t, writes, p.writes)
	after, err := source.retention.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	require.Equal(t, retained, after)
	pending, err = p.tracker.GetPendingExecutionResults()
	require.NoError(t, err)
	require.Empty(t, pending)
	confirmed, err := p.tracker.GetLastNotarizedExecutionResult()
	require.NoError(t, err)
	require.Equal(t, firstResult, encode(confirmed))
	_, err = source.retention.read(dataRetriever.ExecutionResultsUnit, h.Epoch, hh)
	require.ErrorIs(t, err, storage.ErrKeyNotFound)

	// Native execution handoff: only the actual result just produced above
	// enters the tracker and the chain's local last-executed owner.
	added, err := p.tracker.AddExecutionResult(result)
	require.NoError(t, err)
	require.True(t, added)
	pending, err = p.tracker.GetPendingExecutionResults()
	require.NoError(t, err)
	require.Len(t, pending, 1)
	require.Equal(t, secondResult, encode(pending[0]))
	p.chain.SetLastExecutionInfo(h, result)
	require.NoError(t, p.verifier.VerifyHeaderExecutionResults(j))
	p.pools.Headers().AddHeader(jh, j)
	require.NoError(t, c.blocks.CommitBlock(j, &block.Body{}))
	pending, err = p.tracker.GetPendingExecutionResults()
	require.NoError(t, err)
	require.Empty(t, pending)
	confirmed, err = p.tracker.GetLastNotarizedExecutionResult()
	require.NoError(t, err)
	require.Equal(t, secondResult, encode(confirmed))

	// Independent expected order from the actual two executed headers.
	require.Equal(t, []r22JoinStorageRecord{
		{Unit: dataRetriever.MetaBlockUnit, Key: sh, Value: encode(s)},
		{Unit: dataRetriever.MetaBlockUnit, Key: hh, Value: encode(h)},
		{Unit: dataRetriever.ExecutionResultsUnit, Epoch: s.Epoch, Key: sh, Value: firstResult},
		{Unit: dataRetriever.MetaBlockUnit, Key: jh, Value: encode(j)},
		{Unit: dataRetriever.ExecutionResultsUnit, Epoch: h.Epoch, Key: hh, Value: secondResult},
	}, p.writes)
	for _, origin := range []struct {
		header *block.MetaBlockV3
		hash   []byte
		raw    []byte
	}{{s, sh, firstResult}, {h, hh, secondResult}} {
		got, err := source.ExecutionResult(origin.hash, origin.header.Epoch)
		require.NoError(t, err)
		require.Equal(t, origin.raw, got)
	}
	unchanged()
}
