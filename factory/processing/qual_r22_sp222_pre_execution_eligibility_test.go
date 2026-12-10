package processing

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/stretchr/testify/require"
)

// Local ordinary execution readiness, not authenticated finality. Distinct
// from the prior control that deliberately withholds an already produced
// result from the tracker. Here H has not even entered the native executor.
func TestQualR22SP222InstalledEligibilityBeforeExecution(t *testing.T) {
	for _, scenario := range []struct {
		name        string
		enforcement uint32
	}{{"enabled", 12}, {"disabled", 13}} {
		t.Run(scenario.name, func(t *testing.T) {
			store := qualSP225GenesisStoreBudget(t, 100, 1<<20, 50)
			p := &r22MetaPublication{readActualPeerRoot: true}
			c := qualF6NewChainOnWithPublication(t, store, p, func(pcf *processComponentsFactory) {
				r22ClassifiedMetaConfigure(t, pcf, scenario.enforcement)
				p.configure(t, pcf, store)
			})
			t.Cleanup(func() { require.NoError(t, c.blocks.Close()) })
			source := c.w.owners.FinalityImport.EvidenceRetention().(*drwaFinalityEvidence)
			require.Same(t, source, c.w.owners.NativeWindowRetention())
			// Two ordinary empty bodies. Unlike the original issue
			// publication control, no issuance receipts remain to be
			// delivered by H's empty-body execution.
			s, sh := c.next()
			candidate := c.w.node.pcf.drwaConfigurationCandidate
			if scenario.enforcement == 12 {
				require.NoError(t, candidate.CheckEnforcedBlock(s.Epoch, s.Round))
			} else {
				require.EqualError(t, candidate.CheckEnforcedBlock(s.Epoch, s.Round), "DRWA is inactive for epoch 12 round 500")
			}
			body := &block.Body{}
			p.pools.Headers().AddHeader(sh, s)
			previous, err := c.blocks.ProcessBlockProposal(s, sh, body)
			require.NoError(t, err)
			require.NoError(t, c.blocks.CommitBlockProposalState(s, sh))
			root, err := store.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, previous.GetRootHash())
			added, err := p.tracker.AddExecutionResult(previous)
			require.NoError(t, err)
			require.True(t, added)
			p.chain.SetLastExecutedBlockHeaderAndRootHash(s, sh, root)
			p.chain.SetLastExecutionInfo(s, previous)
			require.NoError(t, c.blocks.CommitBlock(s, body))
			h := &block.MetaBlockV3{Nonce: s.Nonce + 1, Round: s.Round + 1, Epoch: s.Epoch, TimestampMs: s.TimestampMs + 1000, ChainID: bytes.Clone(s.ChainID), PrevHash: bytes.Clone(sh), PrevRandSeed: bytes.Clone(s.RandSeed)}
			require.NoError(t, h.SetExecutionResultsHandlers([]data.BaseExecutionResultHandler{previous}))
			info, err := process.CreateLastExecutionResultInfoFromExecutionResult(h.Round, previous, core.MetachainShardId)
			require.NoError(t, err)
			require.NoError(t, h.SetLastExecutionResultHandler(info))
			hh := c.hashOf(h)
			require.NoError(t, p.verifier.VerifyHeaderExecutionResults(h))
			p.pools.Headers().AddHeader(hh, h)
			require.NoError(t, c.blocks.CommitBlock(h, body))
			last, err := p.tracker.GetLastNotarizedExecutionResult()
			require.NoError(t, err)
			require.True(t, previous.Equal(last))
			r22InstalledBeforeExecution(t, c, p, source, s, sh, h, hh, previous)
		})
	}
}

func r22InstalledBeforeExecution(t *testing.T, c *qualF6Chain, p *r22MetaPublication, source *drwaFinalityEvidence,
	s *block.MetaBlockV3, sh []byte, h *block.MetaBlockV3, hh []byte, prior data.BaseExecutionResultHandler) {
	t.Helper()
	encode := func(v interface{}) []byte {
		t.Helper()
		raw, err := source.marshaller.Marshal(v)
		require.NoError(t, err)
		return raw
	}
	user, peer := c.w.node.user, c.w.node.peer
	root, err := user.RootHash()
	require.NoError(t, err)
	peerRoot, err := peer.RootHash()
	require.NoError(t, err)
	journal, peerJournal := user.JournalLen(), peer.JournalLen()
	require.Equal(t, h.Nonce, s.Nonce+1)
	require.Equal(t, sh, h.PrevHash)
	require.Equal(t, hh, p.chain.GetCurrentBlockHeaderHash())
	previous := prior.(data.BaseMetaExecutionResultHandler)
	previousRaw := encode(previous)
	require.Equal(t, root, previous.GetRootHash())
	require.Equal(t, peerRoot, previous.GetValidatorStatsRootHash())

	// Describe a structurally valid, prospective local carrying request
	// for H. Its result is only an unexecuted proposal, not a native
	// receipt or a prediction of the actual execution bytes. The original
	// ordered-eligibility test separately uses an actual produced result;
	// this one is intentionally before any such result exists.
	emptyReceiptHash, err := core.CalculateHash(source.marshaller, source.hasher, &batch.Batch{})
	require.NoError(t, err)
	proposed := &block.MetaExecutionResult{
		ExecutionResult: &block.BaseMetaExecutionResult{
			BaseExecutionResult: &block.BaseExecutionResult{
				HeaderHash: bytes.Clone(hh), HeaderNonce: h.Nonce, HeaderRound: h.Round,
				HeaderEpoch: h.Epoch, RootHash: bytes.Clone(root),
			},
			ValidatorStatsRootHash: bytes.Clone(peerRoot),
			AccumulatedFeesInEpoch: new(big.Int).Set(previous.GetAccumulatedFeesInEpoch()),
			DevFeesInEpoch:         new(big.Int).Set(previous.GetDevFeesInEpoch()),
		},
		ReceiptsHash:  emptyReceiptHash,
		DeveloperFees: big.NewInt(0), AccumulatedFees: big.NewInt(0),
	}
	proposalRaw := encode(proposed)
	j := &block.MetaBlockV3{
		Nonce: h.Nonce + 1, Round: h.Round + 1, Epoch: h.Epoch,
		TimestampMs: h.TimestampMs + 1000, ChainID: bytes.Clone(h.ChainID),
		PrevHash: bytes.Clone(hh), PrevRandSeed: bytes.Clone(h.RandSeed),
	}
	require.NoError(t, j.SetExecutionResultsHandlers([]data.BaseExecutionResultHandler{proposed}))
	info, err := process.CreateLastExecutionResultInfoFromExecutionResult(j.Round, proposed, core.MetachainShardId)
	require.NoError(t, err)
	require.NoError(t, j.SetLastExecutionResultHandler(info))

	retained, err := source.retention.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	retained = bytes.Clone(retained)
	writes := append([]r22JoinStorageRecord(nil), p.writes...)
	calls := p.peerExecutionCalls.Load()
	ordinaryLogs := append([]string(nil), c.w.logs...)
	ordinaryResults := append([]data.TransactionHandler(nil), c.w.results...)
	require.Positive(t, calls, "native execution observer must have observed S")
	storer, err := p.service.GetStorer(dataRetriever.ExecutionResultsUnit)
	require.NoError(t, err)
	unproduced := func() {
		t.Helper()
		// Current header H is published, but the last actual execution
		// is still S. No native execution callback, native result record,
		// tracker entry, or retained record of H may exist.
		require.Equal(t, hh, p.chain.GetCurrentBlockHeaderHash())
		lastHeader, lastHash, lastRoot := p.chain.(interface {
			GetLastExecutedBlockHeaderAndInfo() (data.HeaderHandler, []byte, []byte)
		}).GetLastExecutedBlockHeaderAndInfo()
		require.Equal(t, s.Nonce, lastHeader.GetNonce())
		require.Equal(t, sh, lastHash)
		require.Equal(t, root, lastRoot)
		require.Equal(t, previousRaw, encode(p.chain.GetLastExecutionResult()))
		require.Equal(t, calls, p.peerExecutionCalls.Load())
		require.Equal(t, ordinaryLogs, c.w.logs)
		require.Equal(t, ordinaryResults, c.w.results)
		pending, err := p.tracker.GetPendingExecutionResults()
		require.NoError(t, err)
		require.Empty(t, pending)
		confirmed, err := p.tracker.GetLastNotarizedExecutionResult()
		require.NoError(t, err)
		require.Equal(t, previousRaw, encode(confirmed))
		_, err = storer.GetFromEpoch(hh, h.Epoch)
		require.True(t, storage.IsNotFoundInStorageErr(err), "%v", err)
		_, err = source.retention.read(dataRetriever.ExecutionResultsUnit, h.Epoch, hh)
		require.ErrorIs(t, err, storage.ErrKeyNotFound)
		require.Equal(t, writes, p.writes)
		after, err := source.retention.store.Get([]byte(finalityRetentionKey))
		require.NoError(t, err)
		require.Equal(t, retained, after)
		got, err := user.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, got)
		require.Equal(t, journal, user.JournalLen())
		got, err = peer.RootHash()
		require.NoError(t, err)
		require.Equal(t, peerRoot, got)
		require.Equal(t, peerJournal, peer.JournalLen())
	}
	unproduced()
	require.ErrorIs(t, p.verifier.VerifyHeaderExecutionResults(j), process.ErrExecutionResultsNumberMismatch)
	unproduced()
	require.Equal(t, proposalRaw, encode(j.GetExecutionResultsHandlers()[0]))

	// Positive control: now genuinely execute H and commit it locally.
	// Only its actual result enters the tracker. A new carrying header
	// with that result is accepted; we make no claim that a prospective
	// result before execution equals the actual result byte-for-byte.
	actual, err := c.blocks.ProcessBlockProposal(h, hh, &block.Body{})
	require.NoError(t, err)
	require.NoError(t, c.blocks.CommitBlockProposalState(h, hh))
	require.Greater(t, p.peerExecutionCalls.Load(), calls)
	require.Equal(t, hh, actual.GetHeaderHash())
	require.Equal(t, h.Nonce, actual.GetHeaderNonce())
	require.Equal(t, h.Round, actual.GetHeaderRound())
	require.Equal(t, h.Epoch, actual.GetHeaderEpoch())
	actualRoot, err := user.RootHash()
	require.NoError(t, err)
	require.Equal(t, actualRoot, actual.GetRootHash())
	require.Zero(t, user.JournalLen())
	require.Zero(t, peer.JournalLen())
	added, err := p.tracker.AddExecutionResult(actual)
	require.NoError(t, err)
	require.True(t, added)
	p.chain.SetLastExecutionInfo(h, actual)
	carrier := *j
	require.NoError(t, carrier.SetExecutionResultsHandlers([]data.BaseExecutionResultHandler{actual}))
	info, err = process.CreateLastExecutionResultInfoFromExecutionResult(carrier.Round, actual, core.MetachainShardId)
	require.NoError(t, err)
	require.NoError(t, carrier.SetLastExecutionResultHandler(info))
	require.Equal(t, proposalRaw, encode(j.GetExecutionResultsHandlers()[0]))
	require.NoError(t, p.verifier.VerifyHeaderExecutionResults(&carrier))
}
