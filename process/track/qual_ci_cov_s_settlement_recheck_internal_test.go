package track

import (
	"sync/atomic"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/hashingMocks"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
)

// Contract section 6 (Claude A's list from the CI-form coverage of
// ca41e66ef5): the changed blocks of getHeaderFromPendingState (5/7) and
// publishSelfNotarizedFromCrossHeaders (7/9). Each uncovered block is the
// re-check, under mutPendingSelfHeaders, of a condition first checked without
// the lock: that the header is not behind the settled nonce. It is reached
// when the settlement moves past the header between the two checks. Here the
// move is made deterministic without a second goroutine: the header (or shard
// reference) reports a nonce above the settled nonce at the first read and
// below it at the second, which is the same comparison outcome as a settled
// nonce advancing in between. The disposition required is the one the first
// check gives: the header is handled as settled - not pending, not admitted,
// not remembered as resolved.

// qualCICovShiftingNonce reports `before` for its first `reads` GetNonce calls
// and `after` from then on.
type qualCICovShiftingNonce struct {
	before, after uint64
	reads, calls  int
}

func (n *qualCICovShiftingNonce) next() uint64 {
	n.calls++
	if n.calls <= n.reads {
		return n.before
	}
	return n.after
}

type qualCICovShardRef struct {
	*block.ShardDataProposal
	nonce *qualCICovShiftingNonce
}

func (r *qualCICovShardRef) GetNonce() uint64 { return r.nonce.next() }

type qualCICovHeader struct {
	*block.HeaderV3
	nonce *qualCICovShiftingNonce
}

func (h *qualCICovHeader) GetNonce() uint64 { return h.nonce.next() }

// qualCICovNoContinuation is a block processor whose longest chain from any
// header is empty: the authority snapshot is the anchor alone.
type qualCICovNoContinuation struct{}

func (qualCICovNoContinuation) ComputeLongestChain(uint32, data.HeaderHandler) ([]data.HeaderHandler, [][]byte) {
	return nil, nil
}
func (qualCICovNoContinuation) ProcessReceivedHeader(data.HeaderHandler) {}
func (qualCICovNoContinuation) IsInterfaceNil() bool                     { return false }

func TestQualCICovPendingStateReadRechecksTheSettledNonceUnderTheLock(t *testing.T) {
	t.Parallel()

	tracker := newPendingSettlementTracker(func() uint64 { return 5 })
	tracker.settledNonce.Store(5)
	// Something is pending, so the read goes past its first fast exit.
	tracker.pendingSelfHeaders["other"] = &pendingSelfHeader{nonce: 9, hash: []byte("other")}
	tracker.numPendingSelfHeaders.Store(1)
	nonce := &qualCICovShiftingNonce{before: 6, after: 4, reads: 1}
	ref := &qualCICovShardRef{ShardDataProposal: &block.ShardDataProposal{ShardID: 0, HeaderHash: []byte("late"), Epoch: 2242}, nonce: nonce}
	source := &block.MetaBlockV3{Nonce: 100, Epoch: 2242}

	info, handled := tracker.getHeaderFromPendingState(ref, 0, source, []byte("source"))
	require.Nil(t, info)
	require.True(t, handled, "behind the settled nonce at the locked re-check: handled as settled")
	require.Equal(t, 2, nonce.calls, "read once without the lock and once under it")
	require.NotContains(t, tracker.pendingSelfHeaders, "late")
	require.NotContains(t, tracker.resolvedSelfHeaders, "late")

	// The control: a reference that stays above the settled nonce is not
	// handled by the settlement.
	steady := &qualCICovShardRef{ShardDataProposal: &block.ShardDataProposal{ShardID: 0, HeaderHash: []byte("live"), Epoch: 2242},
		nonce: &qualCICovShiftingNonce{before: 6, after: 6}}
	_, handled = tracker.getHeaderFromPendingState(steady, 0, source, []byte("source"))
	require.False(t, handled, "the control: not settled, not pending: not handled")
}

func TestQualCICovPublishRechecksTheSettledNonceUnderTheLock(t *testing.T) {
	t.Parallel()

	// The tracker of the source-evidence test in which the candidate meta block
	// is held final (its own continuation reconciles it), plus what the
	// publication needs: the candidate as the last cross-notarized meta header
	// (the authority snapshot), a notifier and a settled-nonce provider.
	candidateHash := []byte("candidate")
	candidate := &block.MetaBlockV3{Nonce: sourceEvidenceCandidateNonce, Round: 11}
	ownChildHash, ownGrandChildHash := []byte("ownChild"), []byte("ownGrandChild")
	foreignChildHash, foreignGrandChildHash := []byte("foreignChild"), []byte("foreignGrandChild")
	sbt := newSourceEvidenceTracker(t,
		[]*HeaderInfo{
			{Hash: foreignChildHash, Header: &block.MetaBlockV3{Nonce: 7, Round: 14, PrevHash: []byte("foreignParent")}},
			{Hash: foreignGrandChildHash, Header: &block.MetaBlockV3{Nonce: 8, Round: 15, PrevHash: foreignChildHash}},
		},
		[]*HeaderInfo{
			{Hash: ownChildHash, Header: &block.MetaBlockV3{Nonce: 7, Round: 12, PrevHash: candidateHash}},
			{Hash: ownGrandChildHash, Header: &block.MetaBlockV3{Nonce: 8, Round: 13, PrevHash: ownChildHash}},
		},
	)
	notarizer, err := NewBlockNotarizer(&hashingMocks.HasherMock{}, &marshallerMock.MarshalizerMock{}, testscommon.NewMultiShardsCoordinatorMock(3))
	require.NoError(t, err)
	notarizer.AddNotarizedHeader(core.MetachainShardId, candidate, candidateHash)
	sbt.crossNotarizer = notarizer
	sbt.blockProcessor = qualCICovNoContinuation{}
	notifier, err := NewBlockNotifier()
	require.NoError(t, err)
	var published atomic.Int64
	notifier.RegisterHandler(func(_ uint32, headers []data.HeaderHandler, _ [][]byte) { published.Add(int64(len(headers))) })
	sbt.selfNotarizedFromCrossHeadersNotifier = notifier
	sbt.pendingSelfHeaders = make(map[string]*pendingSelfHeader)
	sbt.resolvedSelfHeaders = make(map[string]uint64)
	// As newPendingSettlementTracker: resolved headers are kept, so "not
	// remembered" below is a statement, not a consequence of keeping none.
	sbt.maxNumHeadersToKeepPerShard = 100
	sbt.requestHandler = &testscommon.RequestHandlerStub{}
	sbt.SetSettledNonceProvider(func() uint64 { return 5 })
	snapshot := sbt.currentMetaAuthoritySnapshot()
	require.True(t, snapshot.valid)
	require.Equal(t, sourceMetaHeldFinal, sbt.sourceMetaVerdict(candidate, candidateHash, sourceEvidenceCandidateNonce, snapshot, false),
		"the source is held final in this world")

	nonce := &qualCICovShiftingNonce{before: 6, after: 4, reads: 1}
	late := &selfHeaderInfo{Header: &qualCICovHeader{HeaderV3: &block.HeaderV3{ShardID: 0, Epoch: 2242}, nonce: nonce}, Hash: []byte("late"),
		sourceMetaHeader: candidate, sourceMetaHash: candidateHash, sourceView: sbt.pendingSelfHeadersView.Load()}
	sbt.publishSelfNotarizedFromCrossHeaders(0, []*selfHeaderInfo{late})
	sbt.pendingNotifications.Wait()
	require.Equal(t, 2, nonce.calls, "read once before the lock and once under it")
	require.Zero(t, published.Load(), "behind the settled nonce at the locked re-check: not published")
	require.NotContains(t, sbt.resolvedSelfHeaders, "late", "and not remembered as resolved")

	// The control: the same header staying above the settled nonce is published.
	steady := &selfHeaderInfo{Header: &qualCICovHeader{HeaderV3: &block.HeaderV3{ShardID: 0, Epoch: 2242}, nonce: &qualCICovShiftingNonce{before: 6, after: 6}},
		Hash: []byte("live"), sourceMetaHeader: candidate, sourceMetaHash: candidateHash, sourceView: sbt.pendingSelfHeadersView.Load()}
	sbt.publishSelfNotarizedFromCrossHeaders(0, []*selfHeaderInfo{steady})
	sbt.pendingNotifications.Wait()
	require.EqualValues(t, 1, published.Load(), "the control is published")
	require.Contains(t, sbt.resolvedSelfHeaders, "live")
}
