package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/testscommon"
)

// The transaction projection (pinned as a measurement in c4e5e16bde: 8 of 12
// positions accepted). readProducerNativeTransactionProjection clones its
// witness and lets readBoundedContext authenticate it; it used to take the
// origin result's root from a SECOND decode of the cloned slices to compare
// it with the root its caller expects. It now takes the root from the header
// objects the read decoded and authenticated (executionRootOf).
//
// The story: the caller expects ANOTHER root than the authenticated carrying
// header gives the origin's result - refused. Then, at each decode call of
// one read in turn, the reader's marshaller rewrites the header's root into
// the expected one, in place and at the same length, in every buffer it has
// decoded from so far. Every position is refused.
func TestQualSP222TransactionProjectionTakesTheRootFromTheHeaderItAuthenticated(t *testing.T) {
	build := func(t *testing.T, honest bool) (func() error, *qualSP222RewritingMarshaller) {
		f := newCanonicalTestFixture(t, 1, 0)
		coordinator := &testscommon.ShardsCoordinatorMock{NoShards: 3, CurrentShard: f.producer}
		tx := &transaction.Transaction{Nonce: 17, Value: big.NewInt(0), Signature: []byte{1},
			SndAddr: bytes.Repeat([]byte{1}, 32), RcvAddr: bytes.Repeat([]byte{2}, 32), GasLimit: 120000}
		txRaw := f.encode(t, tx)
		txHash := f.hash(txRaw)
		other := *tx
		other.Nonce++
		otherHash := f.hash(f.encode(t, &other))
		mini := &block.MiniBlock{Type: block.TxBlock, SenderShardID: f.producer, ReceiverShardID: f.consumer,
			TxHashes: [][]byte{otherHash, txHash}}
		miniRaw := f.encode(t, mini)
		miniHash := f.hash(miniRaw)
		decoy := *mini
		decoy.TxHashes = [][]byte{otherHash}
		makeHeader := func(hash []byte, count uint32) block.MiniBlockHeader {
			return block.MiniBlockHeader{Hash: hash, TxCount: count, Type: block.TxBlock,
				SenderShardID: f.producer, ReceiverShardID: f.consumer}
		}
		headers := []block.MiniBlockHeader{makeHeader(f.hash(f.encode(t, &decoy)), 1), makeHeader(miniHash, 2)}
		h := &block.HeaderV3{}
		require.NoError(t, h.Unmarshal(f.w.Account.Header))
		h.ExecutionResults[0].MiniBlockHeaders = headers
		f.w.Account.Header = f.encode(t, h)
		f.w.HeaderProof = f.proof(t, h, f.w.Account.Header)
		f.metas[0].ShardInfoProposal[0].HeaderHash = f.hash(f.w.Account.Header)
		f.metas[0].ShardInfo[0].ShardMiniBlockHeaders = append([]block.MiniBlockHeader(nil), headers...)
		f.rechain(t)

		origin := f.hash(f.w.Account.ExecutedHeader)
		carried, err := f.s.RootHash()
		require.NoError(t, err)
		require.Equal(t, carried, h.ExecutionResults[0].BaseExecutionResult.RootHash, "the header carries the fixture's root for the origin")
		expected := bytes.Clone(carried)
		if !honest {
			expected = f.hash([]byte("unrelated native result root"))
		}
		require.Len(t, expected, len(carried))
		source := &qualSCRPayloadStorage{
			mini:         &qualSCRPayloadStorer{get: func([]byte, uint32) ([]byte, error) { return miniRaw, nil }},
			transactions: &qualSCRPayloadStorer{get: func([]byte, uint32) ([]byte, error) { return txRaw, nil }},
		}
		byteLimit := f.limit - f.budget + len(f.bHash) + len(origin) + len(expected) +
			len(miniHash) + len(txHash) + len(miniRaw) + len(txRaw)
		rewriting := &qualSP222RewritingMarshaller{Marshalizer: f.reader.accounts.args.Marshaller,
			from: bytes.Clone(carried), to: bytes.Clone(expected)}
		f.reader.accounts.args.Marshaller = rewriting
		return func() error {
			_, _, readErr := f.reader.readProducerNativeTransactionProjection(source, coordinator,
				f.bHash, origin, expected, miniHash, txHash, f.producer, f.consumer, 1, 1, f.w, byteLimit)
			return readErr
		}, rewriting
	}

	// Control 1: the caller expecting the carried root gets the transaction.
	read, _ := build(t, true)
	require.NoError(t, read())

	// Control 2: the caller expecting another root is refused; the decode
	// calls of that read are counted.
	read, counting := build(t, false)
	counting.armed = true
	counting.from = []byte("never present in any buffer of this read")
	require.ErrorIs(t, read(), ErrInvalidAccountWitness)
	total := counting.calls
	require.Greater(t, total, 2)

	refused, accepted := 0, 0
	var acceptedAt []int
	for at := 1; at <= total; at++ {
		read, rewriting := build(t, false)
		rewriting.armed, rewriting.at = true, at
		if err := read(); err != nil {
			refused++
			continue
		}
		require.NotZero(t, rewriting.rewrites, "position %d: accepted only after a rewrite", at)
		accepted++
		acceptedAt = append(acceptedAt, at)
	}
	t.Logf("SP2-22_PROJECTION_INPLACE of %d decode calls of the refused read: %d refused, %d ACCEPTED under a rewritten root (positions %v)",
		total, refused, accepted, acceptedAt)
	require.Equal(t, total, refused+accepted)
	require.Zero(t, accepted, "no projection under a root the authenticated header did not carry (positions %v)", acceptedAt)
}
