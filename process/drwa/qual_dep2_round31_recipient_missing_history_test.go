package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/sharding"
	pools "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/stretchr/testify/require"
)

// The native local pools may contain an ordinary member and its miniblock,
// but neither of those establishes source history. This read-only fixture
// does not retain an effect, send a carrier, or apply destination value.
func TestDep2Round31RecipientNativeReadRequiresMetaHistory(t *testing.T) {
	const producer, consumer = uint32(0), uint32(1)
	n := newSP222Node(t, consumer, true)
	coord, err := sharding.NewMultiShardCoordinator(3, consumer)
	require.NoError(t, err)
	native := pools.CreatePoolsHolder(3, consumer)
	t.Cleanup(func() { require.NoError(t, native.Close()) })
	args := n.imp.args
	args.RecipientPools = native
	args.RecipientEvidenceBytes = 65536
	args.Activation = func(uint32, uint64) error { return nil } // TEST ONLY fixture's enabled epoch
	owner, err := NewFinalityImport(args)
	require.NoError(t, err)
	sender, receiver := bytes.Repeat([]byte{4}, 32), bytes.Repeat([]byte{5}, 32)
	tx := &transaction.Transaction{SndAddr: sender, RcvAddr: receiver, Value: big.NewInt(7)}
	raw, err := args.Marshaller.Marshal(tx)
	require.NoError(t, err)
	hash := args.Hasher.Compute(string(raw))
	mini := &block.MiniBlock{SenderShardID: producer, ReceiverShardID: consumer, Type: block.TxBlock, TxHashes: [][]byte{hash}}
	miniRaw, err := args.Marshaller.Marshal(mini)
	require.NoError(t, err)
	miniHash := args.Hasher.Compute(string(miniRaw))
	h := n.next(false).(*block.HeaderV3) // no metachain references
	h.MiniBlockHeaders = []block.MiniBlockHeader{{Hash: miniHash, TxCount: 1, Type: mini.Type,
		SenderShardID: producer, ReceiverShardID: consumer}}
	require.NoError(t, owner.BeginBlock(h, n.hash(h)))
	t.Cleanup(func() { owner.EndBlock(false) })
	native.MiniBlocks().Put(miniHash, mini, mini.Size())
	native.Transactions().AddData(hash, tx, tx.Size(), process.ShardCacherIdentifier(producer, consumer))
	root, journal := qualSP224State(t, n.store)
	owner.mut.Lock()
	defer owner.mut.Unlock()
	ordinary, err := owner.recipientNativeMemberBytes(producer, consumer, hash, block.TxBlock, args.RecipientEvidenceBytes)
	require.NoError(t, err)
	require.Equal(t, raw, ordinary)
	for _, kind := range []block.Type{block.PeerBlock, block.TxBlock} {
		none, err := owner.readRecipientNativeMemberLocked(coord, producer, hash, kind)
		require.ErrorIs(t, err, ErrFinalityImport)
		require.Nil(t, none)
	}
	after, afterJournal := qualSP224State(t, n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
	require.Equal(t, big.NewInt(7), tx.Value)
}
