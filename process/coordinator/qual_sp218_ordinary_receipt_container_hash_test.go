package coordinator

import (
	"crypto/sha256"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/testscommon/hashingMocks"
	"github.com/stretchr/testify/require"
)

// Ordinary receipt container encoding, without a transaction or installed consensus.
func TestQualSP218OrdinaryReceiptContainerHash(t *testing.T) {
	codec := &marshal.GogoProtoMarshalizer{}
	coordinator := &transactionCoordinator{marshalizer: codec, hasher: &hashingMocks.HasherMock{}}
	receipts := []*block.MiniBlock{
		{Type: block.ReceiptBlock, SenderShardID: 0, ReceiverShardID: 0, TxHashes: [][]byte{[]byte("ordinary-one")}},
		{Type: block.SmartContractResultBlock, SenderShardID: 0, ReceiverShardID: 0, TxHashes: [][]byte{[]byte("ordinary-two"), []byte("ordinary-three")}},
	}
	expected := &batch.Batch{}
	for _, receipt := range receipts {
		wire, err := codec.Marshal(receipt)
		require.NoError(t, err)
		sum := sha256.Sum256(wire)
		expected.Data = append(expected.Data, sum[:])
	}
	wire, err := codec.Marshal(expected)
	require.NoError(t, err)
	want := sha256.Sum256(wire)
	actual, err := coordinator.createReceiptHash(receipts)
	require.NoError(t, err)
	require.Equal(t, want[:], actual)
}
