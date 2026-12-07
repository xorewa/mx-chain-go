package sync

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/rewardTx"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	"github.com/stretchr/testify/require"
)

// The sync owner's local decoder reads exact ordinary DTO representations.
// This is detached storage data, not submission, synchronization, consensus,
// network input, or an assertion about block or transaction validity.
func TestQualR38SP218OrdinarySyncLocalDTOReadback(t *testing.T) {
	codec := &marshal.GogoProtoMarshalizer{}
	boot := &baseBootstrap{marshalizer: codec}
	sender, receiver := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	tx := &transaction.Transaction{Nonce: 4, Value: big.NewInt(7), SndAddr: sender, RcvAddr: receiver}
	cases := []struct {
		name  string
		kind  block.Type
		value txSizeHandler
	}{
		{"transaction", block.TxBlock, tx},
		{"historical_invalid_label", block.InvalidBlock, tx},
		{"result", block.SmartContractResultBlock, &smartContractResult.SmartContractResult{
			Nonce: 4, Value: big.NewInt(7), SndAddr: sender, RcvAddr: receiver}},
		{"reward", block.RewardsBlock, &rewardTx.RewardTx{Round: 6, Epoch: 1, Value: big.NewInt(9), RcvAddr: receiver}},
		{"peer_metadata", block.PeerBlock, &state.ShardValidatorInfo{ShardId: 1, List: "ordinary display", Index: 2}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := codec.Marshal(tc.value)
			require.NoError(t, err)
			before := bytes.Clone(raw)
			got, err := boot.unmarshalTxByBlockType(tc.kind, raw)
			require.NoError(t, err)
			require.IsType(t, tc.value, got)
			require.Equal(t, tc.value.Size(), got.Size())
			encoded, err := codec.Marshal(got)
			require.NoError(t, err)
			require.Equal(t, before, encoded)
			require.Equal(t, before, raw)
		})
	}
}

// A detached ordinary representation remains unavailable when its local
// decoder is unavailable. This fixture does not invoke a processing route.
func TestQualR38SP218OrdinarySyncLocalDTOUnavailable(t *testing.T) {
	codec := &marshal.GogoProtoMarshalizer{}
	raw, err := codec.Marshal(&rewardTx.RewardTx{Round: 6, Epoch: 1, Value: big.NewInt(9)})
	require.NoError(t, err)
	unavailable := errors.New("ordinary local decoder unavailable")
	boot := &baseBootstrap{marshalizer: &marshallerMock.MarshalizerStub{
		UnmarshalCalled: func(_ interface{}, input []byte) error {
			require.Equal(t, raw, input)
			return unavailable
		},
	}}
	result, err := boot.unmarshalTxByBlockType(block.RewardsBlock, raw)
	require.ErrorIs(t, err, unavailable)
	require.Nil(t, result)

	// Receipt metadata is not a typed transaction DTO.
	result, err = boot.unmarshalTxByBlockType(block.ReceiptBlock, nil)
	require.Error(t, err)
	require.Nil(t, result)
	boot.marshalizer = codec
	result, err = boot.unmarshalTxByBlockType(block.RewardsBlock, raw)
	require.NoError(t, err)
	require.IsType(t, &rewardTx.RewardTx{}, result)
}
