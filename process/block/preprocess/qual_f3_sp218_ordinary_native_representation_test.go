package preprocess

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/rewardTx"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	"github.com/stretchr/testify/require"
)

// Local native current-workset DTOs only. No reward creation, distribution,
// execution, delivery, eligibility, block selection or protected state.
func TestQualF3SP218OrdinaryNativeRewardRepresentation(t *testing.T) {
	coordinator, err := sharding.NewMultiShardCoordinator(2, 1)
	require.NoError(t, err)
	records, err := NewTxsForBlock(coordinator)
	require.NoError(t, err)
	m := &marshal.GogoProtoMarshalizer{}
	hasher := blake2b.NewBlake2b()
	receiver := bytes.Repeat([]byte{0x31}, 32)
	require.Equal(t, uint32(1), coordinator.ComputeId(receiver))
	first := &rewardTx.RewardTx{Round: 7, Epoch: 2, Value: big.NewInt(17), RcvAddr: receiver}
	second := &rewardTx.RewardTx{Round: 8, Epoch: 2, Value: big.NewInt(19), RcvAddr: receiver}
	firstRaw, err := m.Marshal(first)
	require.NoError(t, err)
	secondRaw, err := m.Marshal(second)
	require.NoError(t, err)
	firstHash, secondHash := hasher.Compute(string(firstRaw)), hasher.Compute(string(secondRaw))

	p := &rewardTxPreprocessor{
		basePreProcess:    &basePreProcess{marshalizer: m},
		rewardTxsForBlock: records,
	}
	records.AddTransaction(firstHash, first, core.MetachainShardId, coordinator.SelfId())

	// The known second ordinary DTO is not yet present in this detached
	// workset. The established representation returns only available bytes.
	got, err := p.CreateMarshalledData([][]byte{secondHash, firstHash})
	require.NoError(t, err)
	require.Equal(t, [][]byte{firstRaw}, got)
	require.Len(t, p.GetAllCurrentUsedTxs(), 1)

	records.AddTransaction(secondHash, second, core.MetachainShardId, coordinator.SelfId())
	got, err = p.CreateMarshalledData([][]byte{secondHash, firstHash})
	require.NoError(t, err)
	require.Equal(t, [][]byte{secondRaw, firstRaw}, got)
	decoded := &rewardTx.RewardTx{}
	require.NoError(t, m.Unmarshal(decoded, got[0]))
	require.Equal(t, second, decoded)
	retained, ok := records.GetTxInfoByHash(secondHash)
	require.True(t, ok)
	require.Same(t, second, retained.Tx)
	require.Equal(t, uint32(core.MetachainShardId), retained.SenderShardID)
	require.Equal(t, coordinator.SelfId(), retained.ReceiverShardID)

	current := p.GetAllCurrentUsedTxs()
	require.Len(t, current, 2)
	require.Same(t, first, current[string(firstHash)])
	require.Same(t, second, current[string(secondHash)])
	delete(current, string(firstHash))
	require.Len(t, p.GetAllCurrentUsedTxs(), 2)
	require.Equal(t, firstRaw, got[1])
}

// Pure construction and readback of native empty representation fields.
// No mini block selection, gas calculation, validation or processing.
func TestQualF3SP218OrdinaryNativeMiniBlockRepresentation(t *testing.T) {
	coordinator, err := sharding.NewMultiShardCoordinator(2, 1)
	require.NoError(t, err)
	records, err := NewTxsForBlock(coordinator)
	require.NoError(t, err)
	m := &marshal.GogoProtoMarshalizer{}
	p := &transactions{
		basePreProcess: &basePreProcess{
			marshalizer: m,
			gasTracker:  gasTracker{shardCoordinator: coordinator},
		},
		txsForCurrBlock: records,
	}
	ordinaryReserved := []byte{}
	empty := p.createEmptyMiniBlocks(block.TxBlock, ordinaryReserved)
	require.Len(t, empty, 3)
	for _, destination := range []uint32{0, 1, core.MetachainShardId} {
		mb := empty[destination]
		require.NotNil(t, mb)
		require.Equal(t, block.TxBlock, mb.Type)
		require.Equal(t, coordinator.SelfId(), mb.SenderShardID)
		require.Equal(t, destination, mb.ReceiverShardID)
		require.NotNil(t, mb.TxHashes)
		require.Empty(t, mb.TxHashes)
		require.Equal(t, ordinaryReserved, mb.Reserved)
	}

	// Independently retained ordinary DTO data, not produced by computation.
	tx := &transaction.Transaction{Nonce: 3, Value: big.NewInt(7), Data: []byte("ordinary label")}
	raw, err := m.Marshal(tx)
	require.NoError(t, err)
	hash := blake2b.NewBlake2b().Compute(string(raw))
	records.AddTransaction(hash, tx, coordinator.SelfId(), 0)
	snapshot := p.GetAllCurrentUsedTxs()
	require.Len(t, snapshot, 1)
	require.Same(t, tx, snapshot[string(hash)])

	source := &block.MiniBlock{Type: block.TxBlock, SenderShardID: coordinator.SelfId(),
		ReceiverShardID: 0, TxHashes: [][]byte{hash}, Reserved: ordinaryReserved}
	template := createEmptyMiniBlockFromMiniBlock(source)
	require.Equal(t, source.Type, template.Type)
	require.Equal(t, source.SenderShardID, template.SenderShardID)
	require.Equal(t, source.ReceiverShardID, template.ReceiverShardID)
	require.Equal(t, source.Reserved, template.Reserved)
	require.NotNil(t, template.TxHashes)
	require.Empty(t, template.TxHashes)
	require.Equal(t, [][]byte{hash}, source.TxHashes)
}

// Independent representation dependencies can be unavailable in an isolated
// local fixture. No malformed data, block validation or execution is used.
func TestQualF3SP218OrdinaryNativeRepresentationDependencies(t *testing.T) {
	m := &marshal.GogoProtoMarshalizer{}
	p := &rewardTxPreprocessor{basePreProcess: &basePreProcess{marshalizer: m}}
	got, err := p.CreateMarshalledData(nil)
	require.ErrorIs(t, err, process.ErrNilTxsForBlockHandler)
	require.Nil(t, got)

	coordinator, err := sharding.NewMultiShardCoordinator(2, 1)
	require.NoError(t, err)
	records, err := NewTxsForBlock(coordinator)
	require.NoError(t, err)
	reward := &rewardTx.RewardTx{Round: 4, Epoch: 2, Value: big.NewInt(13),
		RcvAddr: bytes.Repeat([]byte{0x31}, 32)}
	raw, err := m.Marshal(reward)
	require.NoError(t, err)
	hash := blake2b.NewBlake2b().Compute(string(raw))
	records.AddTransaction(hash, reward, core.MetachainShardId, coordinator.SelfId())
	p.rewardTxsForBlock = records
	p.basePreProcess.marshalizer = &marshallerMock.MarshalizerStub{
		MarshalCalled: func(obj interface{}) ([]byte, error) {
			require.Same(t, reward, obj)
			return nil, errors.New("ordinary local codec unavailable")
		},
	}
	got, err = p.CreateMarshalledData([][]byte{hash})
	require.ErrorIs(t, err, process.ErrMarshalWithoutSuccess)
	require.Nil(t, got)
	require.Same(t, reward, p.GetAllCurrentUsedTxs()[string(hash)])

	p.basePreProcess.marshalizer = m
	got, err = p.CreateMarshalledData([][]byte{hash})
	require.NoError(t, err)
	require.Equal(t, [][]byte{raw}, got)
}
