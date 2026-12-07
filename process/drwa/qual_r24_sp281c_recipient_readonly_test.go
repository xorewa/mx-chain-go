package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	pools "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Real ordinary pool readback only. The fixture supplies no executing B, M/H/S
// proof, receipt, or source authorization, and never invokes a value writer.
func TestQualR24SP281CRecipientNativePoolReadback(t *testing.T) {
	codec, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	const producer, consumer = uint32(0), uint32(1)
	native := pools.CreatePoolsHolder(2, consumer)
	t.Cleanup(func() { require.NoError(t, native.Close()) })
	f := &FinalityImport{args: ArgsFinalityImport{RecipientPools: native, Marshaller: codec, Hasher: hasher, SelfShardID: consumer}}
	tx := &transaction.Transaction{SndAddr: bytes.Repeat([]byte{2}, 32), RcvAddr: bytes.Repeat([]byte{1}, 32), Value: big.NewInt(1)}
	result := &smartContractResult.SmartContractResult{SndAddr: tx.SndAddr, RcvAddr: tx.RcvAddr, Value: big.NewInt(1), Data: []byte("ordinary")}
	shardCache := process.ShardCacherIdentifier(producer, consumer)
	for _, v := range []struct {
		kind  block.Type
		value interface{}
		size  int
	}{
		{block.TxBlock, tx, tx.Size()},
		{block.SmartContractResultBlock, result, result.Size()},
	} {
		raw, err := codec.Marshal(v.value)
		require.NoError(t, err)
		hash := hasher.Compute(string(raw))
		got, err := f.recipientNativeMemberBytes(producer, consumer, hash, v.kind, len(raw)+32)
		require.ErrorIs(t, err, ErrFinalityImport)
		require.Nil(t, got)
		if v.kind == block.TxBlock {
			native.Transactions().AddData(hash, v.value, v.size, shardCache)
		} else {
			native.UnsignedTransactions().AddData(hash, v.value, v.size, shardCache)
		}
		got, err = f.recipientNativeMemberBytes(producer, consumer, hash, v.kind, 0)
		require.ErrorIs(t, err, ErrFinalityImport)
		require.Nil(t, got)
		got, err = f.recipientNativeMemberBytes(producer, consumer, hash, v.kind, len(raw))
		require.NoError(t, err)
		require.Equal(t, raw, got)
		got[0] ^= 1
		again, err := f.recipientNativeMemberBytes(producer, consumer, hash, v.kind, len(raw))
		require.NoError(t, err)
		require.Equal(t, raw, again)

		mini := &block.MiniBlock{SenderShardID: producer, ReceiverShardID: consumer, Type: v.kind, TxHashes: [][]byte{hash}}
		miniRaw, err := codec.Marshal(mini)
		require.NoError(t, err)
		miniHash := hasher.Compute(string(miniRaw))
		header := &block.HeaderV3{MiniBlockHeaders: []block.MiniBlockHeader{{Hash: miniHash, TxCount: 1, Type: v.kind, SenderShardID: producer, ReceiverShardID: consumer}}}
		remaining := 4096
		h, body, _, _, err := f.recipientNativeMiniBlock(header, producer, consumer, hash, v.kind, &remaining)
		require.ErrorIs(t, err, ErrFinalityImport)
		require.Nil(t, h)
		require.Nil(t, body)
		native.MiniBlocks().Put(miniHash, mini, mini.Size())
		remaining = 4096
		h, body, index, count, err := f.recipientNativeMiniBlock(header, producer, consumer, hash, v.kind, &remaining)
		require.NoError(t, err)
		require.Equal(t, miniHash, h)
		require.Equal(t, miniRaw, body)
		require.Zero(t, index)
		require.Equal(t, uint32(1), count)
		require.Equal(t, 4096-len(miniHash)-len(miniRaw), remaining)
		// A header whose ordinary descriptor disagrees with the retained
		// body's item count cannot describe that body.
		wrongCount := &block.HeaderV3{MiniBlockHeaders: []block.MiniBlockHeader{{Hash: miniHash, TxCount: 2, Type: v.kind, SenderShardID: producer, ReceiverShardID: consumer}}}
		remaining = 4096
		h, body, _, _, err = f.recipientNativeMiniBlock(wrongCount, producer, consumer, hash, v.kind, &remaining)
		require.ErrorIs(t, err, ErrFinalityImport)
		require.Nil(t, h)
		require.Nil(t, body)
		if v.kind == block.TxBlock {
			remaining = 4096
			h, body, index, count, err = f.recipientOriginalMiniBlock(header, producer, consumer, hash, &remaining)
			require.NoError(t, err)
			require.Equal(t, miniHash, h)
			require.Equal(t, miniRaw, body)
			require.Zero(t, index)
			require.Equal(t, uint32(1), count)
		}
		// An ordinary header without the relevant shard descriptor and an
		// ordinary unlisted item must not invent pool membership.
		remaining = 4096
		h, body, _, _, err = f.recipientNativeMiniBlock(&block.HeaderV3{}, producer, consumer, hash, v.kind, &remaining)
		require.ErrorIs(t, err, ErrFinalityImport)
		require.Nil(t, h)
		require.Nil(t, body)
		remaining = 4096
		h, body, _, _, err = f.recipientNativeMiniBlock(header, producer, consumer, hasher.Compute("ordinary unlisted member"), v.kind, &remaining)
		require.ErrorIs(t, err, ErrFinalityImport)
		require.Nil(t, h)
		require.Nil(t, body)
		remaining = 0
		h, body, _, _, err = f.recipientNativeMiniBlock(header, producer, consumer, hash, v.kind, &remaining)
		require.ErrorIs(t, err, ErrFinalityImport)
		require.Nil(t, h)
		require.Nil(t, body)
	}
	remaining := 4096
	h, body, _, _, err := f.recipientNativeMiniBlock(&block.HeaderV3{}, producer, consumer, nil, block.PeerBlock, &remaining)
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Nil(t, h)
	require.Nil(t, body)
	got, err := f.recipientNativeMemberBytes(producer, consumer, nil, block.PeerBlock, 1)
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Nil(t, got)
	coord, err := sharding.NewMultiShardCoordinator(2, consumer)
	require.NoError(t, err)
	membership, err := f.readRecipientNativeOriginal(coord, producer, make([]byte, hasher.Size()))
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Nil(t, membership)
	item, err := f.readRecipientSourceItem(nil, nil, nil, AccountItemWitness{})
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Nil(t, item)
	origin, _, _, err := recipientSourceProjection(nil, producer, consumer, nil, 0)
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Nil(t, origin)
	remaining = 10
	carrier, err := f.recipientSourceCarrier(&block.MetaBlockV3{}, producer, nil, &remaining)
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Nil(t, carrier)
	require.Equal(t, 10, remaining)
	require.False(t, recipientCharge(&remaining, nil))
	require.Equal(t, 10, remaining)
	require.True(t, recipientCharge(&remaining, []byte("ordinary")))
	require.Equal(t, 2, remaining)
	require.False(t, recipientCharge(&remaining, []byte("long")))
	require.Equal(t, 2, remaining)

}

// Empty independent owner inputs stay unavailable; no admission or effect.
// Comparisons of detached DTOs are not a selection of runtime policy values.
func TestQualR24SP281CRecipientUnavailableOwners(t *testing.T) {
	var owner *NativeDirectHolderOwner
	out, err := owner.ExecuteDestinationSettlement(nil, nil, nil, 0, nil, nil)
	require.Error(t, err)
	require.Nil(t, out)
	var absentImport *FinalityImport
	membership, err := absentImport.readRecipientNativeOriginal(nil, 0, nil)
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Nil(t, membership)
	item, err := absentImport.readRecipientSourceItem(nil, nil, nil, AccountItemWitness{})
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Nil(t, item)
	var absent *recipientNativeOriginal
	binding, err := absent.decodeSourceEffect(nil, nil, nil, nil, nil, nil)
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Nil(t, binding)
	require.False(t, absent.bindsPendingSourceReceipt(nil, nil, nil))
	require.False(t, absent.bindsSourceEffect(nil, nil, nil, nativeValidation.NativeValidationSource{}, nil, nil, nil))
	var gate *nativeRecipientSettlementGate
	selected, err := gate.Classify(core.BuiltInFunctionESDTTransfer, nil)
	require.ErrorIs(t, err, errDirectHolderRoute)
	require.False(t, selected)
	gate = &nativeRecipientSettlementGate{}
	selected, err = gate.Classify(core.BuiltInFunctionESDTTransfer, [][]byte{[]byte("ORDINARY-abcdef")})
	require.ErrorIs(t, err, errDirectHolderRoute)
	require.False(t, selected)
	gate.selected.token = []byte("ORDINARY-abcdef")
	selected, err = gate.Classify(core.BuiltInFunctionESDTTransfer, [][]byte{gate.selected.token})
	require.NoError(t, err)
	require.True(t, selected) // classification only
	require.ErrorIs(t, gate.CheckTransfer(core.BuiltInFunctionESDTTransfer, nil, &vmcommon.ParsedESDTTransfers{}, nil), errDirectHolderRoute)
	require.ErrorIs(t, gate.verifyOwnedRestrictions(), errDirectHolderRoute)
	require.ErrorIs(t, gate.verifyRestrictions(), errDirectHolderRoute)
	version := core.TrieNodeVersion(0)
	a := nativeRecipientCurrentBinding{epoch: 1, hash: []byte("a"), dependencies: []byte("b"), position: positionTransferBinding{epoch: 1, token: []byte("ordinary"), cebHash: []byte("a"), leafVersion: &version}}
	b := a
	require.True(t, sameRecipientCurrentBinding(a, b))
	b.dependencies = []byte("other")
	require.False(t, sameRecipientCurrentBinding(a, b))
	b = a
	b.position.leafVersion = nil
	require.False(t, sameRecipientCurrentBinding(a, b))
}

func TestQualR24SP281CRecipientUnavailableNativePoolsAndProjection(t *testing.T) {
	hasher, codec := blake2b.NewBlake2b(), &marshal.GogoProtoMarshalizer{}
	hash := hasher.Compute("ordinary missing pool value")
	const source, destination = uint32(0), uint32(1)
	empty := &pools.PoolsHolderStub{
		TransactionsCalled:         func() dataRetriever.ShardedDataCacherNotifier { return nil },
		UnsignedTransactionsCalled: func() dataRetriever.ShardedDataCacherNotifier { return nil },
		MiniBlocksCalled:           func() storage.Cacher { return nil },
	}
	withoutCache := &testscommon.ShardedDataStub{ShardDataStoreCalled: func(string) storage.Cacher { return nil }}
	for _, holder := range []*pools.PoolsHolderStub{empty, {
		TransactionsCalled:         func() dataRetriever.ShardedDataCacherNotifier { return withoutCache },
		UnsignedTransactionsCalled: func() dataRetriever.ShardedDataCacherNotifier { return withoutCache },
		MiniBlocksCalled:           func() storage.Cacher { return nil },
	}} {
		f := &FinalityImport{args: ArgsFinalityImport{RecipientPools: holder, Hasher: hasher, Marshaller: codec}}
		for _, kind := range []block.Type{block.TxBlock, block.SmartContractResultBlock} {
			raw, e := f.recipientNativeMemberBytes(source, destination, hash, kind, 1024)
			require.ErrorIs(t, e, ErrFinalityImport)
			require.Nil(t, raw)
		}
		remaining := 1024
		h, raw, _, _, e := f.recipientNativeMiniBlock(&block.HeaderV3{}, source, destination, hash, block.TxBlock, &remaining)
		require.ErrorIs(t, e, ErrFinalityImport)
		require.Nil(t, h)
		require.Nil(t, raw)
		require.Equal(t, 1024, remaining)
	}
	for _, v := range []struct {
		chain []*finalityHeader
		kind  block.Type
	}{
		{nil, block.PeerBlock},
		{[]*finalityHeader{{header: &block.Header{}}}, block.TxBlock},
		{[]*finalityHeader{{header: &block.MetaBlockV3{}}}, block.TxBlock},
	} {
		origin, _, _, e := recipientSourceProjectionOfKind(v.chain, source, destination, hash, 1, v.kind)
		require.ErrorIs(t, e, ErrFinalityImport)
		require.Nil(t, origin)
	}
}
