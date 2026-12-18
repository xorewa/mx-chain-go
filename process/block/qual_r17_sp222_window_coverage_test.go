package block

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/storage"
	dataRetrieverMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/pool"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	storeMocks "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

type r17NoWindowImport struct{}

func (*r17NoWindowImport) IsInterfaceNil() bool                        { return false }
func (*r17NoWindowImport) BeginBlock(data.HeaderHandler, []byte) error { return nil }
func (*r17NoWindowImport) EndBlock(bool)                               {}

func TestQualR17SP222NativeWindowSettledFrontier(t *testing.T) {
	bp := getDefaultBaseProcessor()
	mar := &marshal.GogoProtoMarshalizer{}
	bp.marshalizer = mar
	h := &block.HeaderV3{Nonce: 1, Round: 2, TimestampMs: 1000, LastExecutionResult: &block.ExecutionResultInfo{}}
	raw, err := mar.Marshal(h)
	require.NoError(t, err)
	hash := blake2b.NewBlake2b().Compute(string(raw))
	var settled data.HeaderHandler = h
	nonce := uint64(1)
	bp.forkDetector = &processMocks.ForkDetectorStub{GetHighestSettledBlockInfoCalled: func() (uint64, []byte) { return nonce, hash }}
	bp.dataPool = &dataRetrieverMock.PoolsHolderStub{HeadersCalled: func() dataRetriever.HeadersPool {
		return &pool.HeadersPoolStub{GetHeaderByHashCalled: func(key []byte) (data.HeaderHandler, error) {
			require.Equal(t, hash, key)
			if settled == nil {
				return nil, storage.ErrKeyNotFound
			}
			return settled, nil
		}}
	}}
	owner := &r17WindowOwner{}
	bp.drwaFinalityImport = &r17WindowImport{owner}
	require.NoError(t, bp.pinNativeWindow(owner, dataRetriever.BlockHeaderUnit, h, hash, raw))
	require.Len(t, owner.pins, 1)
	nonce = 2
	require.ErrorIs(t, bp.pinNativeWindow(owner, dataRetriever.BlockHeaderUnit, h, hash, raw), vm.ErrDRWAExecution)
	require.Len(t, owner.pins, 1)
	nonce = 1
	settled = &block.Header{Nonce: 1}
	require.NoError(t, bp.pinNativeWindow(owner, dataRetriever.BlockHeaderUnit, h, hash, raw))
	require.Len(t, owner.pins, 2)
	require.NoError(t, bp.pinNativeWindow(owner, dataRetriever.BlockHeaderUnit, settled, hash, nil))
	require.Len(t, owner.pins, 2)
	settled = h
	result := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: hash, HeaderNonce: 1, HeaderRound: 3}}
	require.ErrorIs(t, bp.pinNativeWindowExecutionResult(owner, result, nil), vm.ErrDRWAExecution)
	require.Len(t, owner.pins, 2)
	owner.failure = vm.ErrDRWAExecution
	bp.advanceNativeWindow(h, hash)
	// EXT-4: the owner's exact error is forwarded inside the save context.
	require.Equal(t, []error{&process.DRWANativeWindowFault{Operation: "advance settled window", SelfShard: bp.shardCoordinator.SelfId(),
		HeaderShard: 0, Epoch: 0, Round: 2, Nonce: 1, Err: vm.ErrDRWAExecution}}, owner.faults)
	bp.advanceNativeWindow(&block.Header{}, hash)
	require.Len(t, owner.faults, 1)
	settled = nil
	bp.store = &storeMocks.ChainStorerStub{GetCalled: func(dataRetriever.UnitType, []byte) ([]byte, error) { return nil, storage.ErrKeyNotFound }}
	require.ErrorIs(t, bp.pinNativeWindowExecutionResult(owner, result, nil), vm.ErrDRWAExecution)
	require.Len(t, owner.pins, 2)
	bp.drwaFinalityImport = &r17NoWindowImport{}
	require.Nil(t, bp.nativeWindowRetention())
	bp.drwaFinalityImport = nil
	bp.advanceNativeWindow(h, hash)
	require.Len(t, owner.faults, 1)
}
