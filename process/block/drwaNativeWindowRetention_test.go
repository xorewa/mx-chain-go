package block

import (
	"encoding/binary"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/storage"
	dataMocks "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/pool"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	storeMocks "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

type r17NativeWrite struct {
	unit     dataRetriever.UnitType
	key, raw string
	epoch    uint32
}

type r17WindowOwner struct {
	pins    []r17NativeWrite
	faults  []error
	failure error
}

func (o *r17WindowOwner) PinNativeWindowRecord(unit dataRetriever.UnitType, h data.HeaderHandler, hash, raw []byte, _ data.HeaderHandler, _ []byte) error {
	o.pins = append(o.pins, r17NativeWrite{unit, string(hash), string(raw), h.GetEpoch()})
	return o.failure
}
func (o *r17WindowOwner) AdvanceNativeWindow(data.HeaderHandler, []byte) error { return o.failure }
func (o *r17WindowOwner) RecordNativeWindowFault(err error)                    { o.faults = append(o.faults, err) }

type r17WindowImport struct{ owner *r17WindowOwner }

func (i *r17WindowImport) BeginBlock(data.HeaderHandler, []byte) error              { return nil }
func (i *r17WindowImport) EndBlock(bool)                                            {}
func (i *r17WindowImport) IsInterfaceNil() bool                                     { return i == nil }
func (i *r17WindowImport) NativeWindowRetention() process.DRWANativeWindowRetention { return i.owner }

func TestQualR17SP222NativeWindowWriterBinding(t *testing.T) {
	mar := &marshal.GogoProtoMarshalizer{}
	hasher := blake2b.NewBlake2b()
	encode := func(v interface{}) []byte { raw, err := mar.Marshal(v); require.NoError(t, err); return raw }
	h := &block.HeaderV3{Nonce: 1, Round: 2, TimestampMs: 1000, LastExecutionResult: &block.ExecutionResultInfo{}}
	mh := &block.MetaBlockV3{Nonce: 1, Round: 2, TimestampMs: 1000, LastExecutionResult: &block.MetaExecutionResultInfo{}}
	raw, mr := encode(h), encode(mh)
	hash, mhash := hasher.Compute(string(raw)), hasher.Compute(string(mr))
	result := &block.ExecutionResult{
		BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: hash, HeaderNonce: 1, HeaderRound: 2, GasUsed: 13},
		AccumulatedFees:     big.NewInt(31), DeveloperFees: big.NewInt(3),
	}
	proof := func(shard uint32, key []byte) data.HeaderProofHandler {
		return &block.HeaderProof{HeaderHash: key, HeaderShardId: shard, HeaderNonce: 1, HeaderRound: 2}
	}
	run := func(owner *r17WindowOwner) []r17NativeWrite {
		bp := getDefaultBaseProcessor()
		bp.marshalizer = mar
		bp.uint64Converter = &mock.Uint64ByteSliceConverterMock{ToByteSliceCalled: func(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }}
		flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.AndromedaFlag, common.SupernovaFlag)
		flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.AndromedaFlag }
		bp.enableEpochsHandler = flags
		bp.proofsPool = &dataMocks.ProofsPoolMock{GetProofCalled: func(shard uint32, key []byte) (data.HeaderProofHandler, error) { return proof(shard, key), nil }}
		bp.forkDetector = &processMocks.ForkDetectorStub{GetHighestSettledBlockInfoCalled: func() (uint64, []byte) { return 0, nil }}
		bp.dataPool = &dataMocks.PoolsHolderStub{HeadersCalled: func() dataRetriever.HeadersPool {
			return &pool.HeadersPoolStub{GetHeaderByHashCalled: func(key []byte) (data.HeaderHandler, error) { require.Equal(t, hash, key); return h, nil }}
		}}
		var writes []r17NativeWrite
		bp.store = &storeMocks.ChainStorerStub{
			PutCalled: func(unit dataRetriever.UnitType, key, value []byte) error {
				writes = append(writes, r17NativeWrite{unit, string(key), string(value), 0})
				return nil
			},
			GetStorerCalled: func(unit dataRetriever.UnitType) (storage.Storer, error) {
				require.Equal(t, dataRetriever.ExecutionResultsUnit, unit)
				return &storeMocks.StorerStub{PutInEpochCalled: func(key, value []byte, epoch uint32) error {
					writes = append(writes, r17NativeWrite{unit, string(key), string(value), epoch})
					return nil
				}}, nil
			},
		}
		if owner != nil {
			bp.drwaFinalityImport = &r17WindowImport{owner}
		}
		bp.saveShardHeader(h, hash, raw)
		bp.saveMetaHeader(mh, mhash, mr)
		require.NoError(t, bp.saveExecutionResult(result))
		return writes
	}
	ordinary := run(nil)
	require.Len(t, ordinary, 7)
	owner := &r17WindowOwner{}
	require.Equal(t, ordinary, run(owner))
	require.Equal(t, []r17NativeWrite{ordinary[1], ordinary[2], ordinary[4], ordinary[5], ordinary[6]}, owner.pins)
	require.Empty(t, owner.faults)
	// Ordinary fixture fees must traverse the real save owner unchanged, both
	// into the native epoch writer and into the retention capability.
	for _, write := range []r17NativeWrite{ordinary[6], owner.pins[4]} {
		require.Equal(t, dataRetriever.ExecutionResultsUnit, write.unit)
		require.Equal(t, string(hash), write.key)
		decoded := &block.ExecutionResult{}
		require.NoError(t, mar.Unmarshal(decoded, []byte(write.raw)))
		require.Equal(t, big.NewInt(31), decoded.AccumulatedFees)
		require.Equal(t, big.NewInt(3), decoded.DeveloperFees)
		require.Equal(t, uint64(13), decoded.GetGasUsed())
	}
	faulty := &r17WindowOwner{failure: vm.ErrDRWAExecution}
	require.Equal(t, ordinary, run(faulty))
	require.Len(t, faulty.faults, 5)
	for _, err := range faulty.faults {
		require.ErrorIs(t, err, vm.ErrDRWAExecution)
	}
}
