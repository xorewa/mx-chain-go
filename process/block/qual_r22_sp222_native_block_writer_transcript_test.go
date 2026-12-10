package block

import (
	"encoding/binary"
	"encoding/json"
	"math/big"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/storage"
	dataMocks "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/pool"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	storeMocks "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/stretchr/testify/require"
)

type r17NativeWrite struct {
	unit     dataRetriever.UnitType
	key, raw string
	epoch    uint32
}

// The identical native save-owner fixture is also compiled on the pinned
// upstream. The optional attachment is supplied only by candidate tests.
func r22NativeBlockWriterFixture(t *testing.T) (func(func(*baseProcessor)) []r17NativeWrite, []byte) {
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
	run := func(attach func(*baseProcessor)) []r17NativeWrite {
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
		if attach != nil {
			attach(bp)
		}
		bp.saveShardHeader(h, hash, raw)
		bp.saveMetaHeader(mh, mhash, mr)
		require.NoError(t, bp.saveExecutionResult(result))
		return writes
	}
	return run, hash
}

func writeR22NativeBlockWriterTranscript(t *testing.T, writes []r17NativeWrite) {
	t.Helper()
	path := os.Getenv("R22_SP222_NATIVE_BLOCK_WRITER_TRANSCRIPT")
	if path == "" {
		return
	}
	type record struct {
		Unit     uint8
		Key, Raw []byte
		Epoch    uint32
	}
	records := make([]record, 0, len(writes))
	for _, w := range writes {
		records = append(records, record{Unit: uint8(w.unit), Key: []byte(w.key), Raw: []byte(w.raw), Epoch: w.epoch})
	}
	encoded, err := json.Marshal(records)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, encoded, 0600))
}

func TestQualR22SP222NativeBlockWriterTranscript(t *testing.T) {
	run, _ := r22NativeBlockWriterFixture(t)
	writes := run(nil)
	require.Len(t, writes, 7)
	writeR22NativeBlockWriterTranscript(t, writes)
}
