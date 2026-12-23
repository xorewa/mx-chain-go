package processing

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa/headertime"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Each read below is of this node's own retained native record. The error
// must identify the failed codec call as well as retain the node-local class.
func TestQualY17WindowRetainedReadCauses(t *testing.T) {
	fault := errors.New("synthetic retained header decode fault")
	hasher := blake2b.NewBlake2b()
	realCodec := &marshal.GogoProtoMarshalizer{}
	header := &block.HeaderV3{ShardID: 0, Epoch: 1, Nonce: 2, Round: 4, TimestampMs: 1000,
		LastExecutionResult: &block.ExecutionResultInfo{}}
	raw, err := realCodec.Marshal(header)
	require.NoError(t, err)
	hash := hasher.Compute(string(raw))
	for _, name := range []string{"timestamp", "legacy pins", "advance frontier"} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			codec := &marshallerMock.MarshalizerStub{
				MarshalCalled: realCodec.Marshal,
				UnmarshalCalled: func(obj interface{}, data []byte) error {
					calls++
					if name == "advance frontier" && calls == 1 {
						return realCodec.Unmarshal(obj, data)
					}
					return fault
				},
			}
			source := &drwaFinalityEvidence{marshaller: codec, hasher: hasher,
				windowValidity: 596000, windowTimeFlags: qualWindowTimeFlags(),
				retention: &drwaFinalityEvidenceRetention{maxBytes: 8192}}
			pin := finalityEvidencePin{Unit: dataRetriever.BlockHeaderUnit, Epoch: 1, Hash: hash,
				Record: raw, Consumers: [][]byte{source.windowConsumer(hash)}}
			source.retention.entries = []finalityEvidencePin{pin}
			switch name {
			case "timestamp":
				_, err = source.windowTimestamp(pin)
			case "legacy pins":
				err = source.verifyLegacyWindowPins()
			case "advance frontier":
				shard := uint32(0)
				source.persistedRegistryShard = &shard
				err = source.advanceNativeWindow(header, hash)
			}
			require.ErrorIs(t, err, fault)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
			require.Positive(t, calls)
		})
	}
}

func TestQualY17NativeWindowReadLeaseCause(t *testing.T) {
	source := &drwaFinalityEvidence{}
	_, err := source.ReadNativeWindowRecord(dataRetriever.MetaBlockUnit, nil, nil, nil, nil, nil)
	require.ErrorIs(t, err, headertime.ErrInactiveHeaderTime)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
}

func TestQualY17SeparateWindowMissingRecordCause(t *testing.T) {
	owner := newQualT4Owner(t)
	node, err := claudeExt4Open(t, t.TempDir(), true)
	require.NoError(t, err)
	defer node.close()
	owner.source.windowStore = node.e.windowStore
	owner.source.windowValidity = 596000
	_, err = qualReadNativeWindowRecord(t, owner.source, dataRetriever.BlockHeaderUnit,
		owner.origin, owner.originHash, owner.origin, owner.originHash)
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
}

func TestQualY17WindowResultDecodeCause(t *testing.T) {
	fault := errors.New("synthetic retained result decode fault")
	hasher := blake2b.NewBlake2b()
	hash := hasher.Compute("retained result origin")
	header := &block.HeaderV3{ShardID: 0, Epoch: 1, Nonce: 2, Round: 4}
	calls := 0
	codec := &marshallerMock.MarshalizerStub{UnmarshalCalled: func(obj interface{}, _ []byte) error {
		calls++
		if calls == 1 {
			result, ok := obj.(*block.ExecutionResult)
			require.True(t, ok)
			result.BaseExecutionResult = &block.BaseExecutionResult{HeaderHash: hash, HeaderEpoch: 1,
				HeaderNonce: 2, HeaderRound: 4}
			return nil
		}
		return fault
	}}
	source := &drwaFinalityEvidence{marshaller: codec, hasher: hasher,
		retention: &drwaFinalityEvidenceRetention{maxBytes: 8192}}
	err := source.verifyWindowRecordWithin(dataRetriever.ExecutionResultsUnit, header, hash, []byte{1}, 8192)
	require.ErrorIs(t, err, fault)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.Equal(t, 2, calls)
}
