package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestQualR17SP222NativeWindowMetaResultAndFault(t *testing.T) {
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	service := dataRetriever.NewChainStorer()
	pins, err := openDRWAFinalityEvidenceRetention(service, t.TempDir(), qualEvidenceDBConfig(), hasher.Size(), qualEvidenceLimits(), true)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, service.CloseAll()) })
	source := &drwaFinalityEvidence{marshaller: mar, hasher: hasher, retention: pins, windowTimeFlags: qualWindowTimeFlags()}
	require.Nil(t, source.NativeWindowRetention())
	source.windowValidity = 596000 // same labelled Q2 synthetic validity as retained-window qualification
	require.Same(t, source, source.NativeWindowRetention())
	encode := func(v interface{}) []byte {
		raw, err := mar.Marshal(v)
		require.NoError(t, err)
		return raw
	}
	h := &block.MetaBlockV3{Nonce: 2, Round: 4, Epoch: 1, TimestampMs: 1000, LastExecutionResult: &block.MetaExecutionResultInfo{}}
	raw := encode(h)
	hash := hasher.Compute(string(raw))
	// A missing record is unavailable even if its header is known.
	_, err = source.RetainedMetaHeader(hash)
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
	require.ErrorIs(t, source.AdvanceNativeWindow(&block.MetaBlockV3{}, nil), vm.ErrDRWAExecution)
	require.NoError(t, source.PinNativeWindowRecord(dataRetriever.MetaBlockUnit, h, hash, raw, nil, nil))
	result := &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: hash, HeaderEpoch: 1, HeaderNonce: 2, HeaderRound: 4,
	}}}
	resultRaw := encode(result)
	require.NoError(t, source.PinNativeWindowRecord(dataRetriever.ExecutionResultsUnit, h, hash, resultRaw, nil, nil))
	proof := &block.HeaderProof{HeaderHash: hash, HeaderShardId: core.MetachainShardId, HeaderEpoch: 1, HeaderNonce: 2, HeaderRound: 4}
	require.NoError(t, source.PinNativeWindowRecord(dataRetriever.ProofsUnit, h, hash, encode(proof), nil, nil))
	got, err := source.RetainedMetaHeader(hash)
	require.NoError(t, err)
	require.Equal(t, raw, got)
	got, err = qualReadNativeWindowRecord(t, source, dataRetriever.ExecutionResultsUnit, h, hash, h, hash)
	require.NoError(t, err)
	require.Equal(t, resultRaw, got)
	_, err = pins.readWindow(dataRetriever.ExecutionResultsUnit, 0, hash, source.windowConsumer(hash))
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	older := &block.MetaBlockV3{Nonce: 1, Round: 2, TimestampMs: 900, LastExecutionResult: &block.MetaExecutionResultInfo{}}
	olderHash := hasher.Compute(string(encode(older)))
	_, err = qualReadNativeWindowRecord(t, source, dataRetriever.ExecutionResultsUnit, h, hash, older, olderHash)
	require.ErrorIs(t, err, drwa.ErrRetainedMetaOutsideWindow)
	require.NoError(t, source.AdvanceNativeWindow(h, hash))
	require.NoError(t, source.AdvanceNativeWindow(older, olderHash))
	require.Equal(t, h.TimestampMs, source.windowFrontier)
	// No owner may use an incomplete header/result, or retain a pin when the
	// native durable store reports an outage.
	_, err = qualReadNativeWindowRecord(t, source, dataRetriever.MetaBlockUnit, nil, nil, h, hash)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	_, err = qualReadNativeWindowRecord(t, source, dataRetriever.MetaBlockUnit, h, hash, nil, nil)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.ErrorIs(t, source.PinNativeWindowRecord(dataRetriever.ProofsUnit, h, hash, nil, nil, nil), vm.ErrDRWAExecution)
	require.ErrorIs(t, source.PinNativeWindowRecord(dataRetriever.ProofsUnit, h, hash, encode(proof), &block.MetaBlockV3{}, nil), vm.ErrDRWAExecution)
	// A locally incomplete writer record has lost its header round.
	incompleteProof := *proof
	incompleteProof.HeaderRound = 0
	require.ErrorIs(t, source.PinNativeWindowRecord(dataRetriever.ProofsUnit, h, hash, encode(&incompleteProof), nil, nil), vm.ErrDRWAExecution)
	incompleteResult := &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: hash, HeaderEpoch: 1, HeaderNonce: 2,
	}}}
	require.ErrorIs(t, source.PinNativeWindowRecord(dataRetriever.ExecutionResultsUnit, h, hash, encode(incompleteResult), nil, nil), vm.ErrDRWAExecution)
	_, err = source.windowTimestamp(finalityEvidencePin{Unit: dataRetriever.MetaBlockUnit, Hash: hash})
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	_, err = source.windowTimestamp(finalityEvidencePin{Unit: dataRetriever.MetaBlockUnit, Hash: hash, Record: []byte{0xff}})
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	_, err = source.windowTimestamp(finalityEvidencePin{Unit: dataRetriever.MetaBlockUnit, Hash: hash, Record: encode(older)})
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	pins.failure = storage.ErrKeyNotFound
	require.ErrorIs(t, source.PinNativeWindowRecord(dataRetriever.MetaBlockUnit, h, hash, raw, nil, nil), vm.ErrDRWAExecution)
	_, err = qualReadNativeWindowRecord(t, source, dataRetriever.MetaBlockUnit, h, hash, h, hash)
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
	pins.failure = nil
	source.RecordNativeWindowFault(storage.ErrKeyNotFound)
	_, err = source.RetainedMetaHeader(hash)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
}
