package processing

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestQualR17SP222NativeWindowRetention(t *testing.T) {
	const validity = 596000 // selected synthetic Q2, owner entry 163.
	root := t.TempDir()
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	header := &block.HeaderV3{ShardID: 0, Nonce: 1, Round: 2, TimestampMs: 1000, LastExecutionResult: &block.ExecutionResultInfo{}}
	encode := func(v interface{}) []byte {
		raw, err := mar.Marshal(v)
		require.NoError(t, err)
		return raw
	}
	raw := encode(header)
	hash := hasher.Compute(string(raw))
	frontier := func(ts uint64) (data.HeaderHandler, []byte) {
		h := &block.HeaderV3{ShardID: 0, Nonce: 150, Round: 151, TimestampMs: ts, LastExecutionResult: &block.ExecutionResultInfo{}}
		return h, hasher.Compute(string(encode(h)))
	}
	open := func(fresh bool) (*drwaFinalityEvidence, dataRetriever.StorageService) {
		service := dataRetriever.NewChainStorer()
		pins, err := openDRWAFinalityEvidenceRetention(service, root, qualEvidenceDBConfig(), hasher.Size(), qualEvidenceLimits(), fresh)
		require.NoError(t, err)
		return &drwaFinalityEvidence{marshaller: mar, hasher: hasher, retention: pins, windowValidity: validity, windowTimeFlags: qualWindowTimeFlags()}, service
	}
	source, service := open(true)
	require.NotNil(t, source.NativeWindowRetention())
	records := []struct {
		unit dataRetriever.UnitType
		raw  []byte
	}{
		{dataRetriever.BlockHeaderUnit, raw},
		{dataRetriever.ProofsUnit, encode(&block.HeaderProof{HeaderHash: hash, HeaderNonce: 1, HeaderRound: 2})},
		{dataRetriever.ExecutionResultsUnit, encode(&block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: hash, HeaderNonce: 1, HeaderRound: 2}})},
	}
	for _, r := range records {
		storer, handler := qualEvidenceNativeStorer(t, root, r.unit, 0)
		service.AddStorer(r.unit, storer)
		require.NoError(t, source.PinNativeWindowRecord(r.unit, header, hash, r.raw, nil, nil))
		require.NoError(t, storer.PutInEpoch(hash, r.raw, 0))
		ordinary := hasher.Compute("ordinary native record")
		require.NoError(t, storer.PutInEpoch(ordinary, []byte("ordinary"), 0))
		for ep := uint32(1); ep <= 4; ep++ {
			handler.EpochStartAction(&block.Header{Epoch: ep})
			next := filepath.Join(root, r.unit.String(), fmt.Sprint(ep+1), "CURRENT")
			require.Eventually(t, func() bool { _, err := os.Stat(next); return err == nil }, 3*time.Second, 10*time.Millisecond)
		}
		storer.ClearCache()
		_, err := storer.GetFromEpoch(ordinary, 0)
		require.Error(t, err)
		_, err = storer.GetFromEpoch(hash, 0)
		require.Error(t, err, "ordinary epoch copy pruned; retention remains")
	}
	// An independent consumer outlives the certificate window.
	consumer := hasher.Compute("independent retained consumer")
	require.NoError(t, source.RetainNativeRecord(dataRetriever.BlockHeaderUnit, 0, 0, hash, raw, consumer))
	edge, edgeHash := frontier(header.TimestampMs + validity)
	require.NoError(t, source.AdvanceNativeWindow(edge, edgeHash))
	for _, r := range records {
		got, err := qualReadNativeWindowRecord(t, source, r.unit, header, hash, edge, edgeHash)
		require.NoError(t, err)
		require.Equal(t, r.raw, got)
	}
	require.NoError(t, service.CloseAll())
	source, service = open(false)
	defer func() { require.NoError(t, service.CloseAll()) }()
	for _, r := range records {
		got, err := qualReadNativeWindowRecord(t, source, r.unit, header, hash, edge, edgeHash)
		require.NoError(t, err)
		require.Equal(t, r.raw, got)
	}
	// First millisecond after the inclusive boundary releases only window pins.
	expired, expiredHash := frontier(header.TimestampMs + validity + 1)
	require.NoError(t, source.AdvanceNativeWindow(expired, expiredHash))
	for _, r := range records {
		_, err := qualReadNativeWindowRecord(t, source, r.unit, header, hash, expired, expiredHash)
		require.ErrorIs(t, err, drwa.ErrRetainedMetaOutsideWindow)
		_, err = qualReadNativeWindowRecord(t, source, r.unit, header, hash, edge, edgeHash)
		require.ErrorIs(t, err, vm.ErrDRWAExecution)
	}
	got, err := source.retention.read(dataRetriever.BlockHeaderUnit, 0, hash)
	require.NoError(t, err)
	require.Equal(t, raw, got)
	_, err = source.retention.read(dataRetriever.ProofsUnit, 0, hash)
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
	// A late save of an already expired item does not resurrect its pin.
	require.NoError(t, source.PinNativeWindowRecord(dataRetriever.ProofsUnit, header, hash, records[1].raw, expired, expiredHash))
	_, err = source.retention.read(dataRetriever.ProofsUnit, 0, hash)
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
}

func TestQualR17SP222WindowRefusals(t *testing.T) {
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	service := dataRetriever.NewChainStorer()
	pins, err := openDRWAFinalityEvidenceRetention(service, t.TempDir(), qualEvidenceDBConfig(), hasher.Size(), qualEvidenceLimits(), true)
	require.NoError(t, err)
	defer func() { require.NoError(t, service.CloseAll()) }()
	source := &drwaFinalityEvidence{marshaller: mar, hasher: hasher, retention: pins, windowValidity: 596000, windowTimeFlags: qualWindowTimeFlags()}
	header := &block.MetaBlockV3{Nonce: 3, Round: 4, TimestampMs: 1000, LastExecutionResult: &block.MetaExecutionResultInfo{}}
	raw, err := mar.Marshal(header)
	require.NoError(t, err)
	hash := hasher.Compute(string(raw))
	_, err = qualReadNativeWindowRecord(t, source, dataRetriever.MetaBlockUnit, header, hash, header, hash)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.ErrorIs(t, source.PinNativeWindowRecord(dataRetriever.MetaBlockUnit, header, hash, []byte("different"), nil, nil), vm.ErrDRWAExecution)
	require.ErrorIs(t, source.PinNativeWindowRecord(dataRetriever.MetaBlockUnit, header, hasher.Compute("different"), raw, nil, nil), vm.ErrDRWAExecution)
	require.ErrorIs(t, source.PinNativeWindowRecord(dataRetriever.BlockHeaderUnit, header, hash, raw, nil, nil), vm.ErrDRWAExecution)
	require.Empty(t, pins.entries)
	require.NoError(t, source.PinNativeWindowRecord(dataRetriever.MetaBlockUnit, header, hash, raw, nil, nil))
	got, err := qualReadNativeWindowRecord(t, source, dataRetriever.MetaBlockUnit, header, hash, header, hash)
	require.NoError(t, err)
	require.Equal(t, raw, got)
	source.RecordNativeWindowFault(storage.ErrKeyNotFound)
	_, err = qualReadNativeWindowRecord(t, source, dataRetriever.MetaBlockUnit, header, hash, header, hash)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
}
