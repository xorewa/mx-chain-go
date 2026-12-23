package processing

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

type y10SelectedMetaContextStoreFault struct {
	storage.Storer
	readKey, writeKey []byte
	failure           error
}

func (s *y10SelectedMetaContextStoreFault) Get(key []byte) ([]byte, error) {
	if bytes.Equal(key, s.readKey) {
		return nil, s.failure
	}
	return s.Storer.Get(key)
}

func (s *y10SelectedMetaContextStoreFault) Put(key, value []byte) error {
	if bytes.Equal(key, s.writeKey) {
		return s.failure
	}
	return s.Storer.Put(key, value)
}

func TestC2JCanonicalInitialPredecessorStorageCap(t *testing.T) {
	var absent *processComponentsFactory
	require.Zero(t, absent.drwaSelectedMetaStorageCap(1000))
	factory := &processComponentsFactory{drwaInitialProgrammeStartup: &config.DRWAInitialProgrammeStartup{
		Limits: config.DRWAInitialProgrammeLimits{AggregateBytes: 900, RetainedBytes: 700},
	}}
	require.Equal(t, 700, factory.drwaSelectedMetaStorageCap(1000))
	require.Equal(t, 500, factory.drwaSelectedMetaStorageCap(500))
	require.Zero(t, factory.drwaSelectedMetaStorageCap(0))
}

func TestC2JCanonicalInitialPredecessorRecordGuards(t *testing.T) {
	hasher := blake2b.NewBlake2b()
	unit := testscommon.CreateMemUnit()
	retention, err := newDRWAFinalityEvidenceRetention(unit, hasher.Size(), 20, 4096, true)
	require.NoError(t, err)
	history := &selectedMetaContextHistory{retention: retention, maxBytes: 4096}
	record := selectedMetaContextRecord{Block: hasher.Compute("block"), Parent: hasher.Compute("parent"),
		Pre: hasher.Compute("pre"), Post: hasher.Compute("post"), Genesis: hasher.Compute("genesis"),
		Domain: []byte("network domain"), Shard: 1, PreNonce: 3, PostNonce: 4}
	require.ErrorIs(t, (*selectedMetaContextHistory)(nil).prepare(record), drwa.ErrFinalityImport)
	require.ErrorIs(t, (*selectedMetaContextHistory)(nil).complete(record.Block, record.Parent, record.Post), drwa.ErrFinalityImport)
	_, err = (*selectedMetaContextHistory)(nil).read(record.Block, record.Parent, record.Shard)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	_, _, err = (*selectedMetaContextHistory)(nil).snapshot()
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	bad := record
	bad.Post = nil
	require.ErrorIs(t, history.prepare(bad), drwa.ErrFinalityImport)
	bad = record
	bad.Complete = true
	require.ErrorIs(t, history.prepare(bad), drwa.ErrFinalityImport,
		"only the native completion callback may publish a complete observation")
	require.NoError(t, history.prepare(record))
	require.NoError(t, history.prepare(record), "exact repeated prepare is idempotent")
	bad = record
	bad.Pre = hasher.Compute("stale predecessor")
	require.ErrorIs(t, history.prepare(bad), drwa.ErrFinalityImport)
	_, err = history.read(record.Block, record.Parent, record.Shard)
	require.ErrorIs(t, err, drwa.ErrFinalityImport, "a prepared record cannot authorize a read")
	require.ErrorIs(t, history.complete(hasher.Compute("absent"), record.Parent, record.Post), drwa.ErrFinalityImport)
	require.ErrorIs(t, history.complete(record.Block, hasher.Compute("wrong parent"), record.Post), drwa.ErrFinalityImport)
	require.ErrorIs(t, history.complete(record.Block, record.Parent, hasher.Compute("wrong post")), drwa.ErrFinalityImport)
	require.NoError(t, history.complete(record.Block, record.Parent, record.Post))
	require.NoError(t, history.complete(record.Block, record.Parent, record.Post), "exact repeated completion is idempotent")
	got, err := history.read(record.Block, record.Parent, record.Shard)
	require.NoError(t, err)
	require.True(t, got.Complete)
	_, err = history.read(record.Block, hasher.Compute("wrong parent"), record.Shard)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	_, err = history.read(record.Block, record.Parent, record.Shard+1)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	_, err = history.read(hasher.Compute("absent"), record.Parent, record.Shard)
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
	records, size, err := history.snapshot()
	require.NoError(t, err)
	require.Len(t, records, 1)
	require.Positive(t, size)

	encoded, err := json.Marshal(records)
	require.NoError(t, err)
	require.NoError(t, retention.store.Put([]byte(selectedMetaReplayKey), []byte{1}))
	sharedCap := &selectedMetaContextHistory{retention: retention, maxBytes: len(encoded)}
	_, err = sharedCap.load()
	require.ErrorIs(t, err, drwa.ErrFinalityImport, "the two local records share the retained-byte cap")
	require.ErrorIs(t, sharedCap.save(records), drwa.ErrFinalityImport)
	require.NoError(t, retention.store.Remove([]byte(selectedMetaReplayKey)))
	require.NoError(t, retention.store.Put([]byte(selectedMetaContextKey), []byte("{")))
	_, _, err = history.snapshot()
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.ErrorIs(t, history.prepare(record), drwa.ErrFinalityImport)
	require.ErrorIs(t, history.complete(record.Block, record.Parent, record.Post), drwa.ErrFinalityImport)
	_, err = history.read(record.Block, record.Parent, record.Shard)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.NoError(t, retention.store.Put([]byte(selectedMetaContextKey), encoded))
	tiny := &selectedMetaContextHistory{retention: retention, maxBytes: len(encoded) - 1}
	_, _, err = tiny.snapshot()
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.ErrorIs(t, tiny.save(records), drwa.ErrFinalityImport)
	require.NoError(t, retention.store.Remove([]byte(selectedMetaContextKey)))
	empty, err := history.load()
	require.NoError(t, err)
	require.Empty(t, empty)
	originalStore := retention.store
	storeFault := errors.New("selected meta local store unavailable")
	for _, tc := range []struct {
		name              string
		readKey, writeKey []byte
	}{
		{"replay auxiliary read", []byte(selectedMetaReplayKey), nil},
		{"context write", nil, []byte(selectedMetaContextKey)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer func() { retention.store = originalStore }()
			retention.store = &y10SelectedMetaContextStoreFault{Storer: originalStore,
				readKey: tc.readKey, writeKey: tc.writeKey, failure: storeFault}
			saveErr := history.save(records)
			require.ErrorIs(t, saveErr, storeFault)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(saveErr))
			_, readErr := originalStore.Get([]byte(selectedMetaContextKey))
			require.ErrorIs(t, readErr, storage.ErrKeyNotFound,
				"failed local store operation cannot publish context")
		})
	}
	require.NoError(t, history.save(records))
	actual, err := retention.store.Get([]byte(selectedMetaContextKey))
	require.NoError(t, err)
	require.True(t, bytes.Equal(encoded, actual))
}
