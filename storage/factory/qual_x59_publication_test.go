package factory

import (
	"crypto/sha256"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/block/bootstrapStorage"
	"github.com/multiversx/mx-chain-go/storage"
	storageStub "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/opt"
)

func TestQualX59NativeFailureWithholdsArchiveAfterReopen(t *testing.T) {
	failure := errors.New("injected native failure")
	for _, mode := range []string{"Put", "PutInEpoch"} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "history")
			db, err := leveldb.OpenFile(path, &opt.Options{Strict: opt.StrictAll})
			require.NoError(t, err)
			native := &storageStub.StorerStub{
				PutCalled:         func([]byte, []byte) error { return failure },
				PutInEpochCalled:  func([]byte, []byte, uint32) error { return failure },
				SearchFirstCalled: func([]byte) ([]byte, error) { return nil, storage.ErrKeyNotFound },
			}
			wrapped := &replayHistoryStorer{Storer: native, history: db, unit: dataRetriever.MetaBlockUnit, hashSize: sha256.Size}
			data := []byte("unpublished record")
			hash := sha256.Sum256(data)
			if mode == "Put" {
				err = wrapped.Put(hash[:], data)
			} else {
				err = wrapped.PutInEpoch(hash[:], data, 7)
			}
			require.ErrorIs(t, err, failure)
			require.NoError(t, db.Close())
			db, err = leveldb.OpenFile(path, &opt.Options{Strict: opt.StrictAll})
			require.NoError(t, err)
			defer func() { require.NoError(t, db.Close()) }()
			wrapped.history = db
			got, err := wrapped.SearchFirst(hash[:])
			require.True(t, storage.IsNotFoundInStorageErr(err), "orphan served: %v", err)
			require.Nil(t, got)
		})
	}
}

func TestQualX59CrashBeforeNativePutWithholdsArchive(t *testing.T) {
	path := os.Getenv("X59_CRASH_CHILD_PATH")
	if path != "" {
		db, err := leveldb.OpenFile(path, &opt.Options{Strict: opt.StrictAll})
		if err != nil {
			panic(err)
		}
		native := &storageStub.StorerStub{PutCalled: func([]byte, []byte) error { os.Exit(42); return nil }}
		wrapped := &replayHistoryStorer{Storer: native, history: db, unit: dataRetriever.MetaBlockUnit, hashSize: sha256.Size}
		data := []byte("crash window record")
		hash := sha256.Sum256(data)
		_ = wrapped.Put(hash[:], data)
		os.Exit(43)
	}
	path = filepath.Join(t.TempDir(), "history")
	exe, err := os.Executable()
	require.NoError(t, err)
	child := exec.Command(exe, "-test.run=^TestQualX59CrashBeforeNativePutWithholdsArchive$")
	child.Env = append(os.Environ(), "X59_CRASH_CHILD_PATH="+path)
	var exit *exec.ExitError
	require.ErrorAs(t, child.Run(), &exit)
	require.Equal(t, 42, exit.ExitCode())
	db, err := leveldb.OpenFile(path, &opt.Options{Strict: opt.StrictAll})
	require.NoError(t, err)
	defer func() { require.NoError(t, db.Close()) }()
	native := &storageStub.StorerStub{SearchFirstCalled: func([]byte) ([]byte, error) { return nil, storage.ErrKeyNotFound }}
	wrapped := &replayHistoryStorer{Storer: native, history: db, unit: dataRetriever.MetaBlockUnit, hashSize: sha256.Size}
	data := []byte("crash window record")
	hash := sha256.Sum256(data)
	got, err := wrapped.SearchFirst(hash[:])
	require.True(t, storage.IsNotFoundInStorageErr(err), "orphan served: %v", err)
	require.Nil(t, got)
}

func TestQualX59CrashBetweenBootstrapBatchAndNativeSnapshot(t *testing.T) {
	path := os.Getenv("X59_BATCH_CHILD_PATH")
	data := []byte("proofed bootstrap record")
	hash := sha256.Sum256(data)
	const round int64 = 71
	if path != "" {
		db, err := leveldb.OpenFile(path, &opt.Options{Strict: opt.StrictAll})
		if err != nil {
			panic(err)
		}
		service := &replayHistoryService{ChainStorer: dataRetriever.NewChainStorer(), history: db}
		if err = SaveDRWAReplayRecords(service, []DRWAReplayRecord{
			{Unit: dataRetriever.MetaBlockUnit, Key: hash[:], Data: data},
			{Unit: dataRetriever.MetaHdrNonceHashDataUnit, Key: []byte("nonce-71"), Data: hash[:]},
		}, round, hash[:]); err != nil {
			panic(err)
		}
		os.Exit(42)
	}
	path = filepath.Join(t.TempDir(), "history")
	exe, err := os.Executable()
	require.NoError(t, err)
	child := exec.Command(exe, "-test.run=^TestQualX59CrashBetweenBootstrapBatchAndNativeSnapshot$")
	child.Env = append(os.Environ(), "X59_BATCH_CHILD_PATH="+path)
	var exit *exec.ExitError
	require.ErrorAs(t, child.Run(), &exit)
	require.Equal(t, 42, exit.ExitCode())
	db, err := leveldb.OpenFile(path, &opt.Options{Strict: opt.StrictAll})
	require.NoError(t, err)
	defer func() { require.NoError(t, db.Close()) }()
	missing := &storageStub.StorerStub{GetCalled: func([]byte) ([]byte, error) { return nil, storage.ErrKeyNotFound }, SearchFirstCalled: func([]byte) ([]byte, error) { return nil, storage.ErrKeyNotFound }}
	native := dataRetriever.NewChainStorer()
	native.AddStorer(dataRetriever.BootstrapUnit, missing)
	require.NoError(t, recoverDRWAReplayHistory(native, db))
	header := &replayHistoryStorer{Storer: missing, history: db, unit: dataRetriever.MetaBlockUnit, hashSize: sha256.Size}
	got, err := header.Get(hash[:])
	require.True(t, storage.IsNotFoundInStorageErr(err), "pre-snapshot header served: %v", err)
	require.Nil(t, got)
	nonce := &replayNonceStorer{Storer: missing, history: db, unit: dataRetriever.MetaHdrNonceHashDataUnit}
	got, err = nonce.Get([]byte("nonce-71"))
	require.True(t, storage.IsNotFoundInStorageErr(err), "pre-snapshot nonce served: %v", err)
	require.Nil(t, got)
	snapshot, err := (&bootstrapStorage.BootstrapData{LastHeader: bootstrapStorage.BootstrapHeaderInfo{Hash: hash[:]}}).Marshal()
	require.NoError(t, err)
	native.AddStorer(dataRetriever.BootstrapUnit, &storageStub.StorerStub{GetCalled: func([]byte) ([]byte, error) { return snapshot, nil }})
	require.NoError(t, recoverDRWAReplayHistory(native, db))
	got, err = header.Get(hash[:])
	require.NoError(t, err)
	require.Equal(t, data, got)
	got, err = nonce.Get([]byte("nonce-71"))
	require.NoError(t, err)
	require.Equal(t, hash[:], got)
	_, err = db.Get(replayBatchKey(round, hash[:]), nil)
	require.ErrorIs(t, err, leveldb.ErrNotFound)
}

func TestQualX59ReopenPromotesConfirmedNativeWrite(t *testing.T) {
	db, err := leveldb.OpenFile(filepath.Join(t.TempDir(), "history"), &opt.Options{Strict: opt.StrictAll})
	require.NoError(t, err)
	defer func() { require.NoError(t, db.Close()) }()
	data := []byte("native write completed before archive commit")
	hash := sha256.Sum256(data)
	// A stopped process leaves a staged write. Recovery confirms the exact
	// native bytes, then the archive keeps serving after native pruning.
	require.NoError(t, db.Put(replayPendingLiveKey(dataRetriever.MetaBlockUnit, hash[:]), data, &opt.WriteOptions{Sync: true}))
	native := dataRetriever.NewChainStorer()
	native.AddStorer(dataRetriever.MetaBlockUnit, &storageStub.StorerStub{SearchFirstCalled: func([]byte) ([]byte, error) { return data, nil }})
	require.NoError(t, recoverDRWAReplayHistory(native, db))
	missing := &storageStub.StorerStub{GetCalled: func([]byte) ([]byte, error) { return nil, storage.ErrKeyNotFound }}
	wrapped := &replayHistoryStorer{Storer: missing, history: db, unit: dataRetriever.MetaBlockUnit, hashSize: sha256.Size}
	got, err := wrapped.Get(hash[:])
	require.NoError(t, err)
	require.Equal(t, data, got)
	_, err = db.Get(replayPendingLiveKey(dataRetriever.MetaBlockUnit, hash[:]), nil)
	require.ErrorIs(t, err, leveldb.ErrNotFound)
}

func TestQualX59BootstrapSnapshotIdentityGate(t *testing.T) {
	db, err := leveldb.OpenFile(filepath.Join(t.TempDir(), "history"), &opt.Options{Strict: opt.StrictAll})
	require.NoError(t, err)
	defer func() { require.NoError(t, db.Close()) }()
	native := dataRetriever.NewChainStorer()
	service := &replayHistoryService{ChainStorer: native, history: db}
	data := []byte("required replay history")
	hash := sha256.Sum256(data)
	require.NoError(t, SaveDRWAReplayRecords(service, []DRWAReplayRecord{{Unit: dataRetriever.MetaBlockUnit, Key: hash[:], Data: data}}, 71, hash[:]))
	snapshot, err := (&bootstrapStorage.BootstrapData{LastHeader: bootstrapStorage.BootstrapHeaderInfo{Hash: []byte("different")}}).Marshal()
	require.NoError(t, err)
	native.AddStorer(dataRetriever.BootstrapUnit, &storageStub.StorerStub{GetCalled: func([]byte) ([]byte, error) { return snapshot, nil }})
	require.ErrorContains(t, CommitDRWAReplayRecords(service, 71, hash[:]), "hash mismatch")
	require.NoError(t, recoverDRWAReplayHistory(native, db))
	_, err = db.Get(replayHistoryKey(dataRetriever.MetaBlockUnit, hash[:]), nil)
	require.ErrorIs(t, err, leveldb.ErrNotFound)
}

func TestQualX59PublicationRecoveryRejectsUnconfirmedAndCorruptEntries(t *testing.T) {
	for _, mode := range []string{"short key", "missing native unit", "native access fault", "native mismatch", "invalid batch", "missing bootstrap unit", "invalid snapshot"} {
		t.Run(mode, func(t *testing.T) {
			db, err := leveldb.OpenFile(filepath.Join(t.TempDir(), "history"), &opt.Options{Strict: opt.StrictAll})
			require.NoError(t, err)
			defer func() { require.NoError(t, db.Close()) }()
			native := dataRetriever.NewChainStorer()
			payload := []byte("staged")
			hash := sha256.Sum256(payload)
			liveKey := replayPendingLiveKey(dataRetriever.MetaBlockUnit, hash[:])
			switch mode {
			case "short key":
				require.NoError(t, db.Put([]byte{replayPendingLivePrefix}, payload, &opt.WriteOptions{Sync: true}))
			case "missing native unit":
				require.NoError(t, db.Put(liveKey, payload, &opt.WriteOptions{Sync: true}))
			case "native access fault":
				require.NoError(t, db.Put(liveKey, payload, &opt.WriteOptions{Sync: true}))
				native.AddStorer(dataRetriever.MetaBlockUnit, &storageStub.StorerStub{SearchFirstCalled: func([]byte) ([]byte, error) { return nil, storage.ErrPersisterAccess }})
			case "native mismatch":
				require.NoError(t, db.Put(liveKey, payload, &opt.WriteOptions{Sync: true}))
				native.AddStorer(dataRetriever.MetaBlockUnit, &storageStub.StorerStub{SearchFirstCalled: func([]byte) ([]byte, error) { return []byte("different"), nil }})
			case "invalid batch":
				require.NoError(t, db.Put(replayBatchKey(7, hash[:]), []byte("{"), &opt.WriteOptions{Sync: true}))
			case "missing bootstrap unit":
				service := &replayHistoryService{ChainStorer: native, history: db}
				require.NoError(t, SaveDRWAReplayRecords(service, nil, 7, hash[:]))
			case "invalid snapshot":
				service := &replayHistoryService{ChainStorer: native, history: db}
				require.NoError(t, SaveDRWAReplayRecords(service, nil, 7, hash[:]))
				native.AddStorer(dataRetriever.BootstrapUnit, &storageStub.StorerStub{GetCalled: func([]byte) ([]byte, error) { return []byte("invalid"), nil }})
			}
			err = recoverDRWAReplayHistory(native, db)
			if mode == "native mismatch" {
				require.NoError(t, err)
				_, err = db.Get(liveKey, nil)
				require.ErrorIs(t, err, leveldb.ErrNotFound)
				_, err = db.Get(replayHistoryKey(dataRetriever.MetaBlockUnit, hash[:]), nil)
				require.ErrorIs(t, err, leveldb.ErrNotFound)
				return
			}
			require.Error(t, err)
		})
	}
}

func TestQualX59CommitRequiresStagedBatchAndNativeSnapshot(t *testing.T) {
	native := dataRetriever.NewChainStorer()
	require.ErrorContains(t, CommitDRWAReplayRecords(native, 7, nil), "unavailable")
	db, err := leveldb.OpenFile(filepath.Join(t.TempDir(), "history"), &opt.Options{Strict: opt.StrictAll})
	require.NoError(t, err)
	defer func() { require.NoError(t, db.Close()) }()
	service := &replayHistoryService{ChainStorer: native, history: db}
	hash := sha256.Sum256([]byte("header"))
	require.ErrorIs(t, CommitDRWAReplayRecords(service, 7, hash[:]), leveldb.ErrNotFound)
	key := replayBatchKey(7, hash[:])
	require.NoError(t, db.Put(key, []byte("{"), &opt.WriteOptions{Sync: true}))
	require.Error(t, CommitDRWAReplayRecords(service, 7, hash[:]))
	require.NoError(t, db.Delete(key, &opt.WriteOptions{Sync: true}))
	require.NoError(t, SaveDRWAReplayRecords(service, nil, 7, hash[:]))
	require.Error(t, CommitDRWAReplayRecords(service, 7, hash[:]))
}
