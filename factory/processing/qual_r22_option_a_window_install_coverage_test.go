package processing

import (
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"
)

func qualR22WindowInstallCoverage(t *testing.T, recordBytes int) (*drwaFinalityEvidence, *config.DRWAInitialProgrammeStartup) {
	t.Helper()
	dir := t.TempDir()
	chain := dataRetriever.NewChainStorer()
	t.Cleanup(func() { require.NoError(t, chain.CloseAll()) })
	hasher := blake2b.NewBlake2b()
	pins, err := openDRWAFinalityEvidenceRetention(chain, dir, qualEvidenceDBConfig(), hasher.Size(),
		config.DRWAInitialProgrammeLimits{RecordBytes: recordBytes, AggregateBytes: 8192}, true)
	require.NoError(t, err)
	e := &drwaFinalityEvidence{storage: chain, retention: pins, marshaller: &marshal.GogoProtoMarshalizer{},
		hasher: hasher, windowValidity: 596000, windowTimeFlags: qualWindowTimeFlags(),
		nativeHistorySelection: config.DRWANativeHistoryLimits{Bytes: 8192, Entries: 16}}
	startup := &config.DRWAInitialProgrammeStartup{OriginalDatabasePath: dir}
	return e, startup
}

func TestQualR22OptionAWindowCutoverRefusals(t *testing.T) {
	dbConfig := qualEvidenceDBConfig()
	t.Run("invalid policy and unexpected history path", func(t *testing.T) {
		e, startup := qualR22WindowInstallCoverage(t, 4096)
		path := filepath.Join(startup.OriginalDatabasePath, nativeWindowDirectory)
		valid := e.nativeHistorySelection
		e.nativeHistorySelection.Entries = 0
		require.Equal(t, drwa.ErrFinalityImport, e.installNativeWindow(startup, dbConfig.MaxOpenFiles))
		require.NoDirExists(t, path)
		e.nativeHistorySelection = valid
		require.NoError(t, os.Mkdir(path, 0700))
		require.Equal(t, drwa.ErrFinalityImport, e.installNativeWindow(startup, dbConfig.MaxOpenFiles))
		require.NoError(t, os.Remove(path))
		invalid := []byte("unexpected local file")
		require.NoError(t, os.WriteFile(path, invalid, 0600))
		startup.Persisted = true
		require.Equal(t, errNativeWindowConflict, e.installNativeWindow(startup, dbConfig.MaxOpenFiles))
		value, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, invalid, value)
		mark, err := e.retention.store.Get(nativeWindowCutoverKey)
		require.ErrorIs(t, err, storage.ErrKeyNotFound)
		require.Nil(t, mark)
		require.Nil(t, e.windowStore)
	})

	for _, name := range []string{"legacy header epoch", "orphaned legacy result", "legacy proof with wrong round"} {
		t.Run(name, func(t *testing.T) {
			e, startup := qualR22WindowInstallCoverage(t, 4096)
			const epoch = 2
			header := &block.MetaBlockV3{Nonce: 7, Round: 8, Epoch: epoch, TimestampMs: 1000,
				LastExecutionResult: &block.MetaExecutionResultInfo{}}
			raw, err := e.marshaller.Marshal(header)
			require.NoError(t, err)
			hash := e.hasher.Compute(string(raw))
			pin := func(unit dataRetriever.UnitType, retainedEpoch uint32, value []byte) {
				t.Helper()
				require.NoError(t, e.RetainNativeRecord(unit, core.MetachainShardId, retainedEpoch, hash, value, e.windowConsumer(hash)))
			}
			switch name {
			case "legacy header epoch":
				pin(dataRetriever.MetaBlockUnit, epoch+1, raw)
			case "orphaned legacy result":
				result, err := e.marshaller.Marshal(&block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{
					BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: hash, HeaderNonce: header.Nonce, HeaderRound: header.Round, HeaderEpoch: epoch},
				}})
				require.NoError(t, err)
				pin(dataRetriever.ExecutionResultsUnit, epoch, result)
			case "legacy proof with wrong round":
				pin(dataRetriever.MetaBlockUnit, epoch, raw)
				proof, err := e.marshaller.Marshal(&block.HeaderProof{HeaderHash: hash, HeaderShardId: core.MetachainShardId,
					HeaderNonce: header.Nonce, HeaderRound: header.Round + 1, HeaderEpoch: epoch})
				require.NoError(t, err)
				pin(dataRetriever.ProofsUnit, epoch, proof)
			}
			before, err := e.retention.store.Get([]byte(finalityRetentionKey))
			require.NoError(t, err)
			want := drwa.ErrFinalityImport
			if name == "legacy proof with wrong round" {
				want = vm.ErrDRWAExecution
			}
			err = e.installNativeWindow(startup, dbConfig.MaxOpenFiles)
			if want == vm.ErrDRWAExecution {
				// Lane I2 I1: the site's vm creator; node-local.
				require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
			} else {
				require.EqualError(t, err, want.Error())
			}
			require.ErrorIs(t, err, want)
			got, err := e.retention.store.Get([]byte(finalityRetentionKey))
			require.NoError(t, err)
			require.Equal(t, before, got)
			mark, err := e.retention.store.Get(nativeWindowCutoverKey)
			require.ErrorIs(t, err, storage.ErrKeyNotFound)
			require.Nil(t, mark)
			require.Nil(t, e.windowStore)
			require.Nil(t, e.retention.window)
		})
	}
}

func TestQualR22OptionAArchivePreservesIndependentOwner(t *testing.T) {
	e, startup := qualR22WindowInstallCoverage(t, 32)
	require.NoError(t, e.installNativeWindow(startup, qualEvidenceDBConfig().MaxOpenFiles))
	const epoch = 2
	record := func(nonce uint64) finalityEvidencePin {
		t.Helper()
		header := &block.HeaderV3{Nonce: nonce, Round: nonce + 10, Epoch: epoch, TimestampMs: 1000,
			LastExecutionResult: &block.ExecutionResultInfo{}}
		raw, err := e.marshaller.Marshal(header)
		require.NoError(t, err)
		hash := e.hasher.Compute(string(raw))
		require.NoError(t, e.PinNativeWindowRecord(dataRetriever.BlockHeaderUnit, header, hash, raw, nil, nil))
		records, err := e.windowStore.records(hash)
		require.NoError(t, err)
		require.Len(t, records, 1)
		records[0].Consumers = [][]byte{e.registryConsumer(hash)}
		return records[0]
	}
	first, second := record(1), record(2)
	// EXT-6: with the separate history installed the journal's pins are its
	// own keys (one synchronous batch per change); the frame stays empty.
	ack := func() map[string]string {
		t.Helper()
		raw, err := e.retention.store.Get([]byte(finalityRetentionKey))
		require.NoError(t, err)
		require.Equal(t, []byte("[]"), raw)
		stored, err := e.windowStore.readJournal()
		require.NoError(t, err)
		out := make(map[string]string, len(stored))
		for _, item := range stored {
			out[string(item.key)] = string(item.value)
		}
		return out
	}
	before := ack()
	// An archive the shared partition cannot hold is refused as one change.
	entryLimit := e.windowStore.limits.entries
	e.windowStore.limits.entries = e.windowStore.entries + 1
	require.ErrorIs(t, e.retention.archiveSeparateWindowOrigins([]finalityEvidencePin{first, second}), errNativeWindowCapacity)
	e.windowStore.limits.entries = entryLimit
	require.Equal(t, before, ack())
	require.Empty(t, e.retention.entries)
	for _, item := range []finalityEvidencePin{first, second} {
		out, err := e.windowStore.read(item.Unit, item.Hash, &item.Epoch)
		require.NoError(t, err)
		require.Equal(t, item.Record, out)
	}
	// Confirmed registry custody adds an independent reference to the
	// exact record already owned by another consumer.
	consumer := e.hasher.Compute("independent last consumer")
	require.NoError(t, e.RetainNativeRecord(first.Unit, 0, first.Epoch, first.Hash, first.Record, consumer))
	independent := ack()
	require.NoError(t, e.retention.archiveSeparateWindowOrigins([]finalityEvidencePin{first}))
	published := ack()
	require.NotEqual(t, independent, published)
	position, ok := e.retention.position(first.Unit, first.Hash)
	require.True(t, ok)
	require.ElementsMatch(t, [][]byte{consumer, e.registryConsumer(first.Hash)}, e.retention.entries[position].Consumers)
	require.NotEqual(t, before, published)
	mismatched := first
	mismatched.Epoch++
	require.Equal(t, drwa.ErrFinalityImport, e.retention.archiveSeparateWindowOrigins([]finalityEvidencePin{mismatched}))
	require.Equal(t, published, ack())
	require.NoError(t, e.retention.archiveSeparateWindowOrigins([]finalityEvidencePin{first}))
	require.Equal(t, published, ack())

	// A physical write refusal of the history (which now holds the journal's
	// pins) is latched there and must stop both the next archive attempt
	// and the next separate window pin.
	require.NoError(t, e.windowStore.db.Close())
	err := e.ReleaseNativeRecord(first.Unit, first.Hash, consumer)
	require.ErrorIs(t, err, leveldb.ErrClosed)
	require.ErrorIs(t, e.retention.archiveSeparateWindowOrigins([]finalityEvidencePin{first}), leveldb.ErrClosed)
	var header block.HeaderV3
	require.NoError(t, e.marshaller.Unmarshal(&header, first.Record))
	err = e.PinNativeWindowRecord(first.Unit, &header, first.Hash, first.Record, nil, nil)
	require.ErrorIs(t, err, leveldb.ErrClosed)
	// F-2 (review of ae5fdd50): the pin failure keeps its classification, an
	// execution-context refusal on a store step, confined (entry 326).
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.True(t, nativeHistoryFaultConfined(err))
	position, ok = e.retention.position(first.Unit, first.Hash)
	require.True(t, ok)
	require.ElementsMatch(t, [][]byte{consumer, e.registryConsumer(first.Hash)}, e.retention.entries[position].Consumers)
	// The database was closed above only to fail its writes; the owner's
	// cleanup must not close it a second time.
	e.windowStore.closed = true
}

type qualR22JournalWriteRefusal struct {
	storage.Storer
	err error
}

func (s *qualR22JournalWriteRefusal) Put([]byte, []byte) error {
	return s.err
}

func TestQualR22OptionAWindowDestroyOwnership(t *testing.T) {
	t.Run("clean removal closes history and destroys only the journal", func(t *testing.T) {
		e, startup := qualR22WindowInstallCoverage(t, 4096)
		require.NoError(t, e.installNativeWindow(startup, qualEvidenceDBConfig().MaxOpenFiles))
		header := &block.HeaderV3{Nonce: 3, Round: 4, Epoch: 2, TimestampMs: 1000, LastExecutionResult: &block.ExecutionResultInfo{}}
		raw, err := e.marshaller.Marshal(header)
		require.NoError(t, err)
		hash := e.hasher.Compute(string(raw))
		require.NoError(t, e.PinNativeWindowRecord(dataRetriever.BlockHeaderUnit, header, hash, raw, nil, nil))
		require.NoError(t, e.storage.(*dataRetriever.ChainStorer).Destroy())
		got, err := e.windowStore.read(dataRetriever.BlockHeaderUnit, hash, &header.Epoch)
		require.Equal(t, leveldb.ErrClosed, err)
		require.Nil(t, got)
		require.NoDirExists(t, filepath.Join(startup.OriginalDatabasePath, dataRetriever.DRWAFinalityEvidenceRetentionUnit.String()))
		reopened, err := openNativeWindowStore(filepath.Join(startup.OriginalDatabasePath, nativeWindowDirectory),
			e.hasher.Size(), nativeWindowLimits{bytes: e.nativeHistorySelection.Bytes, entries: e.nativeHistorySelection.Entries},
			qualEvidenceDBConfig().MaxOpenFiles, false, e.validateNativeWindowOrigin)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, reopened.Close()) })
		got, err = reopened.read(dataRetriever.BlockHeaderUnit, hash, &header.Epoch)
		require.NoError(t, err)
		require.Equal(t, raw, got)
	})
	t.Run("history close failure preserves the ACK journal", func(t *testing.T) {
		e, startup := qualR22WindowInstallCoverage(t, 4096)
		require.NoError(t, e.installNativeWindow(startup, qualEvidenceDBConfig().MaxOpenFiles))
		storer, err := e.storage.GetStorer(dataRetriever.DRWAFinalityEvidenceRetentionUnit)
		require.NoError(t, err)
		before, err := storer.Get([]byte(finalityRetentionKey))
		require.NoError(t, err)
		require.NoError(t, e.windowStore.db.Close())
		require.Equal(t, leveldb.ErrClosed, storer.DestroyUnit())
		after, err := storer.Get([]byte(finalityRetentionKey))
		require.NoError(t, err)
		require.Equal(t, before, after)
		require.DirExists(t, filepath.Join(startup.OriginalDatabasePath, nativeWindowDirectory))
	})
}

func TestQualR22OptionAWindowCutoverConflictingWriters(t *testing.T) {
	e, startup := qualR22WindowInstallCoverage(t, 4096)
	header := &block.HeaderV3{Nonce: 3, Round: 4, Epoch: 2, TimestampMs: 1000, LastExecutionResult: &block.ExecutionResultInfo{}}
	raw, err := e.marshaller.Marshal(header)
	require.NoError(t, err)
	hash := e.hasher.Compute(string(raw))
	result := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: hash, HeaderNonce: header.Nonce, HeaderRound: header.Round, HeaderEpoch: header.Epoch,
		RootHash: e.hasher.Compute("existing native writer root"),
	}}
	ackRecord, err := e.marshaller.Marshal(result)
	require.NoError(t, err)
	require.NoError(t, e.RetainNativeRecord(dataRetriever.ExecutionResultsUnit, 0, header.Epoch, hash, ackRecord,
		e.hasher.Compute("independent retained-coordinate owner")))
	ack, err := e.retention.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	path := filepath.Join(startup.OriginalDatabasePath, nativeWindowDirectory)
	limits := nativeWindowLimits{bytes: e.nativeHistorySelection.Bytes, entries: e.nativeHistorySelection.Entries}
	maxFiles := qualEvidenceDBConfig().MaxOpenFiles
	history, err := openNativeWindowStore(path, e.hasher.Size(), limits, maxFiles, true, e.validateNativeWindowOrigin)
	require.NoError(t, err)
	result.BaseExecutionResult.RootHash = e.hasher.Compute("different native writer root")
	conflict, err := e.marshaller.Marshal(result)
	require.NoError(t, err)
	require.NoError(t, history.retain(hash, nativeWindowOrigin{time: header.TimestampMs, epoch: header.Epoch}, raw,
		dataRetriever.ExecutionResultsUnit, conflict))
	require.NoError(t, history.Close())
	startup.Persisted = true
	err = e.installNativeWindow(startup, maxFiles)
	require.EqualError(t, err, drwa.ErrFinalityImport.Error())
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.Nil(t, e.windowStore)
	require.Nil(t, e.retention.window)
	got, err := e.retention.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	require.Equal(t, ack, got)
	mark, err := e.retention.store.Get(nativeWindowCutoverKey)
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
	require.Nil(t, mark)
	history, err = openNativeWindowStore(path, e.hasher.Size(), limits, maxFiles, false, e.validateNativeWindowOrigin)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, history.Close()) })
	got, err = history.read(dataRetriever.ExecutionResultsUnit, hash, &header.Epoch)
	require.NoError(t, err)
	require.Equal(t, conflict, got)
}

func TestQualR22OptionAWindowRejectsUnprovedLegacyCutover(t *testing.T) {
	e, startup := qualR22WindowInstallCoverage(t, 4096)
	startup.Persisted = true
	header := &block.MetaBlockV3{Nonce: 7, Round: 8, Epoch: 2, TimestampMs: 1000,
		LastExecutionResult: &block.MetaExecutionResultInfo{}}
	raw, err := e.marshaller.Marshal(header)
	require.NoError(t, err)
	hash := e.hasher.Compute(string(raw))
	require.NoError(t, e.PinNativeWindowRecord(dataRetriever.MetaBlockUnit, header, hash, raw, nil, nil))
	path := filepath.Join(startup.OriginalDatabasePath, nativeWindowDirectory)
	before, err := e.retention.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)

	err = e.installNativeWindow(startup, qualEvidenceDBConfig().MaxOpenFiles)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.Nil(t, e.retention.window)
	require.Nil(t, e.windowStore)
	require.NoDirExists(t, path)
	mark, err := e.retention.store.Get(nativeWindowCutoverKey)
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
	require.Nil(t, mark)
	got, err := e.retention.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	require.Equal(t, before, got)
	got, err = e.readRetained(dataRetriever.MetaBlockUnit, header.Epoch, hash)
	require.NoError(t, err)
	require.Equal(t, raw, got)
}

type qualR22CutoverExit struct {
	storage.Storer
	beforeCommit bool
}

func (s *qualR22CutoverExit) Put(key, value []byte) error {
	if string(key) != string(nativeWindowCutoverKey) {
		return s.Storer.Put(key, value)
	}
	if !s.beforeCommit {
		if err := s.Storer.Put(key, value); err != nil {
			return err
		}
	}
	os.Exit(86)
	return nil
}

func TestQualR22OptionAWindowCutoverCrash(t *testing.T) {
	const dirEnv = "R22_WINDOW_CUTOVER_CHILD_DIR"
	const phaseEnv = "R22_WINDOW_CUTOVER_CHILD_PHASE"
	dbConfig := qualEvidenceDBConfig()
	open := func(dir string, fresh bool) (*drwaFinalityEvidence, *config.DRWAInitialProgrammeStartup) {
		chain := dataRetriever.NewChainStorer()
		t.Cleanup(func() { require.NoError(t, chain.CloseAll()) })
		hasher := blake2b.NewBlake2b()
		pins, err := openDRWAFinalityEvidenceRetention(chain, dir, dbConfig, hasher.Size(),
			config.DRWAInitialProgrammeLimits{RecordBytes: 4096, AggregateBytes: 8192}, fresh)
		require.NoError(t, err)
		return &drwaFinalityEvidence{storage: chain, retention: pins, marshaller: &marshal.GogoProtoMarshalizer{},
				hasher: hasher, windowValidity: 596000, windowTimeFlags: qualWindowTimeFlags(),
				nativeHistorySelection: config.DRWANativeHistoryLimits{Bytes: 8 << 20, Entries: 32768}},
			&config.DRWAInitialProgrammeStartup{OriginalDatabasePath: dir, Persisted: !fresh}
	}
	if dir := os.Getenv(dirEnv); dir != "" {
		e, startup := open(dir, true)
		e.retention.store = &qualR22CutoverExit{Storer: e.retention.store, beforeCommit: os.Getenv(phaseEnv) == "before"}
		require.NoError(t, e.installNativeWindow(startup, dbConfig.MaxOpenFiles))
		t.Fatal("startup passed its cutover interruption point")
	}
	for _, phase := range []string{"before", "after"} {
		t.Run(phase, func(t *testing.T) {
			dir := t.TempDir()
			child := exec.Command(os.Args[0], "-test.run=^TestQualR22OptionAWindowCutoverCrash$")
			child.Env = append(os.Environ(), dirEnv+"="+dir, phaseEnv+"="+phase)
			out, err := child.CombinedOutput()
			var exited *exec.ExitError
			require.ErrorAs(t, err, &exited, "%s", out)
			require.Equal(t, 86, exited.ExitCode(), "%s", out)

			e, startup := open(dir, false)
			before, err := e.retention.store.Get([]byte(finalityRetentionKey))
			require.NoError(t, err)
			require.JSONEq(t, "[]", string(before))
			history, err := openNativeWindow(filepath.Join(dir, nativeWindowDirectory), e.hasher.Size(),
				nativeWindowLimits{bytes: e.nativeHistorySelection.Bytes, entries: e.nativeHistorySelection.Entries},
				dbConfig.MaxOpenFiles, false, true, e.validateNativeWindowOrigin)
			require.NoError(t, err)
			prepared, err := history.db.Get(nativeWindowContinuityKey, nil)
			require.NoError(t, err)
			require.Len(t, prepared, 17)
			require.NoError(t, history.Close())
			marker, markerErr := e.retention.store.Get(nativeWindowCutoverKey)
			if phase == "before" {
				require.ErrorIs(t, markerErr, storage.ErrKeyNotFound)
				require.Nil(t, marker)
				err = e.installNativeWindow(startup, dbConfig.MaxOpenFiles)
				require.ErrorIs(t, err, errNativeWindowContinuity)
				require.EqualError(t, err, errNativeWindowContinuity.Error())
				require.Nil(t, e.windowStore)
				require.Nil(t, e.retention.window)
				marker, markerErr = e.retention.store.Get(nativeWindowCutoverKey)
				require.ErrorIs(t, markerErr, storage.ErrKeyNotFound)
				require.Nil(t, marker)
			} else {
				require.NoError(t, markerErr)
				require.Equal(t, prepared, marker)
				require.NoError(t, e.installNativeWindow(startup, dbConfig.MaxOpenFiles))
				require.Same(t, e.windowStore, e.retention.window)
			}
			after, err := e.retention.store.Get([]byte(finalityRetentionKey))
			require.NoError(t, err)
			require.Equal(t, before, after)
		})
	}
}

func TestQualR22OptionAWindowFaultSurvivesColdReopen(t *testing.T) {
	e, startup := qualR22WindowInstallCoverage(t, 4096)
	dbConfig := qualEvidenceDBConfig()
	e.nativeHistorySelection.Entries = 1
	require.NoError(t, e.installNativeWindow(startup, dbConfig.MaxOpenFiles))
	encode := func(nonce uint64) (*block.MetaBlockV3, []byte, []byte) {
		t.Helper()
		header := &block.MetaBlockV3{Nonce: nonce, Round: nonce + 1, Epoch: 2, TimestampMs: 1000 + nonce,
			LastExecutionResult: &block.MetaExecutionResultInfo{}}
		raw, err := e.marshaller.Marshal(header)
		require.NoError(t, err)
		return header, e.hasher.Compute(string(raw)), raw
	}
	first, hash, raw := encode(7)
	require.NoError(t, e.PinNativeWindowRecord(dataRetriever.MetaBlockUnit, first, hash, raw, nil, nil))
	second, secondHash, secondRaw := encode(8)
	err := e.PinNativeWindowRecord(dataRetriever.MetaBlockUnit, second, secondHash, secondRaw, nil, nil)
	// Lane I2 I1: the site's vm creator; node-local with the cause kept.
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.ErrorIs(t, err, errNativeWindowCapacity)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	e.RecordNativeWindowFault(err)
	require.ErrorIs(t, e.windowFault, errNativeWindowCapacity)
	ack, err := e.retention.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	require.NoError(t, e.storage.(*dataRetriever.ChainStorer).CloseAll())
	chain := dataRetriever.NewChainStorer()
	t.Cleanup(func() { require.NoError(t, chain.CloseAll()) })
	p, err := openDRWAFinalityEvidenceRetention(chain, startup.OriginalDatabasePath, dbConfig, e.hasher.Size(),
		config.DRWAInitialProgrammeLimits{RecordBytes: 4096, AggregateBytes: 8192}, false)
	require.NoError(t, err)
	reopened := &drwaFinalityEvidence{storage: chain, retention: p, hasher: e.hasher, marshaller: e.marshaller,
		windowValidity: e.windowValidity, windowTimeFlags: e.windowTimeFlags,
		nativeHistorySelection: e.nativeHistorySelection}
	startup.Persisted = true
	err = reopened.installNativeWindow(startup, dbConfig.MaxOpenFiles)
	require.ErrorIs(t, err, errNativeWindowContinuity)
	require.EqualError(t, err, errNativeWindowContinuity.Error())
	require.Nil(t, reopened.windowStore)
	require.Nil(t, p.window)
	after, err := p.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	require.Equal(t, ack, after)
	history, err := openNativeWindow(filepath.Join(startup.OriginalDatabasePath, nativeWindowDirectory), e.hasher.Size(),
		nativeWindowLimits{bytes: e.nativeHistorySelection.Bytes, entries: e.nativeHistorySelection.Entries},
		dbConfig.MaxOpenFiles, false, true, e.validateNativeWindowOrigin)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, history.Close()) })
	got, err := history.read(dataRetriever.MetaBlockUnit, hash, &first.Epoch)
	require.NoError(t, err)
	require.Equal(t, raw, got)
	got, err = history.read(dataRetriever.MetaBlockUnit, secondHash, &second.Epoch)
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
	require.Nil(t, got)
}

func TestQualR22OptionAWindowCutoverUnprovedMarkerAndWriteRefusal(t *testing.T) {
	t.Run("historical format carries no continuity guarantee", func(t *testing.T) {
		e, startup := qualR22WindowInstallCoverage(t, 4096)
		oldMarker := binary.BigEndian.AppendUint64(nil, uint64(e.nativeHistorySelection.Bytes))
		oldMarker = binary.BigEndian.AppendUint64(oldMarker, uint64(e.nativeHistorySelection.Entries))
		require.NoError(t, e.retention.store.Put(nativeWindowCutoverKey, oldMarker))
		startup.Persisted = true
		require.Equal(t, errNativeWindowContinuity, e.installNativeWindow(startup, qualEvidenceDBConfig().MaxOpenFiles))
		require.Nil(t, e.windowStore)
		require.Nil(t, e.retention.window)
		got, err := e.retention.store.Get(nativeWindowCutoverKey)
		require.NoError(t, err)
		require.Equal(t, oldMarker, got)
		ack, err := e.retention.store.Get([]byte(finalityRetentionKey))
		require.NoError(t, err)
		require.JSONEq(t, "[]", string(ack))
	})
	t.Run("ACK commit fails after history prepares", func(t *testing.T) {
		e, startup := qualR22WindowInstallCoverage(t, 4096)
		storer := e.retention.store
		writeErr := errors.New("cutover ACK store write failed")
		e.retention.store = &qualR22JournalWriteRefusal{Storer: storer, err: writeErr}
		require.EqualError(t, e.installNativeWindow(startup, qualEvidenceDBConfig().MaxOpenFiles), writeErr.Error())
		require.Nil(t, e.windowStore)
		require.Nil(t, e.retention.window)
		mark, err := storer.Get(nativeWindowCutoverKey)
		require.ErrorIs(t, err, storage.ErrKeyNotFound)
		require.Nil(t, mark)
		ack, err := storer.Get([]byte(finalityRetentionKey))
		require.NoError(t, err)
		require.JSONEq(t, "[]", string(ack))
	})
}

func TestQualR22OptionAWindowCutoverClosedHistory(t *testing.T) {
	e, startup := qualR22WindowInstallCoverage(t, 4096)
	history, err := openNativeWindowStore(filepath.Join(startup.OriginalDatabasePath, nativeWindowDirectory),
		e.hasher.Size(), nativeWindowLimits{bytes: e.nativeHistorySelection.Bytes, entries: e.nativeHistorySelection.Entries},
		qualEvidenceDBConfig().MaxOpenFiles, true, e.validateNativeWindowOrigin)
	require.NoError(t, err)
	require.NoError(t, history.Close())
	ack, err := e.retention.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)

	e.retention.mut.Lock()
	prepareErr := e.retention.commitNativeWindow(history, false, true, []byte{2})
	readErr := e.retention.commitNativeWindow(history, true, false, []byte{2})
	e.retention.mut.Unlock()
	require.Equal(t, leveldb.ErrClosed, prepareErr)
	require.Equal(t, leveldb.ErrClosed, readErr)
	require.Nil(t, e.retention.window)
	mark, err := e.retention.store.Get(nativeWindowCutoverKey)
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
	require.Nil(t, mark)
	got, err := e.retention.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	require.Equal(t, ack, got)
}

func TestQualR22OptionAWindowFaultPreservesPhysicalWriteCause(t *testing.T) {
	e, startup := qualR22WindowInstallCoverage(t, 4096)
	e.nativeHistorySelection.Entries = 1
	require.NoError(t, e.installNativeWindow(startup, qualEvidenceDBConfig().MaxOpenFiles))
	pin := func(nonce uint64) error {
		t.Helper()
		header := &block.MetaBlockV3{Nonce: nonce, Round: nonce + 1, Epoch: 2, TimestampMs: 1000 + nonce,
			LastExecutionResult: &block.MetaExecutionResultInfo{}}
		raw, err := e.marshaller.Marshal(header)
		require.NoError(t, err)
		return e.PinNativeWindowRecord(dataRetriever.MetaBlockUnit, header, e.hasher.Compute(string(raw)), raw, nil, nil)
	}
	require.NoError(t, pin(7))
	refusal := pin(8)
	// Lane I2 I1: the site's vm creator; node-local with the cause kept.
	require.ErrorIs(t, refusal, vm.ErrDRWAExecution)
	require.ErrorIs(t, refusal, errNativeWindowCapacity)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(refusal))
	ack, err := e.retention.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	require.NoError(t, e.windowStore.Close())

	e.RecordNativeWindowFault(refusal)
	require.ErrorIs(t, e.windowFault, vm.ErrDRWAExecution)
	require.ErrorIs(t, e.windowFault, errNativeWindowCapacity)
	require.ErrorIs(t, e.windowFault, leveldb.ErrClosed)
	// Lane I2 I1: the site's vm creator; node-local with the cause kept.
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(e.windowFault))
	require.Contains(t, e.windowFault.Error(), "native window retention: "+refusal.Error()+"\n"+leveldb.ErrClosed.Error())
	fault := e.windowFault
	e.RecordNativeWindowFault(storage.ErrKeyNotFound)
	require.Same(t, fault, e.windowFault)
	after, err := e.retention.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	require.Equal(t, ack, after)
	mark, err := e.retention.store.Get(nativeWindowCutoverKey)
	require.NoError(t, err)
	require.Equal(t, nativeWindowIncompleteMark, mark)

	require.NoError(t, e.storage.(*dataRetriever.ChainStorer).CloseAll())
	chain := dataRetriever.NewChainStorer()
	t.Cleanup(func() { require.NoError(t, chain.CloseAll()) })
	p, err := openDRWAFinalityEvidenceRetention(chain, startup.OriginalDatabasePath, qualEvidenceDBConfig(), e.hasher.Size(),
		config.DRWAInitialProgrammeLimits{RecordBytes: 4096, AggregateBytes: 8192}, false)
	require.NoError(t, err)
	startup.Persisted = true
	reopened := &drwaFinalityEvidence{storage: chain, retention: p, hasher: e.hasher, marshaller: e.marshaller,
		windowValidity: e.windowValidity, windowTimeFlags: e.windowTimeFlags,
		nativeHistorySelection: e.nativeHistorySelection}
	require.Equal(t, errNativeWindowContinuity, reopened.installNativeWindow(startup, qualEvidenceDBConfig().MaxOpenFiles))
	require.Nil(t, reopened.windowStore)
	require.Nil(t, p.window)
	after, err = p.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	require.Equal(t, ack, after)

}
