package processing

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/testscommon/pool"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// SHA-256 of observer3 db/L/DRWAFinalityEvidenceRetentionUnit/000001.log in
// the delivered intake (evidence/f_lanes/r22-ext3-observer3-incident-20261212/INTAKE.tsv).
const claudeObserver3ACKLogSHA256 = "045e7da4eed11a44dffb7b22239e9033892a43a32548fd54f5d9a1f6a075c1da"

// The persisted observer3 database cannot be upgraded in place: its journal
// lists surviving window pins only. Every startup refuses with the exact
// continuity error, and no operator shortcut short of a native resync of the
// whole node database installs a window. The resync itself is replayed on the
// same observer3 writer bytes in TestQualR22EXT3DeliveredObserverSettlement.
func TestQualClaudeEXT3Observer3PersistedDatabaseRefusal(t *testing.T) {
	source := os.Getenv("DRWA_EXT3_OBSERVER3_ACK_DIR")
	if source == "" {
		t.Skip("private observer3 database copy not mounted")
	}
	root := filepath.Join(t.TempDir(), "observer3", "db", "L")
	unit := filepath.Join(root, dataRetriever.DRWAFinalityEvidenceRetentionUnit.String())
	require.NoError(t, os.MkdirAll(unit, 0700))
	files, err := os.ReadDir(source)
	require.NoError(t, err)
	for _, f := range files {
		raw, readErr := os.ReadFile(filepath.Join(source, f.Name()))
		require.NoError(t, readErr)
		if f.Name() == "000001.log" {
			sum := sha256.Sum256(raw)
			require.Equal(t, claudeObserver3ACKLogSHA256, hex.EncodeToString(sum[:]))
		}
		require.NoError(t, os.WriteFile(filepath.Join(unit, f.Name()), raw, 0600))
	}

	codec, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.SupernovaFlag)
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, epoch uint32) bool {
		return flag == common.SupernovaFlag && epoch >= 2
	}
	dbConfig := config.DBConfig{BatchDelaySeconds: 1, MaxBatchSize: 1, MaxOpenFiles: 1}
	limits := config.DRWAInitialProgrammeLimits{RecordBytes: 4096, AggregateBytes: 8192}
	startup := &config.DRWAInitialProgrammeStartup{OriginalDatabasePath: root, Persisted: true}
	history := filepath.Join(root, nativeWindowDirectory)

	var journal []byte
	attempt := func(t *testing.T) error {
		t.Helper()
		service := dataRetriever.NewChainStorer()
		defer func() { require.NoError(t, service.CloseAll()) }()
		retention, openErr := openDRWAFinalityEvidenceRetention(service, root, dbConfig, hasher.Size(), limits, false)
		require.NoError(t, openErr)
		require.Equal(t, 8192, retention.maxBytes)
		e := &drwaFinalityEvidence{storage: service, retention: retention, marshaller: codec, hasher: hasher,
			windowValidity: 596000, windowTimeFlags: flags,
			nativeHistorySelection: config.DRWANativeHistoryLimits{Bytes: 8 << 20, Entries: 32768}}
		before, getErr := retention.store.Get([]byte(finalityRetentionKey))
		require.NoError(t, getErr)
		if journal == nil {
			journal = before
		}
		require.Equal(t, journal, before)
		installErr := e.installNativeWindow(startup, dbConfig.MaxOpenFiles)
		require.Nil(t, e.windowStore)
		require.Nil(t, retention.window)
		after, getErr := retention.store.Get([]byte(finalityRetentionKey))
		require.NoError(t, getErr)
		require.Equal(t, journal, after)
		mark, getErr := retention.store.Get(nativeWindowCutoverKey)
		require.ErrorIs(t, getErr, storage.ErrKeyNotFound)
		require.Nil(t, mark)
		return installErr
	}

	// Two consecutive startups of the persisted node refuse identically.
	for i := 0; i < 2; i++ {
		err = attempt(t)
		require.EqualError(t, err, errNativeWindowContinuity.Error())
		require.ErrorIs(t, err, vm.ErrDRWAExecution)
		require.ErrorIs(t, err, drwa.ErrFinalityImport)
		require.NoDirExists(t, history)
	}
	var pins []finalityEvidencePin
	require.NoError(t, json.Unmarshal(journal, &pins))
	window, consumers := 0, &drwaFinalityEvidence{hasher: hasher}
	for _, pin := range pins {
		if finalityContainsConsumer(pin.Consumers, consumers.windowConsumer(pin.Hash)) {
			window++
		}
	}
	require.NotZero(t, window)
	t.Logf("observer3 persisted journal: %d bytes, %d pins, %d window pins; exact continuity refusal", len(journal), len(pins), window)

	// An operator-created empty history directory is not a witness.
	require.NoError(t, os.Mkdir(history, 0700))
	err = attempt(t)
	require.EqualError(t, err, errNativeWindowContinuity.Error())
	entries, err := os.ReadDir(history)
	require.NoError(t, err)
	require.Empty(t, entries)
	require.NoError(t, os.Remove(history))

	// Removing only the DRWA journal leaves a persisted node that cannot
	// open its retention owner. Only a resync of the whole node database
	// (an original startup on an empty database) installs a fresh window.
	require.NoError(t, os.RemoveAll(unit))
	service := dataRetriever.NewChainStorer()
	retention, err := openDRWAFinalityEvidenceRetention(service, root, dbConfig, hasher.Size(), limits, false)
	require.Equal(t, drwa.ErrFinalityImport, err)
	require.Nil(t, retention)
	require.NoError(t, service.CloseAll())
	require.NoDirExists(t, history)
}

// claudeCopyTree copies the files a stopped process leaves on disk.
func claudeCopyTree(t *testing.T, from, to string) {
	t.Helper()
	require.NoError(t, filepath.WalkDir(from, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(from, path)
		if err != nil {
			return err
		}
		target := filepath.Join(to, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0700)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, raw, 0600)
	}))
}

const (
	claudeObserver3StopDirEnv   = "CLAUDE_EXT3_OBSERVER3_STOP_DIR"
	claudeObserver3StopPointEnv = "CLAUDE_EXT3_OBSERVER3_STOP_POINT"
)

// Unclean stops after the resynchronized window is committed. Each point
// SIGKILLs a real process; cold reopen admits the window without a resync,
// finishes the remaining native steps and reaches the settlement notification.
var claudeObserver3StopPoints = []string{
	"after_commit_record", "after_window_replay", "after_first_settlement", "after_next_capture", "after_second_settlement",
}

func TestQualClaudeEXT3Observer3UncleanStopsAdmitted(t *testing.T) {
	replay := os.Getenv("DRWA_EXT3_REPLAY_DIR")
	if replay == "" {
		t.Skip("private observer3 replay data not mounted")
	}
	if dir := os.Getenv(claudeObserver3StopDirEnv); dir != "" {
		stop := -1
		for i, point := range claudeObserver3StopPoints {
			if point == os.Getenv(claudeObserver3StopPointEnv) {
				stop = i
			}
		}
		require.NotEqual(t, -1, stop)
		w := claudeObserver3Resync(t, replay, dir, false)
		for step := 0; step <= stop; step++ {
			w.step(step)
		}
		require.NoError(t, syscall.Kill(os.Getpid(), syscall.SIGKILL))
		t.Fatal("process survived its stop")
	}
	for i, point := range claudeObserver3StopPoints {
		t.Run(point, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "observer3", "db", "storage")
			require.NoError(t, os.MkdirAll(dir, 0700))
			seed := dataRetriever.NewChainStorer()
			_, err := openDRWAFinalityEvidenceRetention(seed, dir, config.DBConfig{BatchDelaySeconds: 1, MaxBatchSize: 1, MaxOpenFiles: 1},
				32, config.DRWAInitialProgrammeLimits{RecordBytes: 4096, AggregateBytes: 8192}, true)
			require.NoError(t, err)
			require.NoError(t, seed.CloseAll())
			child := exec.Command(os.Args[0], "-test.run=^TestQualClaudeEXT3Observer3UncleanStopsAdmitted$", "-test.count=1")
			child.Env = append(os.Environ(), claudeObserver3StopDirEnv+"="+dir, claudeObserver3StopPointEnv+"="+point)
			out, err := child.CombinedOutput()
			var exited *exec.ExitError
			require.ErrorAs(t, err, &exited, "%s", out)
			status, ok := exited.Sys().(syscall.WaitStatus)
			require.True(t, ok)
			require.True(t, status.Signaled(), "%s", out)
			require.Equal(t, syscall.SIGKILL, status.Signal(), "%s", out)

			// Cold reopen of the committed window, then the remaining steps.
			w := claudeObserver3Resync(t, replay, dir, true)
			for step := i + 1; step < len(claudeObserver3StopPoints); step++ {
				w.step(step)
			}
			if i == len(claudeObserver3StopPoints)-1 {
				// The stopped node had already finalized the next block.
				w.info = holders.NewBlockInfo(w.current.GetHeaderHash(), w.current.GetHeaderNonce(), w.current.GetRootHash())
				w.settle()
			}
			require.GreaterOrEqual(t, w.wake.calls, 1)
			w.assertNextAnchor()
		})
	}
}

type claudeObserver3Run struct {
	t                   *testing.T
	dir                 string
	service             *dataRetriever.ChainStorer
	source              *drwaFinalityEvidence
	accounts            state.AccountsAdapter
	hook                *drwaMetaFinalityImport
	wake                *qualObserverSettlementWake
	retained            []finalityEvidencePin
	headers             map[string]data.HeaderHandler
	hdr, next           data.HeaderHandler
	hdrRaw, resultRaw   []byte
	nextRaw, nextResult []byte
	selected, current   data.BaseExecutionResultHandler
	info                common.BlockInfo
}

func claudeObserver3Resync(t *testing.T, replay, dir string, persisted bool) *claudeObserver3Run {
	t.Helper()
	read := func(name string) []byte {
		raw, err := os.ReadFile(filepath.Join(replay, name))
		require.NoError(t, err)
		return raw
	}
	codec, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	w := &claudeObserver3Run{t: t, dir: dir}
	carrier, err := process.UnmarshalMetaHeaderV3(codec, read("carrier-441.bin"))
	require.NoError(t, err)
	child, err := process.UnmarshalMetaHeaderV3(codec, read("carrier-442.bin"))
	require.NoError(t, err)
	w.selected = carrier.(*block.MetaBlockV3).GetLastExecutionResult().GetExecutionResult()
	w.current = child.(*block.MetaBlockV3).GetLastExecutionResult().GetExecutionResult()
	require.Equal(t, uint64(439), w.selected.GetHeaderNonce())
	require.Greater(t, w.current.GetHeaderNonce(), w.selected.GetHeaderNonce())
	w.hdrRaw, w.resultRaw = read("header-441.bin"), read("result-441.bin")
	w.nextRaw, w.nextResult = read("header-442.bin"), read("result-442.bin")
	w.hdr, err = process.UnmarshalMetaHeaderV3(codec, w.hdrRaw)
	require.NoError(t, err)
	require.Equal(t, w.selected.GetHeaderHash(), hasher.Compute(string(w.hdrRaw)))
	w.next, err = process.UnmarshalMetaHeaderV3(codec, w.nextRaw)
	require.NoError(t, err)
	require.Equal(t, w.current.GetHeaderHash(), hasher.Compute(string(w.nextRaw)))
	require.NoError(t, json.Unmarshal(read("journal-0014.json"), &w.retained))
	require.Len(t, w.retained, 13)

	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.SupernovaFlag)
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, epoch uint32) bool {
		return flag == common.SupernovaFlag && epoch >= w.selected.GetHeaderEpoch()
	}
	dbConfig := config.DBConfig{BatchDelaySeconds: 1, MaxBatchSize: 1, MaxOpenFiles: 1}
	w.service = dataRetriever.NewChainStorer()
	t.Cleanup(func() { _ = w.service.CloseAll() })
	retention, err := openDRWAFinalityEvidenceRetention(w.service, dir, dbConfig, hasher.Size(),
		config.DRWAInitialProgrammeLimits{RecordBytes: 4096, AggregateBytes: 8192}, false)
	require.NoError(t, err)
	require.Equal(t, 8192, retention.maxBytes)
	w.source = &drwaFinalityEvidence{storage: w.service, retention: retention, marshaller: codec, hasher: hasher,
		headers: &pool.HeadersPoolStub{GetHeaderByHashCalled: func([]byte) (data.HeaderHandler, error) {
			return nil, storage.ErrKeyNotFound
		}},
		windowValidity: 596000, windowTimeFlags: flags,
		nativeHistorySelection: config.DRWANativeHistoryLimits{Bytes: 8 << 20, Entries: 32768}}
	startup := &config.DRWAInitialProgrammeStartup{OriginalDatabasePath: dir, Persisted: persisted}
	require.NoError(t, w.source.installNativeWindow(startup, dbConfig.MaxOpenFiles))
	w.headers = make(map[string]data.HeaderHandler)
	for _, pin := range w.retained {
		if pin.Unit != dataRetriever.MetaBlockUnit && pin.Unit != dataRetriever.BlockHeaderUnit {
			continue
		}
		shard := uint32(0)
		if pin.Unit == dataRetriever.MetaBlockUnit {
			shard = core.MetachainShardId
		}
		header, readErr := process.UnmarshalHeader(shard, codec, pin.Record)
		require.NoError(t, readErr)
		w.headers[string(pin.Hash)] = header
	}
	w.accounts = integrationtests.CreateInMemoryShardAccountsDB()
	t.Cleanup(func() { _ = w.accounts.Close() })
	w.info = holders.NewBlockInfo(w.selected.GetHeaderHash(), w.selected.GetHeaderNonce(), w.selected.GetRootHash())
	witness := qualR22NativeRegistrationWitness(t, w.source, w.accounts, func() common.BlockInfo { return w.info },
		func(epoch uint32, round uint64) error {
			if epoch != w.selected.GetHeaderEpoch() && epoch != w.current.GetHeaderEpoch() {
				return drwa.ErrRegistrationAckUnavailable
			}
			if round != w.selected.GetHeaderRound() && round != w.current.GetHeaderRound() {
				return drwa.ErrRegistrationAckUnavailable
			}
			return nil
		}, dir)
	require.NoError(t, witness.BindNativeRegistrationRetention(1000))
	w.wake = &qualObserverSettlementWake{RegistrationAckWitnessService: witness}
	w.hook = &drwaMetaFinalityImport{ackWitness: w.wake}
	return w
}

// Steps after the committed installation; each is safe to repeat.
func (w *claudeObserver3Run) step(i int) {
	t := w.t
	switch claudeObserver3StopPoints[i] {
	case "after_commit_record":
	case "after_window_replay":
		var anchor *drwa.RegistrationAckAnchorSnapshot
		var records []drwa.RegistrationAckRecordSnapshot
		for _, pin := range w.retained {
			if finalityContainsConsumer(pin.Consumers, w.source.windowConsumer(pin.Hash)) {
				header := w.headers[string(pin.Hash)]
				require.NotNil(t, header)
				require.NoError(t, w.source.PinNativeWindowRecord(pin.Unit, header, pin.Hash, pin.Record, nil, nil))
			}
			if pin.Anchor != nil {
				anchor = pin.Anchor
				records = append(records, drwa.RegistrationAckRecordSnapshot{
					Unit: pin.Unit, Shard: core.MetachainShardId, Epoch: pin.Epoch, Hash: pin.Hash, Record: pin.Record,
				})
			}
		}
		if anchor != nil {
			require.NoError(t, w.source.retainRegistrationAnchorRecords(*anchor, records))
		}
	case "after_first_settlement":
		for unit, raw := range map[dataRetriever.UnitType][]byte{dataRetriever.MetaBlockUnit: w.hdrRaw, dataRetriever.ExecutionResultsUnit: w.resultRaw} {
			writer, _ := qualEvidenceNativeStorer(t, w.dir, unit, w.hdr.GetEpoch())
			w.service.AddStorer(unit, writer)
			require.NoError(t, writer.PutInEpoch(w.selected.GetHeaderHash(), raw, w.hdr.GetEpoch()))
			writer.ClearCache()
		}
		w.settle()
	case "after_next_capture":
		require.NoError(t, w.source.PinNativeWindowRecord(dataRetriever.MetaBlockUnit, w.next, w.current.GetHeaderHash(), w.nextRaw, nil, nil))
		require.NoError(t, w.source.PinNativeWindowRecord(dataRetriever.ExecutionResultsUnit, w.next, w.current.GetHeaderHash(), w.nextResult, nil, nil))
	case "after_second_settlement":
		w.info = holders.NewBlockInfo(w.current.GetHeaderHash(), w.current.GetHeaderNonce(), w.current.GetRootHash())
		w.settle()
	}
}

func (w *claudeObserver3Run) settle() {
	calls := w.wake.calls
	require.NoError(w.t, w.hook.ReconcileDRWARegistrationAckRetention())
	require.Equal(w.t, calls+1, w.wake.calls)
}

func (w *claudeObserver3Run) assertNextAnchor() {
	t := w.t
	raw, err := w.source.retention.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	require.Less(t, len(raw), 8192)
	var pins []finalityEvidencePin
	require.NoError(t, json.Unmarshal(raw, &pins))
	require.Len(t, pins, 2)
	for _, pin := range pins {
		require.NotNil(t, pin.Anchor)
		require.Equal(t, w.current.GetHeaderNonce(), pin.Anchor.Nonce)
	}
	got, err := w.source.readRetained(dataRetriever.ExecutionResultsUnit, w.next.GetEpoch(), w.current.GetHeaderHash())
	require.NoError(t, err)
	require.Equal(t, w.nextResult, got)
}
