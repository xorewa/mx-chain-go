package processing

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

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
	"github.com/syndtr/goleveldb/leveldb/opt"
)

const (
	claudeRestartGapDirEnv   = "CLAUDE_EXT3_RESTART_GAP_DIR"
	claudeRestartGapPointEnv = "CLAUDE_EXT3_RESTART_GAP_POINT"
	claudeRestartGapExit     = 86
	// Owner entry 326: a revocation that cannot be made durable stops the
	// node through its stop channel and holds the save; the child process
	// models that stop by exiting from the hold with this status.
	claudeRestartGapPanicExit = 88
	claudeRestartGapNative    = "ordinary-native-writer"
)

// The ACK store refuses the revocation write or the cutover commit, or the
// process stops inside either write or inside the owner's close.
type claudeRestartGapACK struct {
	storage.Storer
	refuseRevoke  bool
	exitOnRevoke  bool
	exitOnClose   bool
	commitExit    bool
	commitWritten bool
}

func (s *claudeRestartGapACK) Put(key, value []byte) error {
	if !bytes.Equal(key, nativeWindowCutoverKey) {
		return s.Storer.Put(key, value)
	}
	if bytes.Equal(value, nativeWindowIncompleteMark) {
		if s.exitOnRevoke {
			os.Exit(claudeRestartGapExit)
		}
		if s.refuseRevoke {
			return errors.New("ACK revocation write unavailable")
		}
		return s.Storer.Put(key, value)
	}
	if s.commitExit {
		if s.commitWritten {
			if err := s.Storer.Put(key, value); err != nil {
				return err
			}
		}
		os.Exit(claudeRestartGapExit)
	}
	return s.Storer.Put(key, value)
}

func (s *claudeRestartGapACK) Close() error {
	err := s.Storer.Close()
	if s.exitOnClose {
		os.Exit(claudeRestartGapExit)
	}
	return err
}

type claudeRestartGapNode struct {
	chain   *dataRetriever.ChainStorer
	e       *drwaFinalityEvidence
	startup *config.DRWAInitialProgrammeStartup
}

func claudeRestartGapOpen(t *testing.T, dir string, fresh bool, entries int, cleanup bool) *claudeRestartGapNode {
	t.Helper()
	chain := dataRetriever.NewChainStorer()
	if cleanup {
		t.Cleanup(func() { _ = chain.CloseAll() })
	}
	hasher := blake2b.NewBlake2b()
	p, err := openDRWAFinalityEvidenceRetention(chain, dir, qualEvidenceDBConfig(), hasher.Size(),
		config.DRWAInitialProgrammeLimits{RecordBytes: 4096, AggregateBytes: 8192}, fresh)
	require.NoError(t, err)
	return &claudeRestartGapNode{
		chain: chain,
		e: &drwaFinalityEvidence{storage: chain, retention: p, hasher: hasher, marshaller: &marshal.GogoProtoMarshalizer{},
			windowValidity: 596000, windowTimeFlags: qualWindowTimeFlags(),
			nativeHistorySelection: config.DRWANativeHistoryLimits{Bytes: 8192, Entries: entries}},
		startup: &config.DRWAInitialProgrammeStartup{OriginalDatabasePath: dir, Persisted: !fresh},
	}
}

func claudeRestartGapHeader(t *testing.T, e *drwaFinalityEvidence, nonce uint64) (*block.MetaBlockV3, []byte, []byte) {
	t.Helper()
	header := &block.MetaBlockV3{Nonce: nonce, Round: nonce + 1, Epoch: 2, TimestampMs: 1000 + nonce,
		LastExecutionResult: &block.MetaExecutionResultInfo{}}
	raw, err := e.marshaller.Marshal(header)
	require.NoError(t, err)
	return header, e.hasher.Compute(string(raw)), raw
}

func claudeRestartGapPin(t *testing.T, e *drwaFinalityEvidence, nonce uint64) error {
	t.Helper()
	header, hash, raw := claudeRestartGapHeader(t, e, nonce)
	return e.PinNativeWindowRecord(dataRetriever.MetaBlockUnit, header, hash, raw, nil, nil)
}

// claudeRestartGapWriter stands in for the ordinary header writer. It
// follows process/block observeNativeWindow: capture, record a rejected
// capture, then write the native record synchronously.
type claudeRestartGapWriter struct {
	t      *testing.T
	e      *drwaFinalityEvidence
	native *leveldb.DB
}

func (w *claudeRestartGapWriter) capture(nonce uint64) {
	if err := claudeRestartGapPin(w.t, w.e, nonce); err != nil {
		w.e.RecordNativeWindowFault(err)
	}
}

func (w *claudeRestartGapWriter) write(nonce uint64) {
	_, hash, raw := claudeRestartGapHeader(w.t, w.e, nonce)
	require.NoError(w.t, w.native.Put(hash, raw, &opt.WriteOptions{Sync: true}))
}

func (w *claudeRestartGapWriter) save(nonce uint64) {
	w.capture(nonce)
	w.write(nonce)
}

// Each point stops a real process. A refused point must find a durable
// revocation; an admitted point must find every natively written record in
// the history it admits.
var claudeRestartGapPoints = []struct {
	name     string
	entries  int
	exit     int
	admit    bool
	native   []uint64
	captured []uint64
}{
	{name: "install_before_commit_record", entries: 1},
	{name: "install_after_commit_record", entries: 1, admit: true},
	{name: "capture_durable_before_native_write", entries: 1, admit: true, captured: []uint64{7}},
	{name: "after_native_write", entries: 1, admit: true, native: []uint64{7}, captured: []uint64{7}},
	{name: "rejected_capture_before_revocation", entries: 1, admit: true, native: []uint64{7}, captured: []uint64{7}},
	{name: "inside_ack_revocation_after_history_refused", entries: 1, admit: true, native: []uint64{7}, captured: []uint64{7}},
	{name: "history_revocation_durable_before_native_write", entries: 1, native: []uint64{7}, captured: []uint64{7}},
	{name: "history_revocation_durable_after_native_write", entries: 1, native: []uint64{7, 8}, captured: []uint64{7}},
	{name: "ack_revocation_durable_after_native_write", entries: 1, native: []uint64{7, 8}, captured: []uint64{7}},
	{name: "no_revocation_durable_fail_stop", entries: 1, exit: claudeRestartGapPanicExit, admit: true, native: []uint64{7}, captured: []uint64{7}},
	{name: "fail_stop_recovered_then_next_fault", entries: 1, admit: true, native: []uint64{7}, captured: []uint64{7}},
	{name: "late_fault_revoked_through_reopen_after_native_write", entries: 16, native: []uint64{7, 8}, captured: []uint64{7}},
	{name: "late_fault_not_durable_fail_stop", entries: 16, exit: claudeRestartGapPanicExit, admit: true, native: []uint64{7}, captured: []uint64{7}},
	{name: "inside_close_after_ack_close", entries: 16, admit: true, native: []uint64{7}, captured: []uint64{7}},
	{name: "after_clean_close", entries: 16, admit: true, native: []uint64{7}, captured: []uint64{7}},
	{name: "unclean_stop_after_clean_reopen", entries: 16, admit: true, native: []uint64{7, 9}, captured: []uint64{7, 9}},
	{name: "clean_close_twice", entries: 16, admit: true, native: []uint64{7, 9}, captured: []uint64{7, 9}},
}

func claudeRestartGapChild(t *testing.T, dir, point string, entries int) {
	native, err := leveldb.OpenFile(filepath.Join(dir, claudeRestartGapNative), nil)
	require.NoError(t, err)
	n := claudeRestartGapOpen(t, dir, true, entries, false)
	n.e.stopNode = func(description string) { fmt.Println("controlled stop requested:", description) }
	n.e.parkNativeWindow = func() { os.Exit(claudeRestartGapPanicExit) }
	w := &claudeRestartGapWriter{t: t, e: n.e, native: native}
	switch point {
	case "install_before_commit_record", "install_after_commit_record":
		n.e.retention.store = &claudeRestartGapACK{Storer: n.e.retention.store, commitExit: true,
			commitWritten: point == "install_after_commit_record"}
	case "inside_close_after_ack_close":
		n.e.retention.store = &claudeRestartGapACK{Storer: n.e.retention.store, exitOnClose: true}
	}
	require.NoError(t, n.e.installNativeWindow(n.startup, qualEvidenceDBConfig().MaxOpenFiles))
	if point == "capture_durable_before_native_write" {
		w.capture(7)
		require.Nil(t, n.e.windowFault)
		os.Exit(claudeRestartGapExit)
	}
	w.save(7)
	require.Nil(t, n.e.windowFault)
	switch point {
	case "after_native_write":
		os.Exit(claudeRestartGapExit)
	case "inside_close_after_ack_close":
		_ = n.chain.CloseAll()
		os.Exit(claudeRestartGapExit + 1)
	case "after_clean_close":
		require.NoError(t, n.chain.CloseAll())
		os.Exit(claudeRestartGapExit)
	case "unclean_stop_after_clean_reopen", "clean_close_twice":
		require.NoError(t, n.chain.CloseAll())
		n = claudeRestartGapOpen(t, dir, false, entries, false)
		require.NoError(t, n.e.installNativeWindow(n.startup, qualEvidenceDBConfig().MaxOpenFiles))
		w.e = n.e
		w.save(9)
		require.Nil(t, n.e.windowFault)
		if point == "clean_close_twice" {
			require.NoError(t, n.chain.CloseAll())
		}
		os.Exit(claudeRestartGapExit)
	case "late_fault_revoked_through_reopen_after_native_write":
		// A native save reaches the capture after the owner closed.
		require.NoError(t, n.chain.CloseAll())
		w.save(8)
		require.ErrorIs(t, n.e.windowFault, leveldb.ErrClosed)
		os.Exit(claudeRestartGapExit)
	case "late_fault_not_durable_fail_stop":
		require.NoError(t, n.chain.CloseAll())
		holder, holdErr := leveldb.OpenFile(filepath.Join(dir, nativeWindowDirectory), &opt.Options{ErrorIfMissing: true})
		require.NoError(t, holdErr)
		defer func() { _ = holder.Close() }()
		w.save(8)
		os.Exit(claudeRestartGapExit + 1)
	}

	rejected := claudeRestartGapPin(t, n.e, 8)
	// Lane I2 I1: the site's vm creator; node-local with the cause kept.
	require.ErrorIs(t, rejected, errNativeWindowCapacity)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(rejected))
	switch point {
	case "rejected_capture_before_revocation":
		os.Exit(claudeRestartGapExit)
	case "history_revocation_durable_before_native_write", "history_revocation_durable_after_native_write":
		n.e.RecordNativeWindowFault(rejected)
		if point == "history_revocation_durable_after_native_write" {
			w.write(8)
		}
		os.Exit(claudeRestartGapExit)
	}
	// The history owner cannot persist the revocation.
	require.NoError(t, n.e.windowStore.Close())
	switch point {
	case "inside_ack_revocation_after_history_refused":
		n.e.retention.store = &claudeRestartGapACK{Storer: n.e.retention.store, exitOnRevoke: true}
		n.e.RecordNativeWindowFault(rejected)
		os.Exit(claudeRestartGapExit + 1)
	case "ack_revocation_durable_after_native_write":
		n.e.RecordNativeWindowFault(rejected)
		w.write(8)
		os.Exit(claudeRestartGapExit)
	}
	// Nothing can hold the revocation: the history is locked by another
	// handle and the ACK store refuses the write.
	holder, err := leveldb.OpenFile(filepath.Join(dir, nativeWindowDirectory), &opt.Options{ErrorIfMissing: true})
	require.NoError(t, err)
	n.e.retention.store = &claudeRestartGapACK{Storer: n.e.retention.store, refuseRevoke: true}
	if point == "no_revocation_durable_fail_stop" {
		w.save(8)
		os.Exit(claudeRestartGapExit + 1)
	}
	// A held save never reaches its native write, and the next fault is held
	// again because nothing is durably revoked.
	stopped := func(nonce uint64) bool {
		held := make(chan bool, 1)
		n.e.parkNativeWindow = func() { held <- true; runtime.Goexit() }
		done := make(chan struct{})
		go func() {
			defer close(done)
			w.save(nonce)
		}()
		<-done
		select {
		case <-held:
			return true
		default:
			return false
		}
	}
	require.True(t, stopped(8))
	require.ErrorContains(t, n.e.windowFault, "ACK revocation write unavailable")
	require.True(t, stopped(9))
	require.ErrorIs(t, n.e.windowFault, leveldb.ErrClosed)
	require.False(t, n.e.windowRevoked)
	require.True(t, n.e.stopRequested)
	require.NoError(t, holder.Close())
	os.Exit(claudeRestartGapExit)
}

func claudeRestartGapNativeKeys(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	db, err := leveldb.OpenFile(filepath.Join(dir, claudeRestartGapNative), &opt.Options{ErrorIfMissing: true, ReadOnly: true})
	require.NoError(t, err)
	defer func() { require.NoError(t, db.Close()) }()
	records := make(map[string][]byte)
	iter := db.NewIterator(nil, nil)
	defer iter.Release()
	for iter.Next() {
		records[string(iter.Key())] = bytes.Clone(iter.Value())
	}
	require.NoError(t, iter.Error())
	return records
}

func TestQualClaudeEXT3RestartGapCrashPoints(t *testing.T) {
	if dir := os.Getenv(claudeRestartGapDirEnv); dir != "" {
		for _, point := range claudeRestartGapPoints {
			if point.name == os.Getenv(claudeRestartGapPointEnv) {
				claudeRestartGapChild(t, dir, point.name, point.entries)
			}
		}
		t.Fatal("crash point was not reached")
	}
	for _, point := range claudeRestartGapPoints {
		t.Run(point.name, func(t *testing.T) {
			dir := t.TempDir()
			child := exec.Command(os.Args[0], "-test.run=^TestQualClaudeEXT3RestartGapCrashPoints$", "-test.count=1")
			child.Env = append(os.Environ(), claudeRestartGapDirEnv+"="+dir, claudeRestartGapPointEnv+"="+point.name)
			out, err := child.CombinedOutput()
			var exited *exec.ExitError
			require.ErrorAs(t, err, &exited, "%s", out)
			want := claudeRestartGapExit
			if point.exit != 0 {
				want = point.exit
				require.Contains(t, string(out), "native window retention", "%s", out)
				require.True(t, strings.Contains(string(out), "controlled stop requested: DRWA native window revocation is not durable"), "%s", out)
				require.False(t, strings.Contains(string(out), "panic:"), "%s", out)
			}
			require.Equal(t, want, exited.ExitCode(), "%s", out)

			natives := claudeRestartGapNativeKeys(t, dir)
			n := claudeRestartGapOpen(t, dir, false, point.entries, true)
			require.Len(t, natives, len(point.native))
			for _, nonce := range point.native {
				_, hash, raw := claudeRestartGapHeader(t, n.e, nonce)
				require.Equal(t, raw, natives[string(hash)])
			}
			frame, err := n.e.retention.store.Get([]byte(finalityRetentionKey))
			require.NoError(t, err)
			require.JSONEq(t, "[]", string(frame))

			err = n.e.installNativeWindow(n.startup, qualEvidenceDBConfig().MaxOpenFiles)
			if point.admit {
				require.NoError(t, err)
				require.Same(t, n.e.windowStore, n.e.retention.window)
				// Every natively written record is in the admitted window.
				for hash, raw := range natives {
					header, _, _ := claudeRestartGapHeader(t, n.e, 0)
					got, readErr := n.e.windowStore.read(dataRetriever.MetaBlockUnit, []byte(hash), &header.Epoch)
					require.NoError(t, readErr)
					require.Equal(t, raw, got)
				}
				for _, nonce := range []uint64{7, 8, 9} {
					header, hash, raw := claudeRestartGapHeader(t, n.e, nonce)
					got, readErr := n.e.windowStore.read(dataRetriever.MetaBlockUnit, hash, &header.Epoch)
					kept := false
					for _, c := range point.captured {
						kept = kept || c == nonce
					}
					if kept {
						require.NoError(t, readErr)
						require.Equal(t, raw, got)
						continue
					}
					require.ErrorIs(t, readErr, storage.ErrKeyNotFound)
				}
				// The admitted window keeps capturing after the restart.
				if point.entries > len(point.captured) {
					require.NoError(t, claudeRestartGapPin(t, n.e, 10))
				}
				return
			}
			require.EqualError(t, err, errNativeWindowContinuity.Error())
			require.ErrorIs(t, err, vm.ErrDRWAExecution)
			require.ErrorIs(t, err, drwa.ErrFinalityImport)
			require.Nil(t, n.e.windowStore)
			require.Nil(t, n.e.retention.window)
			require.Equal(t, err, n.e.installNativeWindow(n.startup, qualEvidenceDBConfig().MaxOpenFiles))
			after, err := n.e.retention.store.Get([]byte(finalityRetentionKey))
			require.NoError(t, err)
			require.Equal(t, frame, after)
		})
	}
}
