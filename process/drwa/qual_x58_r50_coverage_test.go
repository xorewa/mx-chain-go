package drwa

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// The selected native store, not the caller's record, supplies the detached
// history. These cases exercise the reader's byte meter and refusal paths.
func TestX58R50NativeHolderHistoryData(t *testing.T) {
	x := newQualR31C1ShardWith(t, nil)
	read := x.f.NativeHolderHistoryData(x.source)
	require.NotNil(t, read)
	require.Nil(t, x.f.NativeHolderHistoryData(nil))
	require.Nil(t, x.f.NativeHolderHistoryData(&qualR31C1ShardSource{}))
	key := []byte(holderProfileKeyPrefix + "TEST-ONLY-r50")
	records := &pendingFinalRecords{codec: x.f.holderPrior.codec}
	physical, err := records.key("final", key)
	require.NoError(t, err)
	origin := bytes.Repeat([]byte{0x31}, x.args.Hasher.Size())
	encoded, err := records.encode(pendingFinalCandidate{key: key, version: 1, body: []byte("TEST-ONLY body"), origin: origin})
	require.NoError(t, err)
	before, err := x.local.Commit()
	require.NoError(t, err)
	missing, used, err := read(before, key, false, x.args.RecipientEvidenceBytes)
	require.NoError(t, err)
	require.Empty(t, missing.Encoded)
	require.Equal(t, len(physical), used)
	qualRecordPut(t, &qualNativeStore{AccountsAdapter: x.local}, physical, encoded)
	root, err := x.local.Commit()
	require.NoError(t, err)
	actual, used, err := read(root, key, false, x.args.RecipientEvidenceBytes)
	require.NoError(t, err)
	require.Equal(t, encoded, actual.Encoded)
	require.Equal(t, origin, actual.Origin)
	require.Equal(t, len(physical)+len(encoded), used)
	for _, input := range []struct {
		name      string
		root, key []byte
		budget    int
	}{
		{"short_root", root[:len(root)-1], key, x.args.RecipientEvidenceBytes},
		{"bad_key", root, []byte("ordinary"), x.args.RecipientEvidenceBytes},
		{"zero_budget", root, key, 0},
		{"over_budget", root, key, x.args.RecipientEvidenceBytes + 1},
		{"short_locator", root, key, len(physical) - 1},
		{"short_value", root, key, len(physical) + len(encoded) - 1},
	} {
		t.Run(input.name, func(t *testing.T) {
			out, _, readErr := read(input.root, input.key, false, input.budget)
			require.Error(t, readErr)
			require.Empty(t, out.Encoded)
		})
	}
	qualRecordPut(t, &qualNativeStore{AccountsAdapter: x.local}, physical, []byte("TEST-ONLY malformed"))
	badRoot, err := x.local.Commit()
	require.NoError(t, err)
	bad, _, err := read(badRoot, key, false, x.args.RecipientEvidenceBytes)
	require.Error(t, err)
	require.Empty(t, bad.Encoded)
	require.NoError(t, x.local.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
	valid, _, err := read(root, key, false, x.args.RecipientEvidenceBytes)
	require.NoError(t, err)
	require.Equal(t, encoded, valid.Encoded)
}

func TestX58R50NativeHolderCandidateData(t *testing.T) {
	x := newQualR31C1ShardWith(t, nil)
	encode := x.f.NativeHolderCandidateData(x.source)
	require.NotNil(t, encode)
	require.Nil(t, x.f.NativeHolderCandidateData(nil))
	require.Nil(t, x.f.NativeHolderCandidateData(&qualR31C1ShardSource{}))
	key := []byte(HolderDecisionKeyPrefix + "TEST-ONLY-r50")
	origin := bytes.Repeat([]byte{0x32}, x.args.Hasher.Size())
	record, err := encode(key, 1, nil, []byte("TEST-ONLY decision"), origin)
	require.NoError(t, err)
	require.NotEmpty(t, record.Encoded)
	require.Equal(t, origin, record.Origin)
	for _, specimen := range []struct {
		key         []byte
		version     uint64
		predecessor []byte
		body        []byte
		origin      []byte
	}{
		{[]byte("ordinary"), 1, nil, []byte("body"), origin},
		{key, 0, nil, []byte("body"), origin},
		{key, 1, nil, []byte("body"), origin[:1]},
		{key, 1, []byte("short"), []byte("body"), origin},
		{key, 1, nil, nil, origin},
	} {
		bad, makeErr := encode(specimen.key, specimen.version, specimen.predecessor, specimen.body, specimen.origin)
		require.Error(t, makeErr)
		require.Empty(t, bad.Encoded)
	}
}

func TestX58R50InitialCarriedStoreLifecycle(t *testing.T) {
	var absent *InitialCarriedStore
	require.ErrorIs(t, absent.Put([]byte("k"), []byte("v")), ErrFinalityImport)
	_, _, err := absent.Get([]byte("k"))
	require.ErrorIs(t, err, ErrFinalityImport)
	require.ErrorIs(t, absent.Delete([]byte("k")), ErrFinalityImport)
	_, err = absent.Empty()
	require.ErrorIs(t, err, ErrFinalityImport)
	require.ErrorIs(t, absent.Close(), ErrFinalityImport)
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing"))
	_, err = NewInitialCarriedStore()
	require.ErrorIs(t, err, ErrFinalityImport)
	t.Setenv("TMPDIR", t.TempDir())
	store, err := NewInitialCarriedStore()
	require.NoError(t, err)
	path := store.path
	t.Cleanup(func() {
		if store.db != nil {
			require.NoError(t, store.Close())
		}
	})
	empty, err := store.Empty()
	require.NoError(t, err)
	require.True(t, empty)
	_, present, err := store.Get([]byte("k"))
	require.NoError(t, err)
	require.False(t, present)
	require.ErrorIs(t, store.Put(nil, []byte("v")), ErrFinalityImport)
	require.ErrorIs(t, store.Put([]byte("k"), nil), ErrFinalityImport)
	require.NoError(t, store.Put([]byte("k"), []byte("v")))
	require.ErrorIs(t, store.Put([]byte("k"), []byte("other")), ErrFinalityImport)
	empty, err = store.Empty()
	require.NoError(t, err)
	require.False(t, empty)
	got, present, err := store.Get([]byte("k"))
	require.NoError(t, err)
	require.True(t, present)
	require.Equal(t, []byte("v"), got)
	require.ErrorIs(t, store.Delete(nil), ErrFinalityImport)
	require.NoError(t, store.Delete([]byte("k")))
	empty, err = store.Empty()
	require.NoError(t, err)
	require.True(t, empty)
	require.NoError(t, store.Close())
	_, err = os.Stat(path)
	require.True(t, errors.Is(err, os.ErrNotExist))
	require.ErrorIs(t, store.Close(), ErrFinalityImport)
	_, _, err = store.Get([]byte("k"))
	require.ErrorIs(t, err, ErrFinalityImport)
}

func TestX58R50InitialCarriedStoreLevelDBOpenFailure(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	var prior syscall.Rlimit
	require.NoError(t, syscall.Getrlimit(syscall.RLIMIT_NOFILE, &prior))
	limited := prior
	limited.Cur = 0
	var store *InitialCarriedStore
	var openErr, restoreErr error
	func() {
		defer func() { restoreErr = syscall.Setrlimit(syscall.RLIMIT_NOFILE, &prior) }()
		require.NoError(t, syscall.Setrlimit(syscall.RLIMIT_NOFILE, &limited))
		store, openErr = NewInitialCarriedStore()
	}()
	require.NoError(t, restoreErr)
	require.Nil(t, store)
	require.ErrorIs(t, openErr, ErrFinalityImport)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(openErr), "this node cannot open its own work store")
}

func TestX58R50InitialShardMetaRootSpill(t *testing.T) {
	x := newQualR31C1ShardWith(t, nil)
	store, err := NewInitialCarriedStore()
	require.NoError(t, err)
	t.Cleanup(func() {
		if store.db != nil {
			require.NoError(t, store.Close())
		}
	})
	size := x.args.Hasher.Size()
	legacy, err := initialShardMetaRootSpill(x.legacyHeader, x.legacy, store, x.args.Marshaller, size)
	require.NoError(t, err)
	require.Equal(t, x.legacyRoot, legacy)
	_, err = initialShardMetaRootSpill(x.originHeader, x.origin, store, x.args.Marshaller, size)
	require.ErrorIs(t, err, ErrFinalityImport)
	result := qualR31C1Result(x.originHeader, x.origin, x.originRoot)
	raw, err := x.args.Marshaller.Marshal(result)
	require.NoError(t, err)
	require.NoError(t, store.Put(x.origin, raw))
	root, err := initialShardMetaRootSpill(x.originHeader, x.origin, store, x.args.Marshaller, size)
	require.NoError(t, err)
	require.Equal(t, x.originRoot, root)
	empty, err := store.Empty()
	require.NoError(t, err)
	require.True(t, empty)
	require.NoError(t, store.Put(x.legacy, raw))
	_, err = initialShardMetaRootSpill(x.legacyHeader, x.legacy, store, x.args.Marshaller, size)
	require.ErrorIs(t, err, ErrFinalityImport)
	require.NoError(t, store.Delete(x.legacy))
	wrongRoot := qualR31C1Result(x.originHeader, x.origin, x.originRoot[:1])
	wrongRaw, err := x.args.Marshaller.Marshal(wrongRoot)
	require.NoError(t, err)
	require.NoError(t, store.Put(x.origin, wrongRaw))
	_, err = initialShardMetaRootSpill(x.originHeader, x.origin, store, x.args.Marshaller, size)
	require.ErrorIs(t, err, ErrFinalityImport)
	require.NoError(t, store.Delete(x.origin))
	require.NoError(t, store.Put(x.origin, []byte("not a native result")))
	_, err = initialShardMetaRootSpill(x.originHeader, x.origin, store, x.args.Marshaller, size)
	require.ErrorIs(t, err, ErrFinalityImport)
	require.NoError(t, store.Close())
	_, err = initialShardMetaRootSpill(x.originHeader, x.origin, store, x.args.Marshaller, size)
	require.ErrorIs(t, err, ErrFinalityImport)
}

func TestX58R50InitialCarriedStoreCorruptAndClosed(t *testing.T) {
	store, err := NewInitialCarriedStore()
	require.NoError(t, err)
	path := store.path
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(path)) })
	require.NoError(t, store.db.Put([]byte("empty"), nil, nil))
	_, _, err = store.Get([]byte("empty"))
	require.ErrorIs(t, err, ErrFinalityImport)
	require.NoError(t, store.db.Close())
	_, _, err = store.Get([]byte("empty"))
	require.ErrorIs(t, err, ErrFinalityImport)
	_, err = store.Empty()
	require.ErrorIs(t, err, ErrFinalityImport)
	require.ErrorIs(t, store.Close(), ErrFinalityImport)
}

func TestX58R50InitialCarriedStoreRemoveFailure(t *testing.T) {
	store, err := NewInitialCarriedStore()
	require.NoError(t, err)
	actualPath := store.path
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(actualPath)) })

	// The matrix maps the test process to root in a user namespace, where
	// chmod cannot force removal to fail. A procfs descriptor for this test's
	// own store remains protected in both that namespace and ordinary runs.
	dir, err := os.Open(actualPath)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, dir.Close()) })
	protectedPath := fmt.Sprintf("/proc/self/fd/%d", dir.Fd())
	_, err = os.Lstat(protectedPath)
	require.NoError(t, err)
	require.ErrorIs(t, os.Remove(protectedPath), os.ErrPermission)
	store.path = protectedPath
	require.ErrorIs(t, store.Close(), ErrFinalityImport)
	require.DirExists(t, actualPath)
}
