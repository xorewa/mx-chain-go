package state_test

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	storageFactory "github.com/multiversx/mx-chain-storage-go/factory"
)

// Refusals of the protected child writer and resolver through the public
// functions of a real AccountsDB over a real disk store: every input the
// owning operation could get wrong, and a disk read that fails at each point
// of a request. Each refusal must leave the account store as it was.

var errClosingDisk = errors.New("selected disk read failure")

// closingDisk fails the at-th read of the disk store.
type closingDisk struct {
	common.BaseStorer
	at, calls int
	hit       bool
	// putAt fails the putAt-th write instead.
	putAt, puts int
}

func (d *closingDisk) Put(key, value []byte) error {
	d.puts++
	if d.puts == d.putAt {
		d.hit = true
		return errClosingDisk
	}
	return d.BaseStorer.Put(key, value)
}

func (d *closingDisk) Get(key []byte) ([]byte, error) {
	d.calls++
	if d.calls == d.at {
		d.hit = true
		return nil, errClosingDisk
	}
	return d.BaseStorer.Get(key)
}

type closingChildWorld struct {
	t         *testing.T
	path      string
	disk      *closingDisk
	adb       *state.AccountsDB
	main      common.Trie
	close     func()
	address   []byte
	key       []byte
	leaf      []byte
	sibling   []byte
	record    []byte
	committed []byte
	locators  []state.ProtectedChildLocator
	located   error
}

const closingVersion = core.AutoBalanceEnabled

// closingSecond is a second account with a protected child of its own, still
// empty.
var closingSecond = bytes.Repeat([]byte{5}, 32)

func (w *closingChildWorld) decode(owner, key, raw []byte) ([]byte, error) {
	if !(bytes.Equal(owner, w.address) || bytes.Equal(owner, closingSecond)) || !bytes.HasPrefix(key, []byte(core.ProtectedKeyPrefix)) || len(raw) != 32 {
		return nil, errors.New("invalid fixture locator")
	}
	return raw, nil
}

// open opens the disk store itself, with a batch that is written only when
// the store is closed: the serial store of the storage module swaps its
// batch before it queues the batch's write, so a read from another goroutine
// in that gap misses a key that was just put, and the trie commits from
// several goroutines. With no write before the close there is no such gap,
// and every failure in these tests is the one the test selected.
func (w *closingChildWorld) open() {
	disk, err := storageunit.NewDB(storageFactory.ArgDB{
		DBType: storageunit.LvlDBSerial, Path: w.path,
		BatchDelaySeconds: 3600, MaxBatchSize: 1 << 20, MaxOpenFiles: 10,
	})
	require.NoError(w.t, err)
	w.disk = &closingDisk{BaseStorer: disk}
	w.adb, w.main, _, w.close = qualA19AccountsOnStore(w.t, w.disk, w.decode, &state.ProtectedChildCheckpoints{
		Locate:      func(common.RootHashHolder) ([]state.ProtectedChildLocator, error) { return w.locators, w.located },
		Retained:    func() ([]common.RootHashHolder, error) { return nil, nil },
		MaxLocators: 2, MaxCheckpoints: 2, MaxBytes: 1 << 20,
	})
}

// newClosingChildWorld commits an account with one protected child that holds
// one leaf, then reopens the store so that nothing of it is in memory.
func newClosingChildWorld(t *testing.T) *closingChildWorld {
	w := &closingChildWorld{t: t, path: filepath.Join(t.TempDir(), "closing"), address: bytes.Repeat([]byte{1}, 32),
		key: []byte(core.ProtectedKeyPrefix + "fixture/closing/child"), leaf: []byte("closing leaf"), sibling: []byte("sibling leaf")}
	w.open()
	// Other accounts, other items of the account and a second leaf of the
	// child, so that the main trie, the account's data trie and the child
	// each have more than one node on disk.
	for i := byte(0); i < 16; i++ {
		other, loadErr := w.adb.LoadAccount(bytes.Repeat([]byte{0x40 + i}, 32))
		require.NoError(t, loadErr)
		other.(state.UserAccountHandler).IncreaseNonce(1)
		require.NoError(t, w.adb.SaveAccount(other))
	}
	user, err := w.adb.LoadAccount(w.address)
	require.NoError(t, err)
	require.NoError(t, user.(state.UserAccountHandler).SaveKeyValue(w.key, common.EmptyTrieHash))
	for i := byte(0); i < 16; i++ {
		require.NoError(t, user.(state.UserAccountHandler).SaveKeyValue([]byte{'i', 't', 'e', 'm', i}, []byte{1, i}))
	}
	require.NoError(t, w.adb.SaveAccount(user))
	second, err := w.adb.LoadAccount(closingSecond)
	require.NoError(t, err)
	require.NoError(t, second.(state.UserAccountHandler).SaveKeyValue(w.key, common.EmptyTrieHash))
	require.NoError(t, w.adb.SaveAccount(second))
	_, err = w.adb.Commit()
	require.NoError(t, err)
	w.record = w.childRoot(nil, "first value")
	require.NoError(t, w.adb.StageProtectedChildTrie(w.address, w.key, common.EmptyTrieHash, w.record,
		[]core.TrieData{{Key: w.leaf, Value: []byte("first value"), Version: closingVersion},
			{Key: w.sibling, Value: []byte("sibling value"), Version: closingVersion}}))
	root, err := w.adb.Commit()
	require.NoError(t, err)
	w.committed = root
	w.reopen()
	return w
}

// reopen closes the store and opens it again at the committed root.
func (w *closingChildWorld) reopen() {
	w.close()
	w.open()
	require.NoError(w.t, w.adb.RecreateTrie(holders.NewDefaultRootHashesHolder(w.committed)))
}

// childRoot is the root of a detached child holding the leaf with value and
// the sibling leaf, unless without names the sibling.
func (w *closingChildWorld) childRoot(without []byte, value string) []byte {
	detached, err := w.main.Recreate(holders.NewDefaultRootHashesHolder(common.EmptyTrieHash))
	require.NoError(w.t, err)
	require.NoError(w.t, detached.(state.DataTrie).UpdateWithVersion(w.leaf, []byte(value), closingVersion))
	if !bytes.Equal(without, w.sibling) {
		require.NoError(w.t, detached.(state.DataTrie).UpdateWithVersion(w.sibling, []byte("sibling value"), closingVersion))
	}
	root, err := detached.RootHash()
	require.NoError(w.t, err)
	return root
}

func (w *closingChildWorld) root() []byte {
	root, err := w.adb.RootHash()
	require.NoError(w.t, err)
	return root
}

// refused runs a request that must fail and leave nothing after the owning
// operation's revert.
func (w *closingChildWorld) refused(label string, run func() error) error {
	w.t.Helper()
	before, journal := w.root(), w.adb.JournalLen()
	err := run()
	require.Error(w.t, err, label)
	require.NoError(w.t, w.adb.RevertToSnapshot(journal), label)
	require.Equal(w.t, before, w.root(), label)
	return err
}

func (w *closingChildWorld) update(value string) []core.TrieData {
	return []core.TrieData{{Key: bytes.Clone(w.leaf), Value: []byte(value), Version: closingVersion}}
}

func TestQualClosingProtectedChildWriterRefusesEveryWrongInput(t *testing.T) {
	w := newClosingChildWorld(t)
	next := w.childRoot(nil, "second value")
	identity := func(root []byte) ([]byte, error) { return root, nil }
	derive := func([]core.TrieData) ([]core.TrieData, error) { return w.update("second value"), nil }
	staged := func(keys [][]byte, d func([]core.TrieData) ([]core.TrieData, error), e func([]byte) ([]byte, error)) func() error {
		return func() error {
			_, err := w.adb.StageDerivedProtectedChildTrie(w.address, w.key, w.record, keys, d, e)
			return err
		}
	}
	keys := [][]byte{w.leaf}
	failure := errors.New("the owner's function failed")

	// The derived writer.
	w.refused("no derivation", staged(keys, nil, identity))
	w.refused("no encoder", staged(keys, derive, nil))
	w.refused("no touched key", staged(nil, derive, identity))
	w.refused("an empty touched key", staged([][]byte{{}}, derive, identity))
	w.refused("a touched key twice", staged([][]byte{w.leaf, w.leaf}, derive, identity))
	require.ErrorIs(t, w.refused("a derivation that fails", staged(keys, func([]core.TrieData) ([]core.TrieData, error) { return nil, failure }, identity)), failure)
	w.refused("a derivation that returns no update", staged(keys, func([]core.TrieData) ([]core.TrieData, error) { return nil, nil }, identity))
	w.refused("a derivation that returns two updates for one key", staged(keys, func([]core.TrieData) ([]core.TrieData, error) {
		return append(w.update("second value"), w.update("third value")...), nil
	}, identity))
	w.refused("a derivation that updates another key", staged(keys, func([]core.TrieData) ([]core.TrieData, error) {
		return []core.TrieData{{Key: []byte("another leaf"), Value: []byte("second value"), Version: closingVersion}}, nil
	}, identity))
	require.ErrorIs(t, w.refused("an encoder that fails", staged(keys, derive, func([]byte) ([]byte, error) { return nil, failure })), failure)
	w.refused("an encoder that returns no record", staged(keys, derive, func([]byte) ([]byte, error) { return nil, nil }))
	w.refused("an encoder whose record does not decode", staged(keys, derive, func([]byte) ([]byte, error) { return []byte("short"), nil }))
	w.refused("an encoder whose record names another root", staged(keys, derive, func([]byte) ([]byte, error) { return w.childRoot(nil, "other"), nil }))
	w.refused("another predecessor record", func() error {
		_, err := w.adb.StageDerivedProtectedChildTrie(w.address, w.key, next, keys, derive, identity)
		return err
	})

	// The writer with a stated successor.
	explicit := func(successor []byte, updates []core.TrieData) func() error {
		return func() error { return w.adb.StageProtectedChildTrie(w.address, w.key, w.record, successor, updates) }
	}
	w.refused("no successor", explicit(nil, w.update("second value")))
	w.refused("no update", explicit(next, nil))
	w.refused("a successor that does not decode", explicit([]byte("short"), w.update("second value")))
	w.refused("a successor that is not the root the updates give", explicit(next, w.update("third value")))

	// After all of them both writers still work, on the committed child.
	successor, err := w.adb.StageDerivedProtectedChildTrie(w.address, w.key, w.record, keys, func(current []core.TrieData) ([]core.TrieData, error) {
		require.Equal(t, []core.TrieData{{Key: w.leaf, Value: []byte("first value"), Version: closingVersion}}, current)
		return w.update("second value"), nil
	}, identity)
	require.NoError(t, err)
	require.Equal(t, next, successor)
	third := w.childRoot(nil, "third value")
	require.NoError(t, w.adb.StageProtectedChildTrie(w.address, w.key, next, third, w.update("third value")))
	_, err = w.adb.Commit()
	require.NoError(t, err)
}

// closingSweep runs a request once for every disk read it makes, with that
// read failing, each time on a new world whose store was just reopened; it
// returns how many reads the request makes.
func closingSweep(t *testing.T, label string, run func(w *closingChildWorld) error) int {
	t.Helper()
	for at := 1; ; at++ {
		w := newClosingChildWorld(t)
		before, journal := w.root(), w.adb.JournalLen()
		w.disk.at, w.disk.calls, w.disk.hit = at, 0, false
		err := run(w)
		w.disk.at = 0
		if !w.disk.hit {
			require.NoError(t, err, label+": succeeds when no read fails")
			return at - 1
		}
		require.Error(t, err, "%s: disk read %d failed", label, at)
		require.NoError(t, w.adb.RevertToSnapshot(journal), label)
		require.Equal(t, before, w.root(), "%s: disk read %d", label, at)
		w.close()
	}
}

func TestQualClosingProtectedChildDiskReadFailures(t *testing.T) {
	reads := closingSweep(t, "the derived writer", func(w *closingChildWorld) error {
		_, err := w.adb.StageDerivedProtectedChildTrie(w.address, w.key, w.record, [][]byte{w.leaf},
			func([]core.TrieData) ([]core.TrieData, error) { return w.update("second value"), nil },
			func(root []byte) ([]byte, error) { return root, nil })
		return err
	})
	require.Positive(t, reads)
	reads = closingSweep(t, "the writer with a stated successor", func(w *closingChildWorld) error {
		return w.adb.StageProtectedChildTrie(w.address, w.key, w.record, w.childRoot(nil, "second value"), w.update("second value"))
	})
	require.Positive(t, reads)

	// Deleting one of two leaves makes the trie read the other one.
	reads = closingSweep(t, "the writer deleting a leaf", func(w *closingChildWorld) error {
		return w.adb.StageProtectedChildTrie(w.address, w.key, w.record, w.childRoot(w.sibling, "first value"),
			[]core.TrieData{{Key: bytes.Clone(w.sibling), Version: closingVersion}})
	})
	require.Positive(t, reads)

	// The resolver of a checkpoint's protected children.
	reads = closingSweep(t, "the resolver", func(w *closingChildWorld) error {
		w.locators = []state.ProtectedChildLocator{{Address: w.address, Key: w.key, Record: w.record}}
		refs, err := w.adb.ProtectedChildResolver()(holders.NewDefaultRootHashesHolder(w.committed))
		if err == nil {
			require.Len(t, refs, 1)
		}
		return err
	})
	require.Positive(t, reads)
}
func TestQualClosingProtectedChildResolverRefusesEveryWrongLocator(t *testing.T) {
	w := newClosingChildWorld(t)
	committed := holders.NewDefaultRootHashesHolder(w.root())
	// A second account without any data, and one whose record is no child.
	plain := bytes.Repeat([]byte{2}, 32)
	user, err := w.adb.LoadAccount(plain)
	require.NoError(t, err)
	user.(state.UserAccountHandler).IncreaseNonce(1)
	require.NoError(t, w.adb.SaveAccount(user))
	root, err := w.adb.Commit()
	require.NoError(t, err)
	withPlain := holders.NewDefaultRootHashesHolder(root)
	resolve := w.adb.ProtectedChildResolver()
	good := state.ProtectedChildLocator{Address: w.address, Key: w.key, Record: w.record}

	w.locators = []state.ProtectedChildLocator{good}
	refs, err := resolve(committed)
	require.NoError(t, err)
	require.Len(t, refs, 1)

	for label, locator := range map[string]state.ProtectedChildLocator{
		"no address":                            {Key: w.key, Record: w.record},
		"no record":                             {Address: w.address, Key: w.key},
		"a key that is not protected":           {Address: w.address, Key: []byte("ordinary key"), Record: w.record},
		"an account that does not exist":        {Address: bytes.Repeat([]byte{3}, 32), Key: w.key, Record: w.record},
		"an account without data":               {Address: plain, Key: w.key, Record: w.record},
		"another record than the account holds": {Address: w.address, Key: w.key, Record: w.childRoot(nil, "other")},
		"a key the account does not hold":       {Address: w.address, Key: []byte(core.ProtectedKeyPrefix + "fixture/closing/absent"), Record: w.record},
	} {
		w.locators = []state.ProtectedChildLocator{good, locator}
		refs, err = resolve(withPlain)
		require.Error(t, err, label)
		require.Nil(t, refs, label)
	}
	// The locator source itself: its failure, too many locators, none, and a
	// checkpoint that is no root.
	w.locators = []state.ProtectedChildLocator{good, good, good}
	_, err = resolve(committed)
	require.Error(t, err, "more locators than configured")
	w.locators, w.located = nil, errors.New("locator source failed")
	_, err = resolve(committed)
	require.ErrorIs(t, err, w.located)
	w.located = nil
	refs, err = resolve(committed)
	require.NoError(t, err)
	require.Empty(t, refs)
	_, err = resolve(holders.NewDefaultRootHashesHolder([]byte("short")))
	require.Error(t, err)
	_, err = resolve(nil)
	require.Error(t, err)
}

// The block commit of staged children: a failed disk write at any point is an
// error of the commit, and so is a child whose account or record is no longer
// what was staged.
func TestQualClosingProtectedChildCommitRefusals(t *testing.T) {
	stage := func(w *closingChildWorld) {
		require.NoError(t, w.adb.StageProtectedChildTrie(w.address, w.key, w.record, w.childRoot(nil, "second value"), w.update("second value")))
	}
	writes := 0
	for at := 1; ; at++ {
		w := newClosingChildWorld(t)
		stage(w)
		w.disk.putAt, w.disk.puts, w.disk.hit = at, 0, false
		_, err := w.adb.Commit()
		w.disk.putAt = 0
		if !w.disk.hit {
			require.NoError(t, err)
			writes = at - 1
			break
		}
		require.Error(t, err, "disk write %d failed", at)
		w.close()
	}
	require.Positive(t, writes)

	w := newClosingChildWorld(t)
	stage(w)
	user, err := w.adb.LoadAccount(w.address)
	require.NoError(t, err)
	require.NoError(t, user.(state.UserAccountHandler).SaveKeyValue(w.key, w.record))
	require.NoError(t, w.adb.SaveAccount(user))
	_, err = w.adb.Commit()
	require.Error(t, err, "the account's record is no longer the staged successor")

	// Children of two accounts staged in one block are committed together.
	w = newClosingChildWorld(t)
	stage(w)
	require.NoError(t, w.adb.StageProtectedChildTrie(closingSecond, w.key, common.EmptyTrieHash, w.childRoot(w.sibling, "other account"),
		w.update("other account")))
	root, err := w.adb.Commit()
	require.NoError(t, err)
	w.committed = root
	w.reopen()
	for owner, value := range map[string]string{string(w.address): "second value", string(closingSecond): "other account"} {
		account, loadErr := w.adb.GetExistingAccount([]byte(owner))
		require.NoError(t, loadErr)
		record, _, readErr := account.(state.UserAccountHandler).RetrieveValue(w.key)
		require.NoError(t, readErr)
		child, openErr := w.adb.GetTrie(record)
		require.NoError(t, openErr)
		held, _, getErr := child.Get(w.leaf)
		require.NoError(t, getErr)
		require.Equal(t, []byte(value), held, "the committed child of each account holds what was staged")
	}
}
