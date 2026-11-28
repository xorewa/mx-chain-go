package state_test

import (
	"bytes"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
)

// SP2-20 / P20: the error and failure branches of the protected child store
// (Part A L6372-6375: no protocol-owned record is created, overwritten or
// deleted; a migration or recovery preserves the exact substate or fails).
// Every case runs on a real store; one real dependency is made to fail.

type sp220FaultStore struct {
	common.BaseStorer
	fail func(key []byte) bool
	err  error
	// seen records the keys read while it is set.
	seen map[string]struct{}
}

func (s *sp220FaultStore) Get(key []byte) ([]byte, error) {
	if s.seen != nil {
		s.seen[string(key)] = struct{}{}
	}
	if s.fail != nil && s.fail(key) {
		return nil, s.err
	}
	return s.BaseStorer.Get(key)
}

type sp220MainTrie struct {
	common.Trie
	recreate func(common.RootHashHolder) error
	update   error
}

func (tr *sp220MainTrie) Recreate(root common.RootHashHolder) (common.Trie, error) {
	if tr.recreate != nil {
		if err := tr.recreate(root); err != nil {
			return nil, err
		}
	}
	return tr.Trie.Recreate(root)
}

func (tr *sp220MainTrie) Update(key, value []byte) error {
	if tr.update != nil {
		return tr.update
	}
	return tr.Trie.Update(key, value)
}

type sp220ChildTrie struct {
	state.DataTrie
	update, root, commit error
	// rootCalls root hash reads succeed before root is returned.
	rootCalls int
}

func (tr *sp220ChildTrie) UpdateWithVersion(key, value []byte, version core.TrieNodeVersion) error {
	if tr.update != nil {
		return tr.update
	}
	return tr.DataTrie.UpdateWithVersion(key, value, version)
}

func (tr *sp220ChildTrie) RootHash() ([]byte, error) {
	if tr.root != nil {
		if tr.rootCalls == 0 {
			return nil, tr.root
		}
		tr.rootCalls--
	}
	return tr.DataTrie.RootHash()
}

func (tr *sp220ChildTrie) Commit() error {
	if tr.commit != nil {
		return tr.commit
	}
	return tr.DataTrie.Commit()
}

type sp220Fixture struct {
	t         *testing.T
	adb       *state.AccountsDB
	main      common.Trie
	snapshots state.SnapshotsManager
	fault     *sp220FaultStore
	address   []byte
	key       []byte
	record    []byte
	leaves    [][]byte
	// The checkpoint relation the store is configured with.
	checkpoint []byte
	locate     func(common.RootHashHolder) ([]state.ProtectedChildLocator, error)
	retained   func() ([]common.RootHashHolder, error)
	readNode   error
}

// sp220Decode accepts, for any address and key, a record that starts with a
// child root. Longer records model a typed record that embeds its root.
func sp220Decode(_, _, record []byte) ([]byte, error) {
	if len(record) < 32 {
		return nil, errors.New("record without a child root")
	}
	return record[:32], nil
}

func sp220NewFixture(t *testing.T, leaves int) *sp220Fixture {
	t.Helper()
	return sp220NewFixtureOn(t, leaves, true)
}

// sp220NewFixtureOn builds the fixture on the native snapshot storer itself
// when faults is false (the native snapshot needs that storer type).
func sp220NewFixtureOn(t *testing.T, leaves int, faults bool) *sp220Fixture {
	t.Helper()
	f := &sp220Fixture{t: t, address: bytes.Clone(core.SystemAccountAddress), key: []byte(core.ProtectedKeyPrefix + "DRWA@sp220/child-root"),
		fault: &sp220FaultStore{BaseStorer: testscommon.NewSnapshotPruningStorerMock(), err: errors.New("injected storage read failure")}}
	retention := &state.ProtectedChildCheckpoints{
		Locate: func(checkpoint common.RootHashHolder) ([]state.ProtectedChildLocator, error) {
			if f.locate != nil {
				return f.locate(checkpoint)
			}
			return []state.ProtectedChildLocator{{Address: f.address, Key: f.key, Record: f.record}}, nil
		},
		Retained: func() ([]common.RootHashHolder, error) {
			if f.retained != nil {
				return f.retained()
			}
			return []common.RootHashHolder{holders.NewDefaultRootHashesHolder(f.checkpoint)}, nil
		},
		MaxLocators: 2, MaxCheckpoints: 2, MaxBytes: 1 << 20,
	}
	var store common.BaseStorer = f.fault
	if !faults {
		store = f.fault.BaseStorer
	}
	f.adb, f.main, f.snapshots, _ = qualA19AccountsOnStore(t, store, sp220Decode, retention)
	require.NoError(t, f.snapshots.SetSyncer(&mock.AccountsDBSyncerStub{SyncAccountsCalled: func([]byte, common.StorageMarker) error {
		return errors.New("no node transport in this test")
	}}))
	// Other accounts give the main trie interior nodes.
	for i := 0; i < 40; i++ {
		f.save(bytes.Repeat([]byte{byte(i + 1)}, 32), []byte("ordinary"), []byte(fmt.Sprintf("value-%d", i)))
	}
	f.save(f.address, []byte("ordinary-existing-leaf"), []byte("untouched"))
	f.record = bytes.Clone(common.EmptyTrieHash)
	f.save(f.address, f.key, f.record)
	f.commit()
	if leaves != 0 {
		f.stage(leaves, "first")
		f.commit()
	}
	return f
}

func (f *sp220Fixture) save(address, key, value []byte) {
	f.t.Helper()
	account, err := f.adb.LoadAccount(address)
	require.NoError(f.t, err)
	require.NoError(f.t, account.(state.UserAccountHandler).SaveKeyValue(key, value))
	require.NoError(f.t, f.adb.SaveAccount(account))
}

func (f *sp220Fixture) commit() {
	f.t.Helper()
	root, err := f.adb.Commit()
	require.NoError(f.t, err)
	f.checkpoint = root
}

func (f *sp220Fixture) derive(keys [][]byte, derive func([]core.TrieData) ([]core.TrieData, error), encode func([]byte) ([]byte, error)) ([]byte, error) {
	return f.adb.StageDerivedProtectedChildTrie(f.address, f.key, f.record, keys, derive, encode)
}

func sp220Identity(root []byte) ([]byte, error) { return root, nil }

func (f *sp220Fixture) stage(leaves int, tag string) {
	f.t.Helper()
	keys := make([][]byte, leaves)
	updates := make([]core.TrieData, leaves)
	for i := range keys {
		keys[i] = []byte(fmt.Sprintf("nonce-%03d", i))
		updates[i] = core.TrieData{Key: keys[i], Value: []byte(fmt.Sprintf("%s/%d", tag, i)), Version: core.NotSpecified}
	}
	record, err := f.derive(keys, func([]core.TrieData) ([]core.TrieData, error) { return updates, nil }, sp220Identity)
	require.NoError(f.t, err)
	f.record, f.leaves = record, keys
}

// requireIntact proves that a refused operation changed nothing protected.
func (f *sp220Fixture) requireIntact() {
	f.t.Helper()
	account, err := f.adb.GetExistingAccount(f.address)
	require.NoError(f.t, err)
	record, _, err := account.(state.UserAccountHandler).RetrieveValue(f.key)
	require.NoError(f.t, err)
	require.Equal(f.t, f.record, record)
	if len(f.leaves) != 0 {
		leaves, readErr := f.adb.ReadProtectedChildLeaves(f.address, f.key, f.record, f.leaves[:1])
		require.NoError(f.t, readErr)
		require.NotEmpty(f.t, leaves[0].Value)
	}
}

func sp220Leaf(key, value string) core.TrieData {
	return core.TrieData{Key: []byte(key), Value: []byte(value), Version: core.NotSpecified}
}

func TestQualSP220ProtectedChildConfigurationRefusals(t *testing.T) {
	args := createMockAccountsDBArgs()
	valid := state.ProtectedChildCheckpoints{
		Locate:      func(common.RootHashHolder) ([]state.ProtectedChildLocator, error) { return nil, nil },
		Retained:    func() ([]common.RootHashHolder, error) { return nil, nil },
		ReadNode:    func([]byte, common.TrieStorageInteractor) ([]common.TrieNodeData, error) { return nil, nil },
		MaxLocators: 1, MaxCheckpoints: 1, MaxBytes: 1,
	}
	for name, change := range map[string]func(*state.ArgsAccountsDB, *state.ProtectedChildCheckpoints){
		"no decoder":     func(a *state.ArgsAccountsDB, _ *state.ProtectedChildCheckpoints) { a.ProtectedChildRoot = nil },
		"no locator":     func(_ *state.ArgsAccountsDB, c *state.ProtectedChildCheckpoints) { c.Locate = nil },
		"no retention":   func(_ *state.ArgsAccountsDB, c *state.ProtectedChildCheckpoints) { c.Retained = nil },
		"no node reader": func(_ *state.ArgsAccountsDB, c *state.ProtectedChildCheckpoints) { c.ReadNode = nil },
		"no locators":    func(_ *state.ArgsAccountsDB, c *state.ProtectedChildCheckpoints) { c.MaxLocators = 0 },
		"no checkpoints": func(_ *state.ArgsAccountsDB, c *state.ProtectedChildCheckpoints) { c.MaxCheckpoints = 0 },
		"no bytes":       func(_ *state.ArgsAccountsDB, c *state.ProtectedChildCheckpoints) { c.MaxBytes = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			local, supplied := args, valid
			local.ProtectedChildRoot = sp220Decode
			local.ProtectedChildCheckpoints = &supplied
			change(&local, &supplied)
			adb, err := state.NewAccountsDB(local)
			require.ErrorContains(t, err, "invalid protected child trie")
			require.Nil(t, adb)
		})
	}
	// One snapshots manager serves one store: a second store must not replace
	// the resolver the first one installed.
	local, supplied := args, valid
	local.ProtectedChildRoot, local.ProtectedChildCheckpoints = sp220Decode, &supplied
	first, err := state.NewAccountsDB(local)
	require.NoError(t, err)
	require.NotNil(t, first.ProtectedChildResolver())
	second, err := state.NewAccountsDB(local)
	require.ErrorContains(t, err, "invalid protected child trie")
	require.Nil(t, second)
}

func TestQualSP220StageProtectedChildRefusals(t *testing.T) {
	f := sp220NewFixture(t, 8)
	journal := f.adb.JournalLen()
	refused := func(err error) {
		t.Helper()
		require.Error(t, err)
		require.NoError(t, f.adb.RevertToSnapshot(journal))
		f.requireIntact()
	}
	leaf := sp220Leaf("nonce-000", "changed")
	other := bytes.Repeat([]byte{9}, 32)

	t.Run("exact successor", func(t *testing.T) {
		refused(f.adb.StageProtectedChildTrie(f.address, f.key, f.record, []byte("short"), []core.TrieData{leaf}))
		refused(f.adb.StageProtectedChildTrie(f.address, f.key, f.record, other, []core.TrieData{leaf}))
		refused(f.adb.StageProtectedChildTrie(f.address, f.key, f.record, nil, []core.TrieData{leaf}))
		refused(f.adb.StageProtectedChildTrie(f.address, f.key, f.record, other, nil))
		refused(f.adb.StageProtectedChildTrie(f.address, []byte("ordinary-key"), f.record, other, []core.TrieData{leaf}))
		refused(f.adb.StageProtectedChildTrie(f.address, f.key, other, other, []core.TrieData{leaf}))
	})
	t.Run("derived", func(t *testing.T) {
		keys := [][]byte{leaf.Key}
		update := func([]core.TrieData) ([]core.TrieData, error) { return []core.TrieData{leaf}, nil }
		fault := errors.New("owner derivation failed")
		for name, call := range map[string]func() ([]byte, error){
			"bad predecessor": func() ([]byte, error) {
				return f.adb.StageDerivedProtectedChildTrie(f.address, f.key, []byte("short"), keys, update, sp220Identity)
			},
			"no derivation":  func() ([]byte, error) { return f.derive(keys, nil, sp220Identity) },
			"no encoder":     func() ([]byte, error) { return f.derive(keys, update, nil) },
			"no keys":        func() ([]byte, error) { return f.derive(nil, update, sp220Identity) },
			"duplicate keys": func() ([]byte, error) { return f.derive([][]byte{leaf.Key, leaf.Key}, update, sp220Identity) },
			"empty key":      func() ([]byte, error) { return f.derive([][]byte{nil}, update, sp220Identity) },
			"derivation error": func() ([]byte, error) {
				return f.derive(keys, func([]core.TrieData) ([]core.TrieData, error) { return nil, fault }, sp220Identity)
			},
			"fewer updates": func() ([]byte, error) {
				return f.derive(keys, func([]core.TrieData) ([]core.TrieData, error) { return nil, nil }, sp220Identity)
			},
			"other key": func() ([]byte, error) {
				return f.derive(keys, func([]core.TrieData) ([]core.TrieData, error) {
					return []core.TrieData{sp220Leaf("nonce-001", "x")}, nil
				}, sp220Identity)
			},
			"encoder error": func() ([]byte, error) {
				return f.derive(keys, update, func([]byte) ([]byte, error) { return nil, fault })
			},
			"empty successor": func() ([]byte, error) {
				return f.derive(keys, update, func([]byte) ([]byte, error) { return nil, nil })
			},
			"undecodable successor": func() ([]byte, error) {
				return f.derive(keys, update, func([]byte) ([]byte, error) { return []byte("short"), nil })
			},
			"successor for another root": func() ([]byte, error) {
				return f.derive(keys, update, func([]byte) ([]byte, error) { return other, nil })
			},
			"record too large for a native leaf": func() ([]byte, error) {
				return f.derive(keys, update, func(root []byte) ([]byte, error) {
					return append(bytes.Clone(root), make([]byte, core.MaxLeafSize)...), nil
				})
			},
		} {
			t.Run(name, func(t *testing.T) {
				successor, err := call()
				require.Nil(t, successor)
				refused(err)
			})
		}
	})
	t.Run("stale staged child", func(t *testing.T) {
		committed := bytes.Clone(f.record)
		f.stage(8, "second")
		// The record is replaced behind the staged child: the stage no longer
		// matches its predecessor and is refused.
		f.save(f.address, f.key, other)
		_, err := f.adb.StageDerivedProtectedChildTrie(f.address, f.key, other, [][]byte{leaf.Key},
			func([]core.TrieData) ([]core.TrieData, error) { return []core.TrieData{leaf}, nil }, sp220Identity)
		require.ErrorContains(t, err, "invalid protected child trie")
		_, err = f.adb.ReadProtectedChildLeaves(f.address, f.key, other, [][]byte{leaf.Key})
		require.ErrorContains(t, err, "invalid protected child trie")
		require.NoError(t, f.adb.RevertToSnapshot(journal))
		f.record = committed
		require.Equal(t, committed, f.checkpointRecord())
		f.requireIntact()
	})
}

// checkpointRecord reads the committed record of the fixture's checkpoint.
func (f *sp220Fixture) checkpointRecord() []byte {
	f.t.Helper()
	account, err := f.adb.GetExistingAccount(f.address)
	require.NoError(f.t, err)
	record, _, err := account.(state.UserAccountHandler).RetrieveValue(f.key)
	require.NoError(f.t, err)
	return record
}

func TestQualSP220StageProtectedChildDependencyFailures(t *testing.T) {
	leaf := sp220Leaf("nonce-000", "changed")
	update := func([]core.TrieData) ([]core.TrieData, error) { return []core.TrieData{leaf}, nil }
	fault := errors.New("injected native failure")

	t.Run("child node unreadable", func(t *testing.T) {
		f := sp220NewFixture(t, 8)
		// A second handle has no cached child; the child's root node is unreadable.
		childRoot := bytes.Clone(f.record)
		f.fault.fail = func(key []byte) bool { return bytes.Equal(key, childRoot) }
		_, err := f.derive([][]byte{leaf.Key}, update, sp220Identity)
		require.Error(t, err)
		_, err = f.adb.ReadProtectedChildLeaves(f.address, f.key, f.record, [][]byte{leaf.Key})
		require.Error(t, err, "an unreadable child is an error, not an empty leaf")
		require.Error(t, f.adb.StageProtectedChildTrie(f.address, f.key, f.record, bytes.Repeat([]byte{9}, 32), []core.TrieData{leaf}))
		require.NoError(t, f.adb.RevertToSnapshot(0))
		f.fault.fail = nil
		f.requireIntact()
	})
	t.Run("child leaf unreadable", func(t *testing.T) {
		f := sp220NewFixture(t, 40)
		// The account, its record and the child's root node stay readable;
		// the nodes below the child's root do not.
		f.fault.seen = map[string]struct{}{}
		f.requireIntact()
		require.NoError(t, f.adb.RecreateTrie(holders.NewDefaultRootHashesHolder(f.checkpoint)))
		_ = f.checkpointRecord()
		readable := f.fault.seen
		f.fault.seen = nil
		readable[string(f.record)] = struct{}{}
		target := []byte("nonce-039")
		f.fault.fail = func(key []byte) bool {
			_, allowed := readable[string(key)]
			return !allowed
		}
		_, err := f.derive([][]byte{target}, func([]core.TrieData) ([]core.TrieData, error) {
			return []core.TrieData{{Key: target, Value: []byte("changed")}}, nil
		}, sp220Identity)
		require.ErrorContains(t, err, "getNodeFromDB error")
		require.ErrorContains(t, f.adb.StageProtectedChildTrie(f.address, f.key, f.record, bytes.Repeat([]byte{9}, 32),
			[]core.TrieData{{Key: target, Value: []byte("changed")}}), "getNodeFromDB error")
		_, err = f.adb.ReadProtectedChildLeaves(f.address, f.key, f.record, [][]byte{target})
		require.ErrorContains(t, err, "getNodeFromDB error", "an unreadable leaf is an error, not an absent leaf")
		f.fault.fail = nil
		require.NoError(t, f.adb.RevertToSnapshot(0))
		f.requireIntact()
	})
	t.Run("child cannot be opened", func(t *testing.T) {
		f := sp220NewFixture(t, 8)
		childRoot := bytes.Clone(f.record)
		state.QualSP220WrapMainTrie(f.adb, func(tr common.Trie) common.Trie {
			return &sp220MainTrie{Trie: tr, recreate: func(root common.RootHashHolder) error {
				if bytes.Equal(root.GetRootHash(), childRoot) {
					return fault
				}
				return nil
			}}
		})
		_, err := f.derive([][]byte{leaf.Key}, update, sp220Identity)
		require.ErrorIs(t, err, fault)
		_, err = f.adb.ReadProtectedChildLeaves(f.address, f.key, f.record, [][]byte{leaf.Key})
		require.ErrorIs(t, err, fault)
		require.Zero(t, f.adb.JournalLen())
	})
	t.Run("account cannot be saved", func(t *testing.T) {
		f := sp220NewFixture(t, 8)
		wrapper := &sp220MainTrie{}
		state.QualSP220WrapMainTrie(f.adb, func(tr common.Trie) common.Trie { wrapper.Trie = tr; return wrapper })
		wrapper.update = fault
		_, err := f.derive([][]byte{leaf.Key}, update, sp220Identity)
		require.ErrorIs(t, err, fault)
		wrapper.update = nil
		// The owner undoes its operation; the committed substate is intact.
		require.NoError(t, f.adb.RevertToSnapshot(0))
		f.requireIntact()
	})
	t.Run("staged child fails", func(t *testing.T) {
		for _, step := range []string{"update", "root after update", "root before update"} {
			f := sp220NewFixture(t, 8)
			committed := bytes.Clone(f.record)
			f.stage(8, "second")
			staged := bytes.Clone(f.record)
			child := &sp220ChildTrie{}
			require.True(t, state.QualSP220WrapStagedChild(f.adb, f.address, f.key, func(tr state.DataTrie) state.DataTrie { child.DataTrie = tr; return child }))
			switch step {
			case "update":
				child.update = fault
			case "root after update":
				child.root, child.rootCalls = fault, 1
			default:
				child.root = fault
			}
			boundary := f.adb.JournalLen()
			require.Positive(t, boundary)
			_, err := f.derive([][]byte{leaf.Key}, update, sp220Identity)
			require.ErrorIs(t, err, fault, step)
			if step == "root before update" {
				// Refused before anything was journaled: the staged child stands.
				require.Equal(t, boundary, f.adb.JournalLen())
				child.root = nil
				require.NoError(t, f.adb.RevertToSnapshot(boundary))
				require.Equal(t, staged, f.checkpointRecord())
				f.requireIntact()
				continue
			}
			// The owner's rollback meets the same failing child. The store keeps
			// the failure and refuses to commit or accept further writes.
			require.ErrorIs(t, f.adb.RevertToSnapshot(boundary), fault, step)
			_, err = f.adb.Commit()
			require.Error(t, err)
			account, loadErr := f.adb.LoadAccount(bytes.Repeat([]byte{77}, 32))
			require.NoError(t, loadErr)
			require.ErrorIs(t, f.adb.SaveAccount(account), fault)
			require.ErrorIs(t, f.adb.StageProtectedChildTrie(f.address, f.key, f.record, bytes.Repeat([]byte{9}, 32), []core.TrieData{leaf}), fault)
			_, err = f.derive([][]byte{leaf.Key}, update, sp220Identity)
			require.ErrorIs(t, err, fault)
			_, err = f.adb.ReadProtectedChildLeaves(f.address, f.key, f.record, [][]byte{leaf.Key})
			require.ErrorIs(t, err, fault)
			// Reopening the committed checkpoint recovers the exact substate.
			child.update, child.root = nil, nil
			require.NoError(t, f.adb.RecreateTrie(holders.NewDefaultRootHashesHolder(f.checkpoint)))
			f.record = committed
			f.requireIntact()
		}
	})
}

func TestQualSP220CommitProtectedChildrenFailures(t *testing.T) {
	fault := errors.New("injected child failure")
	for _, step := range []string{"root", "commit"} {
		t.Run(step, func(t *testing.T) {
			f := sp220NewFixture(t, 8)
			committed, checkpoint := bytes.Clone(f.record), bytes.Clone(f.checkpoint)
			// A second protected record on another account: both children are
			// committed in one deterministic order.
			second := bytes.Repeat([]byte{200}, 32)
			f.save(second, f.key, common.EmptyTrieHash)
			leaf := sp220Leaf("nonce-000", "other account")
			_, err := f.adb.StageDerivedProtectedChildTrie(second, f.key, common.EmptyTrieHash, [][]byte{leaf.Key},
				func([]core.TrieData) ([]core.TrieData, error) { return []core.TrieData{leaf}, nil }, sp220Identity)
			require.NoError(t, err)
			f.stage(8, "second")
			child := &sp220ChildTrie{}
			require.True(t, state.QualSP220WrapStagedChild(f.adb, f.address, f.key, func(tr state.DataTrie) state.DataTrie { child.DataTrie = tr; return child }))
			if step == "root" {
				child.root = fault
			} else {
				child.commit = fault
			}
			root, err := f.adb.Commit()
			require.ErrorIs(t, err, fault)
			require.Nil(t, root)
			child.root, child.commit = nil, nil
			_, err = f.adb.Commit()
			require.ErrorIs(t, err, fault, "a failed commit is not retried over partial persistence")
			require.NoError(t, f.adb.RecreateTrie(holders.NewDefaultRootHashesHolder(checkpoint)))
			f.record = committed
			f.requireIntact()
		})
	}
}

func TestQualSP220ResolveProtectedChildFailures(t *testing.T) {
	f := sp220NewFixture(t, 8)
	root := f.checkpoint
	account, err := f.adb.GetExistingAccount(f.address)
	require.NoError(t, err)
	dataRoot := account.(state.UserAccountHandler).GetRootHash()
	recreate := func() error {
		_, recreateErr := f.adb.RecreateAllTries(root)
		return recreateErr
	}
	require.NoError(t, recreate())
	unavailable := errors.New("checkpoint relation unavailable")
	locator := func(change func(*state.ProtectedChildLocator)) func(common.RootHashHolder) ([]state.ProtectedChildLocator, error) {
		return func(common.RootHashHolder) ([]state.ProtectedChildLocator, error) {
			l := state.ProtectedChildLocator{Address: f.address, Key: f.key, Record: f.record}
			change(&l)
			return []state.ProtectedChildLocator{l}, nil
		}
	}
	for name, locate := range map[string]func(common.RootHashHolder) ([]state.ProtectedChildLocator, error){
		"relation unavailable": func(common.RootHashHolder) ([]state.ProtectedChildLocator, error) { return nil, unavailable },
		"too many locators": func(common.RootHashHolder) ([]state.ProtectedChildLocator, error) {
			return make([]state.ProtectedChildLocator, 3), nil
		},
		"no address":           locator(func(l *state.ProtectedChildLocator) { l.Address = nil }),
		"no record":            locator(func(l *state.ProtectedChildLocator) { l.Record = nil }),
		"ordinary key":         locator(func(l *state.ProtectedChildLocator) { l.Key = []byte("ordinary-existing-leaf") }),
		"absent account":       locator(func(l *state.ProtectedChildLocator) { l.Address = bytes.Repeat([]byte{250}, 32) }),
		"other record":         locator(func(l *state.ProtectedChildLocator) { l.Record = bytes.Repeat([]byte{9}, 32) }),
		"record without child": locator(func(l *state.ProtectedChildLocator) { l.Key = []byte(core.ProtectedKeyPrefix + "DRWA@absent") }),
	} {
		t.Run(name, func(t *testing.T) {
			f.locate = locate
			require.Error(t, recreate())
			f.locate = nil
		})
	}
	t.Run("account without data", func(t *testing.T) {
		empty := bytes.Repeat([]byte{251}, 32)
		loaded, loadErr := f.adb.LoadAccount(empty)
		require.NoError(t, loadErr)
		require.NoError(t, f.adb.SaveAccount(loaded))
		f.commit()
		f.locate = locator(func(l *state.ProtectedChildLocator) { l.Address = empty })
		_, recreateErr := f.adb.RecreateAllTries(f.checkpoint)
		require.ErrorContains(t, recreateErr, "invalid protected child trie")
		f.locate = nil
		root = f.checkpoint
	})
	t.Run("unreadable account path", func(t *testing.T) {
		// Only the checkpoint root is readable: the account lookup fails.
		f.locate = func(common.RootHashHolder) ([]state.ProtectedChildLocator, error) {
			f.fault.fail = func(key []byte) bool { return !bytes.Equal(key, root) }
			return []state.ProtectedChildLocator{{Address: f.address, Key: f.key, Record: f.record}}, nil
		}
		resolve := f.adb.ProtectedChildResolver()
		_, resolveErr := resolve(holders.NewDefaultRootHashesHolder(root))
		f.fault.fail = nil
		require.Error(t, resolveErr)
		f.locate = nil
	})
	t.Run("unreadable data trie", func(t *testing.T) {
		f.locate = func(common.RootHashHolder) ([]state.ProtectedChildLocator, error) {
			f.fault.fail = func(key []byte) bool { return bytes.Equal(key, dataRoot) }
			return []state.ProtectedChildLocator{{Address: f.address, Key: f.key, Record: f.record}}, nil
		}
		_, resolveErr := f.adb.ProtectedChildResolver()(holders.NewDefaultRootHashesHolder(root))
		f.fault.fail = nil
		require.Error(t, resolveErr)
		f.locate = nil
	})
	t.Run("unreadable record leaf", func(t *testing.T) {
		f.locate = func(common.RootHashHolder) ([]state.ProtectedChildLocator, error) {
			f.fault.fail = func(key []byte) bool { return !bytes.Equal(key, dataRoot) }
			return []state.ProtectedChildLocator{{Address: f.address, Key: f.key, Record: f.record}}, nil
		}
		_, resolveErr := f.adb.ProtectedChildResolver()(holders.NewDefaultRootHashesHolder(root))
		f.fault.fail = nil
		require.Error(t, resolveErr)
		f.locate = nil
	})
	resolve := f.adb.ProtectedChildResolver()
	_, err = resolve(nil)
	require.ErrorContains(t, err, "invalid protected child trie")
	_, err = resolve(holders.NewDefaultRootHashesHolder([]byte("short")))
	require.ErrorContains(t, err, "invalid protected child trie")
	f.locate = func(common.RootHashHolder) ([]state.ProtectedChildLocator, error) { return nil, nil }
	refs, err := resolve(holders.NewDefaultRootHashesHolder(root))
	require.NoError(t, err)
	require.Empty(t, refs)
	f.locate = nil
	require.NoError(t, recreate())
	f.requireIntact()
}

func TestQualSP220ProtectedChildReferenceVerification(t *testing.T) {
	f := sp220NewFixture(t, 40)
	resolve := f.adb.ProtectedChildResolver()
	refs, err := resolve(holders.NewDefaultRootHashesHolder(f.checkpoint))
	require.NoError(t, err)
	require.Len(t, refs, 1)
	require.Equal(t, f.record, refs[0].RootHash())
	require.True(t, refs[0].IsForStorage(f.main.GetStorageManager()))
	require.NoError(t, refs[0].Verify(), "a child with interior nodes verifies node by node")
	require.Error(t, (state.ProtectedChildReference{}).Verify())

	// A node that cannot be read fails verification and reopening.
	f.fault.fail = func(key []byte) bool { return bytes.Equal(key, f.record) }
	require.Error(t, refs[0].Verify())
	_, err = f.adb.RecreateAllTries(f.checkpoint)
	require.Error(t, err)
	f.fault.fail = nil

	// A checkpoint whose record binds the empty child is valid and has no trie.
	empty := sp220NewFixtureOn(t, 0, false)
	refs, err = empty.adb.ProtectedChildResolver()(holders.NewDefaultRootHashesHolder(empty.checkpoint))
	require.NoError(t, err)
	require.Len(t, refs, 1)
	require.NoError(t, refs[0].Verify())
	tries, err := empty.adb.RecreateAllTries(empty.checkpoint)
	require.NoError(t, err)
	require.NotContains(t, tries, string(common.EmptyTrieHash))
	empty.adb.SnapshotState(empty.checkpoint, 0)
	require.Eventually(t, func() bool { return !empty.snapshots.IsSnapshotInProgress() }, 5*time.Second, time.Millisecond)
	active, err := empty.main.GetStorageManager().Get([]byte(common.ActiveDBKey))
	require.NoError(t, err)
	require.Equal(t, []byte(common.ActiveDBVal), active, "the snapshot with an empty child completes")
}

func TestQualSP220PruningKeepsProtectedChildOrDoesNothing(t *testing.T) {
	f := sp220NewFixture(t, 40)
	old := bytes.Clone(f.checkpoint)
	f.save(bytes.Repeat([]byte{3}, 32), []byte("ordinary"), []byte("next block"))
	f.commit()
	handler := state.NewPruningHandler(state.EnableDataRemoval)

	// Retention unavailable or inconsistent: nothing is pruned, nothing is lost.
	unavailable := errors.New("retention unavailable")
	for name, retained := range map[string]func() ([]common.RootHashHolder, error){
		"unavailable": func() ([]common.RootHashHolder, error) { return nil, unavailable },
		"empty":       func() ([]common.RootHashHolder, error) { return nil, nil },
		"too many": func() ([]common.RootHashHolder, error) {
			return make([]common.RootHashHolder, 3), nil
		},
		"without the current root": func() ([]common.RootHashHolder, error) {
			return []common.RootHashHolder{holders.NewDefaultRootHashesHolder(old)}, nil
		},
		"unresolvable checkpoint": func() ([]common.RootHashHolder, error) {
			return []common.RootHashHolder{holders.NewDefaultRootHashesHolder([]byte("short"))}, nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			f.retained = retained
			f.adb.PruneTrie(old, state.OldRoot, handler)
			f.retained = nil
			f.requireIntact()
			_, err := f.adb.RecreateAllTries(f.checkpoint)
			require.NoError(t, err)
		})
	}
	t.Run("unreadable child node", func(t *testing.T) {
		f.fault.fail = func(key []byte) bool { return bytes.Equal(key, f.record) }
		f.adb.PruneTrie(old, state.OldRoot, handler)
		f.fault.fail = nil
		f.requireIntact()
	})
	// Retention available: pruning runs and every child node of both retained
	// checkpoints is kept.
	f.retained = func() ([]common.RootHashHolder, error) {
		return []common.RootHashHolder{holders.NewDefaultRootHashesHolder(old), holders.NewDefaultRootHashesHolder(f.checkpoint)}, nil
	}
	f.adb.PruneTrie(old, state.OldRoot, handler)
	f.requireIntact()
	tries, err := f.adb.RecreateAllTries(f.checkpoint)
	require.NoError(t, err)
	require.Contains(t, tries, string(f.record))
}
