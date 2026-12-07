package state

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

var errOwner210Unavailable = errors.New("labelled native dependency unavailable")

// These ordinary dependency-error controls never perform a mutation or
// produce authenticated negative facts or a positive reservation proof.
type owner210FaultFactory struct {
	account vmcommon.AccountHandler
	err     error
}

func (f *owner210FaultFactory) CreateAccount([]byte) (vmcommon.AccountHandler, error) {
	return f.account, f.err
}
func (f *owner210FaultFactory) IsInterfaceNil() bool { return f == nil }

type owner210NonNativeAccount struct{ vmcommon.AccountHandler }

func (a *owner210NonNativeAccount) IsInterfaceNil() bool { return a == nil }

type owner210AccountFault struct {
	baseAccountHandler
	root    []byte
	address []byte
	data    common.DataTrieHandler
}

func (a *owner210AccountFault) IsInterfaceNil() bool                { return a == nil }
func (a *owner210AccountFault) AddressBytes() []byte                { return a.address }
func (a *owner210AccountFault) GetRootHash() []byte                 { return a.root }
func (a *owner210AccountFault) DataTrie() common.DataTrieHandler    { return a.data }
func (a *owner210AccountFault) HasDirtyDataKey([]byte) (bool, bool) { return false, true }

type owner210TrieFault struct {
	common.Trie
	GetCalled      func([]byte) ([]byte, uint32, error)
	RootCalled     func() ([]byte, error)
	RecreateCalled func(common.RootHashHolder) (common.Trie, error)
}

func (t *owner210TrieFault) IsInterfaceNil() bool                 { return t == nil }
func (t *owner210TrieFault) Get(k []byte) ([]byte, uint32, error) { return t.GetCalled(k) }
func (t *owner210TrieFault) RootHash() ([]byte, error)            { return t.RootCalled() }
func (t *owner210TrieFault) Recreate(o common.RootHashHolder) (common.Trie, error) {
	return t.RecreateCalled(o)
}

type owner210UnqualifiedDataTrie struct{ common.DataTrieHandler }

func (t *owner210UnqualifiedDataTrie) IsInterfaceNil() bool { return t == nil }

func TestQualF2Owner210NativeUnavailableDependenciesRefuse(t *testing.T) {
	root := blake2b.NewBlake2b().Compute("ordinary retained root fixture")
	other := blake2b.NewBlake2b().Compute("different ordinary root fixture")
	failRead := &owner210TrieFault{GetCalled: func([]byte) ([]byte, uint32, error) { return nil, 0, errOwner210Unavailable }}
	adb := &AccountsDB{hasher: blake2b.NewBlake2b(), dataTries: NewDataTriesHolder()}
	require.ErrorIs(t, adb.requireFrozenNetworkPlaneMain(failRead), errOwner210Unavailable)
	// At the native commit boundary, an unavailable actual head check
	// refuses before clearing the original journal or committing children.
	// The ordinary journal entry has no protected data or positive proof.
	entry, err := NewJournalEntryAccountCreation([]byte("ordinary native journal fixture"), failRead)
	require.NoError(t, err)
	adb.mainTrie, adb.networkPlaneHeadProtected = failRead, true
	adb.entries = []JournalEntry{entry}
	_, err = adb.commit()
	require.ErrorIs(t, err, errOwner210Unavailable)
	require.Equal(t, []JournalEntry{entry}, adb.entries)
	adb.entries, adb.networkPlaneHeadProtected = nil, false
	require.ErrorIs(t, adb.requireFrozenNetworkPlaneTrie(failRead), errOwner210Unavailable)
	// The main-account bytes are ordinary labelled data, never a head/body.
	present := &owner210TrieFault{GetCalled: func([]byte) ([]byte, uint32, error) { return []byte("{}"), 0, nil }}
	adb.accountFactory = &owner210FaultFactory{err: errOwner210Unavailable}
	require.ErrorIs(t, adb.requireFrozenNetworkPlaneMain(present), errOwner210Unavailable)
	adb.accountFactory = &owner210FaultFactory{account: &owner210NonNativeAccount{}}
	require.ErrorIs(t, adb.requireFrozenNetworkPlaneMain(present), ErrDRWANetworkPlaneHead)
	adb.accountFactory = &owner210FaultFactory{account: &owner210AccountFault{}}
	adb.marshaller = &marshallerMock.MarshalizerMock{Fail: true}
	require.ErrorIs(t, adb.requireFrozenNetworkPlaneMain(present), marshallerMock.ErrMockMarshalizer)
	adb.marshaller = &marshallerMock.MarshalizerMock{}
	require.ErrorIs(t, adb.requireFrozenNetworkPlaneMain(present), ErrDRWANetworkPlaneHead)

	// A failed native cache lookup or a failed recreation is not absence.
	rootFault := &owner210TrieFault{RootCalled: func() ([]byte, error) { return nil, errOwner210Unavailable }}
	recreateFault := &owner210TrieFault{RecreateCalled: func(common.RootHashHolder) (common.Trie, error) { return nil, errOwner210Unavailable }}
	require.ErrorIs(t, adb.requireFrozenNetworkPlaneRoot(recreateFault, root, rootFault), errOwner210Unavailable)
	require.ErrorIs(t, adb.requireFrozenNetworkPlaneRoot(recreateFault, root, nil), errOwner210Unavailable)
	recreateNil := &owner210TrieFault{RecreateCalled: func(common.RootHashHolder) (common.Trie, error) { return nil, nil }}
	require.ErrorIs(t, adb.requireFrozenNetworkPlaneRoot(recreateNil, root, nil), ErrDRWANetworkPlaneHead)
	recreateBadRoot := &owner210TrieFault{RecreateCalled: func(common.RootHashHolder) (common.Trie, error) { return rootFault, nil }}
	require.ErrorIs(t, adb.requireFrozenNetworkPlaneRoot(recreateBadRoot, root, nil), errOwner210Unavailable)
	recreateMismatch := &owner210TrieFault{RecreateCalled: func(common.RootHashHolder) (common.Trie, error) {
		return &owner210TrieFault{RootCalled: func() ([]byte, error) { return other, nil }}, nil
	}}
	require.ErrorIs(t, adb.requireFrozenNetworkPlaneRoot(recreateMismatch, root, nil), ErrDRWANetworkPlaneHead)

	// The account preflight refuses unavailable type, prior data, and
	// next data before the store writes or commits anything.
	adb.mainTrie = recreateFault
	require.ErrorIs(t, adb.verifyFrozenNetworkPlaneAccount(&owner210NonNativeAccount{}, nil), ErrDRWANetworkPlaneHead)
	require.ErrorIs(t, adb.verifyFrozenNetworkPlaneAccount(&owner210AccountFault{root: root, address: core.SystemAccountAddress}, nil), errOwner210Unavailable)
	require.ErrorIs(t, adb.verifyFrozenNetworkPlaneAccount(nil, &owner210NonNativeAccount{}), ErrDRWANetworkPlaneHead)
	require.ErrorIs(t, adb.verifyFrozenNetworkPlaneAccount(nil, &owner210AccountFault{data: &owner210UnqualifiedDataTrie{}}), ErrDRWANetworkPlaneHead)
	require.ErrorIs(t, adb.verifyFrozenNetworkPlaneAccount(nil, &owner210AccountFault{data: failRead}), errOwner210Unavailable)
}
