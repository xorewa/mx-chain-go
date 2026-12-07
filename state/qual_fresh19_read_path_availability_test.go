package state

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/testscommon/hashingMocks"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type fresh19UnavailableTrie struct {
	common.Trie
	root  func() ([]byte, error)
	proof func([]byte) ([][]byte, []byte, error)
}

func (tr *fresh19UnavailableTrie) RootHash() ([]byte, error) { return tr.root() }
func (tr *fresh19UnavailableTrie) IsInterfaceNil() bool      { return tr == nil }
func (tr *fresh19UnavailableTrie) GetProof(key []byte) ([][]byte, []byte, error) {
	return tr.proof(key)
}

// Unimplemented embedded Trie methods panic if this read attempts a write.
// TEST ONLY ordinary unavailable trie service. No registration proof, role,
// appointment, or local application is supplied (SP2-22/23 receiving rows).
func TestQualFresh19RegistrationPathServiceUnavailable(t *testing.T) {
	hasher := &hashingMocks.HasherMock{}
	key := append([]byte(common.DRWAAdminAppliedPrefix), make([]byte, hasher.Size())...)
	offline := errors.New("test-only trie service unavailable")
	for _, tc := range []struct {
		name       string
		rootError  error
		proofReads int
	}{
		{"root unavailable", offline, 0},
		{"account path unavailable", nil, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rootCalls, proofCalls := 0, 0
			db := &AccountsDB{
				hasher:  hasher,
				entries: []JournalEntry{nil}, // opaque non-empty journal, never accessed
				mainTrie: &fresh19UnavailableTrie{
					root: func() ([]byte, error) {
						rootCalls++
						return make([]byte, hasher.Size()), tc.rootError
					},
					proof: func([]byte) ([][]byte, []byte, error) {
						proofCalls++
						return nil, nil, offline
					},
				},
			}
			root, ap, dp, err := db.ReadRegistrationApplicationPaths(key, 1024)
			require.ErrorIs(t, err, errRegistrationApplicationPaths)
			require.Nil(t, root)
			require.Nil(t, ap)
			require.Nil(t, dp)
			require.Equal(t, 1, rootCalls)
			require.Equal(t, tc.proofReads, proofCalls)
			require.Len(t, db.entries, 1)
		})
	}
}

func TestQualFresh19RegistrationPathEmptySpanDoesNotConsumeBudget(t *testing.T) {
	remaining := 12
	out, err := copyRegistrationApplicationPath([][]byte{nil}, &remaining)
	require.ErrorIs(t, err, errRegistrationApplicationPaths)
	require.Nil(t, out)
	require.Equal(t, 12, remaining)
}

type fresh19RegistrationReadFactory struct {
	create func([]byte) (vmcommon.AccountHandler, error)
}

func (f *fresh19RegistrationReadFactory) CreateAccount(addr []byte) (vmcommon.AccountHandler, error) {
	return f.create(addr)
}
func (f *fresh19RegistrationReadFactory) IsInterfaceNil() bool { return f == nil }

type fresh19NonUserReadback struct{ vmcommon.AccountHandler }

func (a *fresh19NonUserReadback) IsInterfaceNil() bool { return a == nil }

// TEST ONLY ordinary account materialization failures after a trie service
// byte observation. The bytes are never decoded or asserted as a proof;
// no SP2-22/23 registration application or authority is installed.
func TestQualFresh19RegistrationAccountFactoryUnavailable(t *testing.T) {
	hasher := &hashingMocks.HasherMock{}
	key := append([]byte(common.DRWAAdminAppliedPrefix), make([]byte, hasher.Size())...)
	offline := errors.New("test-only account factory unavailable")
	for _, tc := range []struct {
		name    string
		account vmcommon.AccountHandler
		fault   error
	}{
		{"unavailable factory", nil, offline},
		{"unexpected ordinary account kind", &fresh19NonUserReadback{}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			db := &AccountsDB{hasher: hasher, entries: []JournalEntry{nil},
				mainTrie: &fresh19UnavailableTrie{
					root: func() ([]byte, error) { return make([]byte, hasher.Size()), nil },
					proof: func(addr []byte) ([][]byte, []byte, error) {
						require.Equal(t, core.SystemAccountAddress, addr)
						return nil, []byte("ordinary storage observation"), nil
					},
				}, accountFactory: &fresh19RegistrationReadFactory{create: func(addr []byte) (vmcommon.AccountHandler, error) {
					calls++
					require.Equal(t, core.SystemAccountAddress, addr)
					return tc.account, tc.fault
				}},
			}
			root, ap, dp, err := db.ReadRegistrationApplicationPaths(key, 1024)
			require.ErrorIs(t, err, errRegistrationApplicationPaths)
			require.Nil(t, root)
			require.Nil(t, ap)
			require.Nil(t, dp)
			require.Equal(t, 1, calls)
			require.Len(t, db.entries, 1)
		})
	}
}

type fresh19OrdinaryAccountObservation struct{ UserAccountHandler }

func (a *fresh19OrdinaryAccountObservation) IsInterfaceNil() bool { return a == nil }
func (a *fresh19OrdinaryAccountObservation) AddressBytes() []byte { return core.SystemAccountAddress }

type fresh19OrdinaryReadDecoder struct{ marshal.Marshalizer }

func (d *fresh19OrdinaryReadDecoder) Unmarshal(out interface{}, raw []byte) error {
	if _, ok := out.(*fresh19OrdinaryAccountObservation); !ok || string(raw) != "ordinary observation" {
		return errors.New("unexpected test fixture")
	}
	return nil
}

type fresh19UnavailableChild struct {
	common.TriesHolder
	child common.Trie
}

func (h *fresh19UnavailableChild) Get(_ []byte) common.Trie { return h.child }

// An ordinary account observation does not establish a registration data
// trie. TEST ONLY supply the account decoder and interrupt the child service.
func TestQualFresh19RegistrationChildReadUnavailable(t *testing.T) {
	hasher := &hashingMocks.HasherMock{}
	key := append([]byte(common.DRWAAdminAppliedPrefix), make([]byte, hasher.Size())...)
	offline := errors.New("test-only child unavailable")
	rootCalls := 0
	db := &AccountsDB{hasher: hasher, entries: []JournalEntry{nil},
		mainTrie: &fresh19UnavailableTrie{
			root:  func() ([]byte, error) { return make([]byte, hasher.Size()), nil },
			proof: func([]byte) ([][]byte, []byte, error) { return nil, []byte("ordinary observation"), nil },
		}, accountFactory: &fresh19RegistrationReadFactory{create: func([]byte) (vmcommon.AccountHandler, error) {
			return &fresh19OrdinaryAccountObservation{}, nil
		}}, marshaller: &fresh19OrdinaryReadDecoder{},
		dataTries: &fresh19UnavailableChild{child: &fresh19UnavailableTrie{
			root: func() ([]byte, error) { rootCalls++; return nil, offline },
			proof: func([]byte) ([][]byte, []byte, error) {
				t.Fatal("unavailable child must not be read")
				return nil, nil, offline
			},
		}},
	}
	root, ap, dp, err := db.ReadRegistrationApplicationPaths(key, 1024)
	require.ErrorIs(t, err, errRegistrationApplicationPaths)
	require.Nil(t, root)
	require.Nil(t, ap)
	require.Nil(t, dp)
	require.Equal(t, 1, rootCalls)
	require.Len(t, db.entries, 1)
}
