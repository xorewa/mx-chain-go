package state

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/testscommon/hashingMocks"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Invalid requests and failed journals must not consult a trie, or expose
// any part of a registration application. The journal contains no LEG.
func TestQualQ14RegistrationApplicationPathsRefusesInvalidOrFailedJournal(t *testing.T) {
	hasher := &hashingMocks.HasherMock{}
	key := append([]byte(common.DRWAAdminAppliedPrefix), hasher.Compute("absent application")...)
	fault := errors.New("test-only journal failure")
	for _, tc := range []struct {
		name            string
		key             []byte
		commitFailure   error
		rollbackFailure error
	}{
		{name: "incorrect digest length", key: key[:len(key)-1]},
		{name: "protected commit failed", key: key, commitFailure: fault},
		{name: "rollback failed", key: key, rollbackFailure: fault},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := &AccountsDB{
				hasher: hasher, entries: []JournalEntry{nil},
				protectedCommitFailure: tc.commitFailure, rollbackFailure: tc.rollbackFailure,
				mainTrie: &fresh19UnavailableTrie{
					root: func() ([]byte, error) {
						t.Fatal("refused request must not read the trie")
						return nil, fault
					},
				},
			}
			root, ap, dp, err := db.ReadRegistrationApplicationPaths(tc.key, 1024)
			require.ErrorIs(t, err, errRegistrationApplicationPaths)
			require.Nil(t, root)
			require.Nil(t, ap)
			require.Nil(t, dp)
			require.Len(t, db.entries, 1)
			require.Equal(t, tc.commitFailure, db.protectedCommitFailure)
			require.Equal(t, tc.rollbackFailure, db.rollbackFailure)
		})
	}
}

type q14OrdinaryRegistrationRoot struct {
	UserAccountHandler
	root []byte
}

func (a *q14OrdinaryRegistrationRoot) GetRootHash() []byte { return a.root }

// An ordinary account/child readback is not a registration application.
// Only the absence and error responses of the requested data lookup are
// supplied by the service stub; no registration value or proof is supplied.
func TestQualQ14RegistrationApplicationPathsRefusesAbsentApplication(t *testing.T) {
	hasher := &hashingMocks.HasherMock{}
	key := append([]byte(common.DRWAAdminAppliedPrefix), hasher.Compute("absent application")...)
	mainRoot := hasher.Compute("ordinary account observation")
	childRoot := hasher.Compute("ordinary child observation")
	fault := errors.New("test-only data read unavailable")
	for _, tc := range []struct {
		name    string
		readErr error
	}{
		{name: "missing value"},
		{name: "data service failed", readErr: fault},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests [][]byte
			db := &AccountsDB{
				hasher: hasher, entries: []JournalEntry{nil},
				mainTrie: &fresh19UnavailableTrie{
					root: func() ([]byte, error) { return mainRoot, nil },
					proof: func(addr []byte) ([][]byte, []byte, error) {
						require.Equal(t, core.SystemAccountAddress, addr)
						return nil, []byte("ordinary observation"), nil
					},
				},
				accountFactory: &fresh19RegistrationReadFactory{create: func(addr []byte) (vmcommon.AccountHandler, error) {
					require.Equal(t, core.SystemAccountAddress, addr)
					return &fresh19OrdinaryAccountObservation{UserAccountHandler: &q14OrdinaryRegistrationRoot{root: childRoot}}, nil
				}},
				marshaller: &fresh19OrdinaryReadDecoder{},
				dataTries: &fresh19UnavailableChild{child: &fresh19UnavailableTrie{
					root: func() ([]byte, error) { return childRoot, nil },
					proof: func(request []byte) ([][]byte, []byte, error) {
						requests = append(requests, append([]byte(nil), request...))
						return nil, nil, tc.readErr
					},
				}},
			}
			root, ap, dp, err := db.ReadRegistrationApplicationPaths(key, 1024)
			require.ErrorIs(t, err, errRegistrationApplicationPaths)
			require.Nil(t, root)
			require.Nil(t, ap)
			require.Nil(t, dp)
			// The item is looked up at both physical keys in upstream's
			// data-trie proof order (state.RegistrationDataTrieProof, F6):
			// the hashed key, then the raw key; neither holds it.
			require.Equal(t, [][]byte{hasher.Compute(string(key)), key}, requests)
			require.Len(t, db.entries, 1)
		})
	}
}
