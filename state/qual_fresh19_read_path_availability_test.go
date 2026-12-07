package state

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/testscommon/hashingMocks"
	"github.com/stretchr/testify/require"
)

type fresh19UnavailableTrie struct {
	common.Trie
	root  func() ([]byte, error)
	proof func([]byte) ([][]byte, []byte, error)
}

func (tr *fresh19UnavailableTrie) RootHash() ([]byte, error) { return tr.root() }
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
