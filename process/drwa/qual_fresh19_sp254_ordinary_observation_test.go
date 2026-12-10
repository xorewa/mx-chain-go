package drwa

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// Only read existing ordinary state. The labelled synthetic policy fixture
// supplies the constructor interface, not an appointment or an emergency
// head. No head is staged, no authority invoked, and absence is not a
// qualification of inactivity.
func TestQualFresh19SP254OrdinaryBalanceUnaffectedByObservation(t *testing.T) {
	store := qualRegistrationStore(t, 0)
	require.NoError(t, qualContainmentBalance(store, 237))
	store = qualSP224Reopen(t, store)
	token := []byte("ORDIN-abcdef")
	read := func(db *qualNativeStore) {
		t.Helper()
		root, journal := qualSP224State(t, db)
		acc, err := db.GetExistingAccount(qualContainmentAddress)
		require.NoError(t, err)
		require.Equal(t, big.NewInt(237), acc.(state.UserAccountHandler).GetBalance())

		owner, err := NewEmergencyHeadOwner(ArgsEmergencyHeadOwner{
			Accounts: db, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
			Coordinator: sp238SCoordinator(t, core.MetachainShardId),
			RecordBytes: 4096, Domain: []byte("synthetic-read-only"), Policy: &f1EmergencyPolicy{denied: true},
		})
		require.NoError(t, err)
		for i := 0; i < 2; i++ {
			head, err := owner.CurrentTokenEmergencyHead(token)
			require.NoError(t, err)
			require.Nil(t, head)
		}
		acc, err = db.GetExistingAccount(qualContainmentAddress)
		require.NoError(t, err)
		user := acc.(state.UserAccountHandler)
		require.Equal(t, big.NewInt(237), user.GetBalance())
		value, _, err := user.RetrieveValue([]byte("fixture/protocol-record"))
		require.NoError(t, err)
		require.Equal(t, []byte{237}, value)
		after, afterJournal := qualSP224State(t, db)
		require.Equal(t, root, after)
		require.Equal(t, journal, afterJournal)
	}
	read(store)
	read(qualSP224Reopen(t, store))
}
