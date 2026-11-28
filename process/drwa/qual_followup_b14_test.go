package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Owner decision entry 50, B14 (entry 21 D-4): the exact repeat admission of a
// withdrawn decision is refused. This test covers the read the refusal rests
// on: when the withdrawal record cannot be read, the repeat is refused with
// that error and nothing is written; it is never taken for "not withdrawn".

var errFollowupB14 = errors.New("selected read fault")

type followupB14Store struct {
	state.AccountsAdapter
	key []byte
	// failAt is the read of key, counted from one, that fails.
	failAt, hits int
}

type followupB14Account struct {
	state.UserAccountHandler
	store *followupB14Store
}

func (a *followupB14Account) RetrieveValue(key []byte) ([]byte, uint32, error) {
	if bytes.Equal(key, a.store.key) {
		a.store.hits++
		if a.store.hits == a.store.failAt {
			return nil, 0, errFollowupB14
		}
	}
	return a.UserAccountHandler.RetrieveValue(key)
}

func (s *followupB14Store) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	account, err := s.AccountsAdapter.GetExistingAccount(address)
	if err != nil {
		return nil, err
	}
	return &followupB14Account{account.(state.UserAccountHandler), s}, nil
}

func (s *followupB14Store) SaveAccount(account vmcommon.AccountHandler) error {
	if wrapped, ok := account.(*followupB14Account); ok {
		account = wrapped.UserAccountHandler
	}
	return s.AccountsAdapter.SaveAccount(account)
}

func TestQualFollowupB14UnreadableWithdrawalRecordRefusesTheRepeatAdmission(t *testing.T) {
	f := qualScopedNew(t)
	t.Cleanup(func() { require.NoError(t, f.store.Close()) })
	f.enroll(t)
	f.admit(t)
	proof := f.mandates.proof("ADMISSION", f.d.authority, qualScopedHash("ADMISSION", f.body()))
	// Control: the exact repeat of a decision in force succeeds and writes nothing.
	root, err := f.store.RootHash()
	require.NoError(t, err)
	root = bytes.Clone(root)
	journal := f.store.JournalLen()
	require.NoError(t, f.records.admit(f.context, f.d, proof))
	require.Equal(t, journal, f.store.JournalLen())

	scope, _, err := f.records.decisionBody(f.d)
	require.NoError(t, err)
	id, err := f.records.decisionID(scope, f.d)
	require.NoError(t, err)
	original := f.records.codec.state
	// The record is read more than once during an admission (the mandate-state
	// check reads it before and after the verification, the repeat check last).
	// Each of those reads is made to fail in turn.
	failed := 0
	for failAt := 1; ; failAt++ {
		require.Less(t, failAt, 12, "the sweep does not end")
		faulty := &followupB14Store{AccountsAdapter: f.store, key: f.records.key("withdrawn", id), failAt: failAt}
		f.records.codec.state = &protectedState{accounts: faulty}
		err = f.records.admit(f.context, f.d, proof)
		f.records.codec.state = original
		require.Equal(t, journal, f.store.JournalLen(), "read %d", failAt)
		after, rootErr := f.store.RootHash()
		require.NoError(t, rootErr)
		require.Equal(t, root, after, "read %d", failAt)
		if faulty.hits < failAt {
			require.NoError(t, err, "no read failed: the repeat succeeds")
			break
		}
		require.ErrorIs(t, err, errFollowupB14, "read %d", failAt)
		failed++
	}
	require.GreaterOrEqual(t, failed, 2, "the mandate-state reads and the repeat check's own read")
	require.NoError(t, f.checkDecision(f.context, f.d), "the decision is still in force")
}
