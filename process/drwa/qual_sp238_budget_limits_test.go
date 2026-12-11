package drwa

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
)

// Owner decision of 27 November 2026 (SP2-29 item 7 A): the genesis commits
// the three budget limits; a reader gives them back from the committed state
// and after a reopen; a comparison refuses any other limits; a state without
// the record, or with a record of another form, is a refusal and never zero.
func TestQualSP238BudgetLimitsAreCommittedAtGenesisAndCompared(t *testing.T) {
	args := qualReaderArgs(false)
	db := qualGenesisAccountsFromArgs(t, args)
	input, l := qualStageAData(t)
	l.Records, l.RetainedBytes, l.NewRecordsPerEpoch = 37, 70001, 11
	require.NoError(t, InitializeProgrammeGenesis(db, input, l, args.Marshaller, args.Hasher, 17))
	want := RegistrationResourceLimits{Records: 37, RetainedBytes: 70001, NewRecordsPerEpoch: 11}

	committed, err := CommittedBudgetLimits(db)
	require.NoError(t, err)
	require.Equal(t, want, committed)
	// The record, literally.
	account, err := db.GetExistingAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	raw, _, err := account.(state.UserAccountHandler).RetrieveValue([]byte("ELRONDDRWA@param@budgetLimits"))
	require.NoError(t, err)
	literal := []byte("DRWA/BUDGET_LIMITS/experimental1")
	literal = binary.BigEndian.AppendUint64(literal, 37)
	literal = binary.BigEndian.AppendUint64(literal, 70001)
	literal = binary.BigEndian.AppendUint64(literal, 11)
	require.Equal(t, literal, raw)

	// After the commit and a reopen at the committed root.
	root, err := db.Commit()
	require.NoError(t, err)
	reopened := qualGenesisAccountsFromArgs(t, args)
	require.NoError(t, reopened.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
	committed, err = CommittedBudgetLimits(reopened)
	require.NoError(t, err)
	require.Equal(t, want, committed)

	// The comparison is read-only, both for the exact committed limits and
	// for every rejected startup configuration. Retain the same reopened
	// genesis fixture and compare its state immediately after each call.
	journal := reopened.JournalLen()
	require.Zero(t, journal)
	checkUnchanged := func() {
		t.Helper()
		after, rootErr := reopened.RootHash()
		require.NoError(t, rootErr)
		require.Equal(t, root, after)
		require.Equal(t, journal, reopened.JournalLen())
	}
	require.NoError(t, CheckCommittedBudgetLimits(reopened, want))
	checkUnchanged()
	for label, other := range map[string]RegistrationResourceLimits{
		"one more record":            {Records: 38, RetainedBytes: 70001, NewRecordsPerEpoch: 11},
		"one record fewer":           {Records: 36, RetainedBytes: 70001, NewRecordsPerEpoch: 11},
		"one more byte":              {Records: 37, RetainedBytes: 70002, NewRecordsPerEpoch: 11},
		"one byte fewer":             {Records: 37, RetainedBytes: 70000, NewRecordsPerEpoch: 11},
		"one more record per epoch":  {Records: 37, RetainedBytes: 70001, NewRecordsPerEpoch: 12},
		"one record per epoch fewer": {Records: 37, RetainedBytes: 70001, NewRecordsPerEpoch: 10},
		"two values exchanged":       {Records: 11, RetainedBytes: 70001, NewRecordsPerEpoch: 37},
		"no limits":                  {},
	} {
		require.ErrorIs(t, CheckCommittedBudgetLimits(reopened, other), ErrBudgetLimits, label)
		checkUnchanged()
		// Restore only the compared configuration, not the store. The same
		// committed record must still accept and read back its original limits.
		require.NoError(t, CheckCommittedBudgetLimits(reopened, want), label)
		checkUnchanged()
		readback, readErr := CommittedBudgetLimits(reopened)
		require.NoError(t, readErr, label)
		require.Equal(t, want, readback, label)
		checkUnchanged()
	}

	// No accounts; a state without a system account; a state whose system
	// account has no record; records of another form.
	_, err = CommittedBudgetLimits(nil)
	require.ErrorIs(t, err, ErrBudgetLimits)
	empty := qualGenesisAccountsFromArgs(t, args)
	_, err = CommittedBudgetLimits(empty)
	require.ErrorIs(t, err, ErrBudgetLimits)
	require.ErrorIs(t, CheckCommittedBudgetLimits(empty, want), ErrBudgetLimits, "an absent record is a refusal, never zero")
	require.ErrorIs(t, CheckCommittedBudgetLimits(empty, RegistrationResourceLimits{}), ErrBudgetLimits, "not even for zero limits")
	plant := func(record []byte) state.AccountsAdapter {
		store := qualGenesisAccountsFromArgs(t, args)
		system, loadErr := store.LoadAccount(core.SystemAccountAddress)
		require.NoError(t, loadErr)
		require.NoError(t, system.(state.UserAccountHandler).SaveKeyValue([]byte("ELRONDDRWA@registry@count"), make([]byte, 8)))
		if record != nil {
			require.NoError(t, system.(state.UserAccountHandler).SaveKeyValue([]byte("ELRONDDRWA@param@budgetLimits"), record))
		}
		require.NoError(t, store.SaveAccount(system))
		return store
	}
	zero := func(position int) []byte {
		record := append([]byte{}, literal...)
		copy(record[len(record)-24+8*position:], make([]byte, 8))
		return record
	}
	for label, record := range map[string][]byte{
		"no record":              nil,
		"one byte short":         literal[:len(literal)-1],
		"one byte long":          append(append([]byte{}, literal...), 0),
		"another tag":            append([]byte("DRWA/BUDGET_LIMITS/experimental2"), literal[len(literal)-24:]...),
		"the numbers alone":      literal[len(literal)-24:],
		"zero records":           zero(0),
		"zero bytes":             zero(1),
		"zero records per epoch": zero(2),
	} {
		store := plant(record)
		_, readErr := CommittedBudgetLimits(store)
		require.ErrorIs(t, readErr, ErrBudgetLimits, label)
		require.ErrorIs(t, CheckCommittedBudgetLimits(store, want), ErrBudgetLimits, label)
	}

	// The system account is not a user account; its value cannot be read.
	fault := errors.New("inert read failure")
	for label, accounts := range map[string]state.AccountsAdapter{
		"not a user account": &stateMock.AccountsStub{GetExistingAccountCalled: func([]byte) (vmcommon.AccountHandler, error) {
			return &stateMock.PeerAccountHandlerMock{}, nil
		}},
		"an unreadable value": &stateMock.AccountsStub{GetExistingAccountCalled: func([]byte) (vmcommon.AccountHandler, error) {
			return &stateMock.UserAccountStub{RetrieveValueCalled: func([]byte) ([]byte, uint32, error) { return nil, 0, fault }}, nil
		}},
		"an unreadable account": &stateMock.AccountsStub{GetExistingAccountCalled: func([]byte) (vmcommon.AccountHandler, error) {
			return nil, fault
		}},
		// Found by the mutation self-audit (block 1, M2): a user account
		// handle that holds no account.
		"a user account handle that holds nothing": &stateMock.AccountsStub{GetExistingAccountCalled: func([]byte) (vmcommon.AccountHandler, error) {
			return (*stateMock.UserAccountStub)(nil), nil
		}},
	} {
		_, readErr := CommittedBudgetLimits(accounts)
		require.ErrorIs(t, readErr, ErrBudgetLimits, label)
		require.ErrorIs(t, CheckCommittedBudgetLimits(accounts, want), ErrBudgetLimits, label)
	}
}
