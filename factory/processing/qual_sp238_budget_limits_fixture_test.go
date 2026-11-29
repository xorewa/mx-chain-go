package processing

import (
	"bytes"
	"encoding/binary"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"

	"github.com/multiversx/mx-chain-go/state"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
)

// The committed budget limits as a genesis writes them, written out here
// independently of the product: the key and the tag as literals, then the
// three numbers, eight bytes each (owner decision of 27 November 2026, SP2-29
// item 7 A).
const qualSP238BudgetKey = "ELRONDDRWA@param@budgetLimits"

func qualSP238BudgetRecord(records, retainedBytes, newRecordsPerEpoch uint64) []byte {
	record := []byte("DRWA/BUDGET_LIMITS/experimental1")
	record = binary.BigEndian.AppendUint64(record, records)
	record = binary.BigEndian.AppendUint64(record, retainedBytes)
	return binary.BigEndian.AppendUint64(record, newRecordsPerEpoch)
}

// qualSP238BudgetStub is the accounts stub of the earlier rows' construction
// tests (they construct owners over a stub that holds no state) with the one
// thing a node's state holds when its owners are constructed since that
// decision: the system account's committed budget limits. Everything else of
// the stub is as before.
func qualSP238BudgetStub(records, retainedBytes, newRecordsPerEpoch uint64) *stateMock.AccountsStub {
	record := qualSP238BudgetRecord(records, retainedBytes, newRecordsPerEpoch)
	return &stateMock.AccountsStub{GetExistingAccountCalled: func(address []byte) (vmcommon.AccountHandler, error) {
		if !bytes.Equal(address, core.SystemAccountAddress) {
			return nil, state.ErrAccNotFound
		}
		return &stateMock.UserAccountStub{RetrieveValueCalled: func(key []byte) ([]byte, uint32, error) {
			if string(key) == qualSP238BudgetKey {
				return bytes.Clone(record), 0, nil
			}
			return nil, 0, nil
		}}, nil
	}}
}

// qualSP238RefusingAccounts fails the test on any read of an account.
func qualSP238RefusingAccounts(t testingFailer) *stateMock.AccountsStub {
	return &stateMock.AccountsStub{GetExistingAccountCalled: func([]byte) (vmcommon.AccountHandler, error) {
		t.Errorf("the state was read")
		return nil, state.ErrAccNotFound
	}}
}

type testingFailer interface {
	Errorf(format string, args ...interface{})
}
