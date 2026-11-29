package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"

	"github.com/multiversx/mx-chain-go/state"
)

// The three budget limits of retained pre-registration state - the number of
// retained records, their retained bytes, and the new records of one epoch -
// committed in state at the metachain genesis (owner decision of 27 November
// 2026, SP2-29 item 7 A: "commit them in state at genesis and compare at each
// owner's construction"; architecture D07, "canonical enforcement"). Usage
// was already in state; the limits were node configuration only, so a node
// started with other limits diverged instead of refusing.
//
// EXPERIMENTAL form, adopted by no approved document: one protected value of
// the metachain's system account,
//
//	budgetLimitsTag || Records || RetainedBytes || NewRecordsPerEpoch
//
// each number eight bytes big-endian; the value has exactly this length.
// It is written once, by the genesis, and never changed: no operation of any
// row writes this key.
const (
	budgetLimitsKey = core.ProtectedKeyPrefix + "DRWA@param@budgetLimits"
	budgetLimitsTag = "DRWA/BUDGET_LIMITS/experimental1"
)

// ErrBudgetLimits: the committed budget limits are absent, unreadable or not
// the limits compared with them.
var ErrBudgetLimits = errors.New("DRWA committed budget limits refused")

// budgetLimitsRecord is the committed form of the three limits.
func budgetLimitsRecord(limits RegistrationResourceLimits) []byte {
	record := make([]byte, 0, len(budgetLimitsTag)+24)
	record = append(record, budgetLimitsTag...)
	record = binary.BigEndian.AppendUint64(record, limits.Records)
	record = binary.BigEndian.AppendUint64(record, limits.RetainedBytes)
	return binary.BigEndian.AppendUint64(record, limits.NewRecordsPerEpoch)
}

// CommittedBudgetLimits reads the three limits the genesis committed. A store
// without the record, an unreadable one, a record of another form and a
// record with a zero limit are errors: an absent record is never "no limit"
// and never zero (owner decision 69).
func CommittedBudgetLimits(accounts state.AccountsAdapter) (RegistrationResourceLimits, error) {
	none := RegistrationResourceLimits{}
	if check.IfNil(accounts) {
		return none, ErrBudgetLimits
	}
	account, err := accounts.GetExistingAccount(bytes.Clone(core.SystemAccountAddress))
	if err != nil {
		return none, errors.Join(ErrBudgetLimits, err)
	}
	user, ok := account.(state.UserAccountHandler)
	if !ok || check.IfNil(user) {
		return none, ErrBudgetLimits
	}
	record, _, err := user.RetrieveValue([]byte(budgetLimitsKey))
	if err != nil {
		return none, errors.Join(ErrBudgetLimits, err)
	}
	if len(record) != len(budgetLimitsTag)+24 || !bytes.HasPrefix(record, []byte(budgetLimitsTag)) {
		return none, ErrBudgetLimits
	}
	values := record[len(budgetLimitsTag):]
	limits := RegistrationResourceLimits{Records: binary.BigEndian.Uint64(values), RetainedBytes: binary.BigEndian.Uint64(values[8:]),
		NewRecordsPerEpoch: binary.BigEndian.Uint64(values[16:])}
	if limits.Records == 0 || limits.RetainedBytes == 0 || limits.NewRecordsPerEpoch == 0 {
		return none, ErrBudgetLimits
	}
	return limits, nil
}

// CheckCommittedBudgetLimits compares the limits a node was started with
// with the limits its state committed at genesis. Any difference, and any
// state that does not hold the record, is a refusal.
func CheckCommittedBudgetLimits(accounts state.AccountsAdapter, limits RegistrationResourceLimits) error {
	committed, err := CommittedBudgetLimits(accounts)
	if err != nil {
		return err
	}
	if committed != limits {
		return ErrBudgetLimits
	}
	return nil
}
