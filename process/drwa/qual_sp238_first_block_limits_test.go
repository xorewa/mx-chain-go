package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// Owner decision 79, answer 1: the classification owner compares the limits
// the node's owners were constructed with with the record the state
// committed, at its first executed block, once.
//
// On the package's own provisioned metachain: without limits installed the
// owner begins as before (the earlier rows' worlds install none). With the
// limits the state holds, it begins; the comparison is made once - a state
// whose record is changed afterwards (planted; no operation writes this key)
// is not read again. With other limits, or on a state without the record, no
// block is begun, at the first attempt or later. The limits are installed
// once, and never with a zero.
func TestQualSP238ClassificationComparesTheCommittedLimitsAtItsFirstBlock(t *testing.T) {
	limits := RegistrationResourceLimits{Records: 100, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 10}
	plant := func(m *qualSP225Meta, record []byte) {
		account, err := m.user.LoadAccount(core.SystemAccountAddress)
		require.NoError(t, err)
		require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue([]byte(budgetLimitsKey), record))
		require.NoError(t, m.user.SaveAccount(account))
		_, err = m.user.Commit()
		require.NoError(t, err)
	}

	plain := qualSP225NewMeta(t, true)
	require.NoError(t, plain.owner.BeginExecution(), "no limits installed: as before")

	m := qualSP225NewMeta(t, true)
	plant(m, budgetLimitsRecord(limits))
	for label, zero := range map[string]RegistrationResourceLimits{
		"no records":           {RetainedBytes: 1, NewRecordsPerEpoch: 1},
		"no retained bytes":    {Records: 1, NewRecordsPerEpoch: 1},
		"no records per epoch": {Records: 1, RetainedBytes: 1},
	} {
		require.ErrorIs(t, m.owner.SetCommittedBudgetLimits(zero), ErrBudgetLimits, label)
	}
	require.NoError(t, m.owner.SetCommittedBudgetLimits(limits))
	require.ErrorIs(t, m.owner.SetCommittedBudgetLimits(limits), ErrBudgetLimits, "installed once")
	require.NoError(t, m.owner.BeginExecution(), "the committed limits")
	plant(m, budgetLimitsRecord(RegistrationResourceLimits{Records: 7, RetainedBytes: 7, NewRecordsPerEpoch: 7}))
	require.NoError(t, m.owner.BeginExecution(), "compared once: the record is not read again")

	for label, c := range map[string]struct {
		record []byte
		node   RegistrationResourceLimits
	}{
		"another number of records":     {budgetLimitsRecord(limits), RegistrationResourceLimits{Records: 101, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 10}},
		"another number of bytes":       {budgetLimitsRecord(limits), RegistrationResourceLimits{Records: 100, RetainedBytes: 1<<20 - 1, NewRecordsPerEpoch: 10}},
		"another rate":                  {budgetLimitsRecord(limits), RegistrationResourceLimits{Records: 100, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 11}},
		"a state without the record":    {nil, limits},
		"a record of another form":      {append(budgetLimitsRecord(limits), 0), limits},
		"a record with a limit of zero": {budgetLimitsRecord(RegistrationResourceLimits{Records: 100, RetainedBytes: 1 << 20}), limits},
	} {
		other := qualSP225NewMeta(t, true)
		if c.record != nil {
			plant(other, c.record)
		}
		require.NoError(t, other.owner.SetCommittedBudgetLimits(c.node), label)
		for block := 1; block <= 2; block++ {
			err := other.owner.BeginExecution()
			require.ErrorIs(t, err, vm.ErrDRWAExecution, "%s, block %d", label, block)
			require.ErrorIs(t, err, ErrBudgetLimits, "%s, block %d", label, block)
		}
		if c.record != nil && label[:7] == "another" {
			// The same node over a state that holds ITS limits begins: what
			// refused it was the comparison.
			plant(other, budgetLimitsRecord(c.node))
			require.NoError(t, other.owner.BeginExecution(), label)
		}
	}
}
