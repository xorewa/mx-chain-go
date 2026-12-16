package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestX58R52OwnedWithdrawalRefusesMissingAuthority(t *testing.T) {
	records := &scopedAdmissionRecords{}
	operation := &rollbackOperation{owner: &RollbackContainment{}}
	decision := scopedAdmissionDecision{}
	var authority scopedWithdrawalAuthority
	for _, withdraw := range []func() (admissionWithdrawalOutcome, error){
		func() (admissionWithdrawalOutcome, error) {
			return records.withdrawAuthorizedOwned(operation, nil, decision, nil, authority)
		},
		func() (admissionWithdrawalOutcome, error) {
			return records.withdrawAuthorizedUnderPurposeHeadOwned(operation, nil, decision, nil, authority)
		},
	} {
		outcome, err := withdraw()
		require.Equal(t, admissionWithdrawalRefused, outcome)
		require.ErrorIs(t, err, errScopedAdmission)
	}
	outcome, err := records.withdrawAuthorizedUnderPurposeHeadOwned(nil, nil, decision, nil, authority)
	require.Equal(t, admissionWithdrawalRefused, outcome)
	require.ErrorIs(t, err, errScopedAdmission)
}
