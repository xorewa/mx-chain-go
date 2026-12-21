package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Lane I2 P0: the two reserved holder decision names are installed in the
// classified synthetic shard's container (InstallNativeHolderDecisionOriginals).
// A transaction naming one that is not the decision original's shape
// (value, relayer, guardian, receiver in another shard) keeps the generic
// built-in path, where the admission runs before the function. A name the
// inventory does not list is the fatal class (vm.ErrDRWAExecution) and would
// fail every node's block: the chain halts on user bytes. Both names are
// protected calls: the inventory names no identifier, and the function's own
// public refusal (holderDecisionOriginalFunction.ProcessBuiltinFunction)
// decides the transaction.
func TestQualLaneI2HolderDecisionNamesAreProtectedCalls(t *testing.T) {
	admission, classifier := qualSP225Admission(t)
	for _, name := range []string{NativeHolderEligibilityFunction, NativeHolderFinancialCrimeFunction} {
		for _, arguments := range [][][]byte{{}, {{1}, {2}}, {[]byte(qualSP225Regulated)}, {[]byte(qualSP225Regulated), {1}, {2}, {3}}} {
			input := qualSP225Call(name, arguments...)
			identifiers, err := builtInIdentifiers(nil, input)
			require.NoError(t, err, name)
			require.Nil(t, identifiers, name)

			before := qualSP225CloneInput(input)
			function := &holderDecisionOriginalFunction{}
			err = admission.AdmitBuiltIn(function, input)
			require.NoError(t, err, name)
			require.False(t, errors.Is(err, vm.ErrDRWAExecution))
			require.Equal(t, before, input, "the native input is not changed")

			// The function's own refusal is public, never the fatal class.
			_, refusal := function.ProcessBuiltinFunction(nil, nil, input)
			require.ErrorIs(t, refusal, ErrHolderDecisionAdmission)
			require.False(t, errors.Is(refusal, vm.ErrDRWAExecution))
		}
	}
	require.Empty(t, classifier.asked, "no identifier is classified for a protected call")
}
