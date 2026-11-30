package drwa

import (
	"fmt"
	"math/big"
	"strings"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/vm"
)

// DEFECTS 24a, the standing sweep for this row's lease-bound operations: no
// content of a natively valid transaction to the ESDT system contract may end
// in the fatal class (vm.ErrDRWAExecution), which fails its destination
// miniblock on every node. Each case is a transaction whose data a sender is
// free to write, through the real processor on a node with the registration
// ingress, the intent's price, the withdrawal, the intent cancellation and
// the enrolment installed, and the activation's function not registered. The outcome must
// be a denial: a user error with no error, or the not-executable result.
func TestQualSP238NoTransactionContentEndsInTheFatalClass(t *testing.T) {
	// The enrolment added with its installation (DRWAEnrolProgrammeAuthorities).
	functions := []string{vm.DRWARegistrationFunction, vm.DRWABootstrapIntentFunction, vm.DRWAAdmissionWithdrawalFunction,
		vm.DRWAIntentCancellationFunction, vm.DRWAActivationFunction, vm.DRWAProgrammeEnrolmentFunction, vm.DRWAAdmissionDecisionFunction}
	long := strings.Repeat("ab", 3000)
	shapes := map[string]string{
		"no arguments":                    "%s",
		"a trailing separator":            "%s@",
		"two empty arguments":             "%s@@",
		"three empty arguments":           "%s@@@",
		"one byte":                        "%s@00",
		"two bytes":                       "%s@00@01",
		"three bytes":                     "%s@00@01@02",
		"four arguments":                  "%s@00@01@02@03",
		"twelve arguments":                "%s@00@01@02@03@04@05@06@07@08@09@0a@0b",
		"an odd number of digits":         "%s@0",
		"an argument that is not hex":     "%s@zz@00@01",
		"an upper-case argument":          "%s@AB@CD@EF",
		"a long first argument":           "%s@" + long,
		"three long arguments":            "%s@" + long + "@" + long + "@" + long,
		"a second function in the data":   "%s@00@" + "445257415265676973746572546f6b656e",
		"a space after the function":      "%s @00@01@02",
		"the function name in lower case": "",
	}
	denied := func(label string, code vmcommon.ReturnCode, err error) {
		assert.NotErrorIs(t, err, vm.ErrDRWAExecution, label)
		assert.NotEqual(t, vmcommon.Ok, code, label)
		assert.NotEqual(t, vmcommon.ExecutionFailed, code, label)
		if err != nil {
			assert.ErrorIs(t, err, process.ErrTransactionNotExecutable, label)
		}
	}
	for _, function := range functions {
		for shape, format := range shapes {
			for _, value := range []int64{0, 1, 1000} {
				data := strings.ToLower(function) + "@00@01@02"
				if format != "" {
					data = fmt.Sprintf(format, function)
				}
				label := fmt.Sprintf("%s / %s / value %d", function, shape, value)
				r := &sp238Registration{t: t, supported: true, domain: sp238Domain, value: big.NewInt(value), certificates: &sp238Certificates{}, intentGas: 5000000}
				sp238WorldFrom(t, r, nil, func(*sp238Registration) []byte { return []byte(data) })
				ingress := r.install()
				withdrawal, err := ingress.WithdrawalOperation(4000000, 100)
				require.NoError(t, err)
				cancellation, err := ingress.IntentCancellationOperation(3000000, 100)
				require.NoError(t, err)
				enrolment, err := ingress.EnrolmentOperation(3000000)
				require.NoError(t, err)
				admission, err := ingress.AdmissionOperation(3000000, 100)
				require.NoError(t, err)
				r.w.candidate.operations = &leaseOperations{run: map[string]LeaseOperation{
					AdmissionWithdrawalFunctionName: withdrawal, IntentCancellationFunctionName: cancellation,
					ProgrammeEnrolmentFunctionName: enrolment, AdmissionDecisionFunctionName: admission}}
				before, count := r.stored(), r.count()
				code, runErr := r.run()
				denied(label, code, runErr)
				require.Equal(t, before, r.stored(), label)
				require.Equal(t, count, r.count(), label)
			}
		}
	}
}
