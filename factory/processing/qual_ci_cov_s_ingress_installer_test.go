package processing

import (
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/drwa"
)

// Contract section 6 (Claude A's list; measured on Lane E's head f60afb6f23,
// where the enrolment branch was added): LANE E's installDRWARegistrationIngress,
// tested by Lane S at Claude A's direction; no file of Lane E's changed.
//   - L135-137, the cancellation's registration refused: reachable - a node
//     whose classification owner already holds an operation of that name.
//     The install stops there with the owner's refusal; the ingress and the
//     withdrawal before it are installed, the enrolment after it is not.
//   - L122-124, L132-134 (the withdrawal's and the cancellation's operation
//     refused by their constructors) and L145-147 (the enrolment's): MEASURED
//     not reachable. Their constructors refuse only a nil ingress, zero gas or
//     a zero validity bound (registrationWithdrawalIngress.go L120, L221;
//     registrationEnrolmentIngress.go L51); each branch is entered only with
//     its gas not zero, on an ingress L111-113 built, and NewRegistrationIngress
//     refuses a zero validity bound (registrationIngress.go L114) - so the
//     install stops at L111-113 for every input that would reach them.
func TestQualCICovTheIngressInstallerStopsAtARefusedCancellation(t *testing.T) {
	node := qualSP238IngressNode(t, true)
	taken := func(drwa.LeaseOperationCall) (*vmcommon.VMOutput, error) { return nil, drwa.ErrRegistrationIngress }
	require.NoError(t, node.owner.SetLeaseOperation(drwa.IntentCancellationFunctionName, taken))
	node.pcf.drwaRegistrationIngressInputs = &drwaRegistrationIngressInputs{maxValidity: 100, intentGas: 5000000,
		withdrawGas: 4000000, cancelGas: 3000000, enrolGas: 2000000}
	require.ErrorIs(t, node.pcf.installDRWARegistrationIngress(node.owner), drwa.ErrInvalidRegistryRegistration)
	require.NotNil(t, node.pcf.DRWARegistrationIngress(), "the ingress was installed before the refusal")
	// The withdrawal was registered before the cancellation (a second one is
	// refused); the enrolment after it was not (it can still be registered).
	require.ErrorIs(t, node.owner.SetLeaseOperation(drwa.AdmissionWithdrawalFunctionName, taken), drwa.ErrInvalidRegistryRegistration)
	require.NoError(t, node.owner.SetLeaseOperation(drwa.ProgrammeEnrolmentFunctionName, taken))

	// The measurement: a zero validity bound with every operation priced
	// stops the install at the ingress (L111-113), before any constructor.
	bare := qualSP238IngressNode(t, true)
	bare.pcf.drwaRegistrationIngressInputs = &drwaRegistrationIngressInputs{maxValidity: 0, intentGas: 5000000,
		withdrawGas: 4000000, cancelGas: 3000000, enrolGas: 2000000}
	require.Error(t, bare.pcf.installDRWARegistrationIngress(bare.owner))
	require.Nil(t, bare.pcf.DRWARegistrationIngress(), "refused at the ingress")
	for _, name := range []string{drwa.AdmissionWithdrawalFunctionName, drwa.IntentCancellationFunctionName, drwa.ProgrammeEnrolmentFunctionName} {
		require.NoError(t, bare.owner.SetLeaseOperation(name, taken), "%s was never registered", name)
	}
}
