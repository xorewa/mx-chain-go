package processing

import (
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/drwa"
)

// Contract section 6 (Claude A's list of round 4b, moved from Lane E to Lane
// H): installDRWARegistrationIngress, the enrolment's registration refused -
// a node whose classification owner already holds an operation of that name.
// The install stops there with the owner's refusal: the ingress, the
// withdrawal and the cancellation before it are installed; the admission
// decision after it is not (it can still be registered). Lane S's
// qual_ci_cov_s_ingress_installer_test.go covers the cancellation's refusal
// and measures the constructors' refusals as not reachable; the admission
// constructor's refusal (L159-161) is not reachable for the same reason: it
// refuses only a nil ingress, zero gas or a zero validity bound
// (registrationAdmissionDecisionIngress.go L59), its branch is entered only
// with its gas not zero, and NewRegistrationIngress refuses a zero validity
// bound.
func TestQualSP238TheIngressInstallerStopsAtARefusedEnrolment(t *testing.T) {
	node := qualSP238IngressNode(t, true)
	taken := func(drwa.LeaseOperationCall) (*vmcommon.VMOutput, error) { return nil, drwa.ErrRegistrationIngress }
	require.NoError(t, node.owner.SetLeaseOperation(drwa.ProgrammeEnrolmentFunctionName, taken))
	node.pcf.drwaRegistrationIngressInputs = &drwaRegistrationIngressInputs{maxValidity: 100, intentGas: 5000000,
		withdrawGas: 4000000, cancelGas: 3000000, enrolGas: 2000000, admitGas: 1000000}
	require.ErrorIs(t, node.pcf.installDRWARegistrationIngress(node.owner), drwa.ErrInvalidRegistryRegistration)
	require.NotNil(t, node.pcf.DRWARegistrationIngress(), "the ingress was installed before the refusal")
	for _, name := range []string{drwa.AdmissionWithdrawalFunctionName, drwa.IntentCancellationFunctionName} {
		require.ErrorIs(t, node.owner.SetLeaseOperation(name, taken), drwa.ErrInvalidRegistryRegistration, "%s was registered before the enrolment", name)
	}
	require.NoError(t, node.owner.SetLeaseOperation(drwa.AdmissionDecisionFunctionName, taken), "the admission after the enrolment was not registered")

	// The control: the same node and inputs without the enrolment taken
	// install every operation.
	control := qualSP238IngressNode(t, true)
	control.pcf.drwaRegistrationIngressInputs = node.pcf.drwaRegistrationIngressInputs
	require.NoError(t, control.pcf.installDRWARegistrationIngress(control.owner))
	for _, name := range []string{drwa.AdmissionWithdrawalFunctionName, drwa.IntentCancellationFunctionName, drwa.ProgrammeEnrolmentFunctionName,
		drwa.AdmissionDecisionFunctionName} {
		require.ErrorIs(t, control.owner.SetLeaseOperation(name, taken), drwa.ErrInvalidRegistryRegistration, "control: %s installed", name)
	}
}
