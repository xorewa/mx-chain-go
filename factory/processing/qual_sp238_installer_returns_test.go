package processing

import (
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/drwa"
)

// Refusals of the two ingress installers that no test reached (coverage of
// changed functions on the full line 11a2f259ab: three statements each).
// Each stops the node's construction with its error. Reached here: one of
// each. NOT reached: the registration installer's two returns for an
// operation's constructor error (the constructors fail only for a zero gas
// or validity, which the branch's own condition and the ingress's earlier
// construction exclude). The activation installer's two other returns are
// in the second test below.
func TestQualSP238IngressInstallersRefuseANodeTheyCannotComplete(t *testing.T) {
	// The withdrawal's name already taken on the classification owner: the
	// installer's registration of the operation is refused. (A state only a
	// test arranges: on a node the installer runs once, before any other
	// registration of that name.)
	node := qualSP238IngressNode(t, true)
	node.pcf.drwaRegistrationIngressInputs = &drwaRegistrationIngressInputs{maxValidity: 100, intentGas: 5000000, withdrawGas: 4000000}
	taken := func(drwa.LeaseOperationCall) (*vmcommon.VMOutput, error) { return nil, nil }
	require.NoError(t, node.owner.SetLeaseOperation(drwa.AdmissionWithdrawalFunctionName, taken))
	require.Error(t, node.pcf.installDRWARegistrationIngress(node.owner), "the name is taken")

	// The activation ingress on owners without a convergence host: refused
	// with the activation ingress's own error.
	bare := qualSP238IngressNode(t, true)
	bare.pcf.drwaRegistrationIngressInputs = &drwaRegistrationIngressInputs{maxValidity: 100, intentGas: 5000000}
	require.NoError(t, bare.pcf.installDRWARegistrationIngress(bare.owner))
	require.NotNil(t, bare.pcf.DRWARegistrationIngress())
	require.ErrorIs(t, bare.pcf.installDRWAActivationIngress(bare.owner, &drwaMetaFinalityImport{}), drwa.ErrActivationIngress)

}

// The activation installer's two remaining refusals (same coverage list),
// staged on the node of Lane H's installer test (its build, copied): the
// phase drivers' installation fails, and the readiness origin of the
// activation entry cannot be constructed. Each stops the installation with
// its error and registers no activation entry.
func TestQualSP238ActivationInstallerStopsWhenAPartItBuildsFails(t *testing.T) {
	build := func() (*qualSP225Node, *drwaMetaFinalityImport) {
		node := qualSP238IngressNode(t, true)
		node.pcf.drwaActivationInputs = &drwaActivationInputs{gas: 4000000, total: 4, ordinary: 2, protected: 2}
		node.pcf.drwaRegistrationIngressInputs = &drwaRegistrationIngressInputs{maxValidity: 100}
		require.NoError(t, node.pcf.installDRWARegistrationIngress(node.owner))
		owners := qualSP238Owners(t, node)
		limits := &node.pcf.drwaInitialProgrammeStartup.Limits
		limits.FieldBytes, limits.RoleBytes, limits.Members = 2048, 64, 8
		require.NoError(t, node.pcf.installDRWABootstrapReadinessOrigin(node.user, owners.DRWAConvergenceHost()))
		return node, owners
	}

	// The control: the same node installs.
	node, owners := build()
	require.NoError(t, node.pcf.installDRWAActivationIngress(node.owner, owners))

	// The phase drivers' installation fails: the node's budget limits are
	// not the ones its genesis committed.
	node, owners = build()
	node.pcf.drwaInitialProgrammeStartup.Limits.Records++
	err := node.pcf.installDRWAActivationIngress(node.owner, owners)
	require.ErrorContains(t, err, "DRWA committed budget limits refused", "the phase drivers are not installed on other limits than the genesis's")
	require.Nil(t, owners.DRWAPhaseAcknowledgements())

	// No phase drivers (a node without a funding owner installs none), and
	// limits under which the activation entry's readiness origin cannot be
	// constructed.
	node, owners = build()
	owners.funding = nil
	node.pcf.drwaInitialProgrammeStartup.Limits.FieldBytes = 0
	err = node.pcf.installDRWAActivationIngress(node.owner, owners)
	require.ErrorContains(t, err, "invalid DRWA bootstrap readiness", "the readiness origin is refused")
}
