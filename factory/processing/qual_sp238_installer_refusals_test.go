package processing

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/drwa"
)

// SP2-38: the factory's two installers stop at the first owner the
// classification owner refuses, and leave the node as the earlier steps made
// it: the registration owners when the effects owner is already installed,
// and the ingress when one is already installed.
func TestQualSP238InstallersStopAtARefusedOwner(t *testing.T) {
	enabled := qualSP225MetaNode(t, true, qualSP225GenesisStore(t, qualSP225Regulated))
	owners := qualSP238Owners(t, enabled)
	// The funding owner is taken; the effects owner was installed before.
	require.NoError(t, enabled.owner.SetRegistrationEffects(owners.DRWARegistrationEffects()))
	require.ErrorIs(t, installDRWARegistrationOwners(enabled.owner, owners), drwa.ErrInvalidRegistryRegistration)
	// The drivers were not reached: they can still be installed once.
	require.NoError(t, enabled.owner.SetRegistrationDrivers(owners.registrationDrivers))

	// The accumulator installed before: the installer stops there, after the
	// funding and effects owners.
	second := qualSP225MetaNode(t, true, qualSP225GenesisStore(t, qualSP225Regulated))
	secondOwners := qualSP238Owners(t, second)
	require.NoError(t, second.owner.SetRegistrationOpenEffects(secondOwners.DRWAOpenEffects()))
	require.ErrorIs(t, installDRWARegistrationOwners(second.owner, secondOwners), drwa.ErrInvalidRegistryRegistration)
	require.NoError(t, second.owner.SetRegistrationDrivers(secondOwners.registrationDrivers))

	// An ingress installed twice: the second installation is refused and
	// registers no operation.
	node := qualSP238IngressNode(t, true)
	node.pcf.drwaRegistrationIngressInputs = &drwaRegistrationIngressInputs{maxValidity: 100, intentGas: 5000000, withdrawGas: 4000000, cancelGas: 3000000}
	require.NoError(t, node.pcf.installDRWARegistrationIngress(node.owner))
	first := node.pcf.DRWARegistrationIngress()
	require.NotNil(t, first)
	require.ErrorIs(t, node.pcf.installDRWARegistrationIngress(node.owner), drwa.ErrInvalidRegistryRegistration)
	require.Same(t, first, node.pcf.DRWARegistrationIngress(), "the node keeps its one ingress")
	// No classification owner: nothing is installed and nothing is refused.
	other := qualSP238IngressNode(t, true)
	other.pcf.drwaRegistrationIngressInputs = &drwaRegistrationIngressInputs{maxValidity: 100, intentGas: 5000000}
	require.NoError(t, other.pcf.installDRWARegistrationIngress(nil))
	require.Nil(t, other.pcf.DRWARegistrationIngress())
}
