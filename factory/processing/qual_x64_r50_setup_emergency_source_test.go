package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
)

func TestQualX64R50SetupInstallerRefusesDetachedEmergencySource(t *testing.T) {
	node := qualSP238IngressNode(t, true)
	pcf := node.pcf
	pcf.drwaRegistrationIngressInputs = &drwaRegistrationIngressInputs{maxValidity: 100}
	require.NoError(t, pcf.installDRWARegistrationIngress(node.owner))
	owners := qualSP238Owners(t, node)
	limits := &pcf.drwaInitialProgrammeStartup.Limits
	limits.FieldBytes, limits.RoleBytes, limits.Members = 2048, 64, 8
	qualSP238BindBootstrapReadiness(t, node, owners)
	require.NoError(t, pcf.installDRWAActivationIngress(node.owner, owners))

	root, err := node.user.RootHash()
	require.NoError(t, err)
	journal := node.user.JournalLen()
	pcf.drwaEmergencySources = &x64R50MissingEmergencyHead{}
	require.ErrorIs(t, pcf.installDRWASetupOperations(node.owner, owners), drwa.ErrEmergencyHead,
		"a source without an exact constructed head cannot publish setup operations")
	require.Nil(t, pcf.drwaSetupOrigin)
	require.Nil(t, pcf.drwaSetupOperations)
	require.Nil(t, pcf.drwaSetupDrivers)
	after, err := node.user.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, node.user.JournalLen())
}
