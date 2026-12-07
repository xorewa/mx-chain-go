package d16qualification

import (
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/stretchr/testify/require"
)

func TestQualD16OrdinaryRoleReadback(t *testing.T) {
	// Ordinary operator/report directories are not numbered node roles.
	for _, name := range []string{"reports", "observer", "observer-east"} {
		require.False(t, validRole(name), name)
	}
	for _, name := range []string{"observer0", "validator123"} {
		require.True(t, validRole(name), name)
	}

	// The initial configuration can still be absent or unsupplied while
	// the operator prepares the diagnostic report.
	for _, startup := range []*config.DRWAInitialProgrammeStartup{
		nil,
		{},
		{SelectedConfiguration: &config.DRWAStartupConfiguration{}},
	} {
		binding, available := NativeBinding(startup, "observer0")
		require.False(t, available)
		require.Empty(t, binding)
	}
	require.Equal(t, "observer0", fixtureBinding(t, "observer0").Role)
}

func TestQualD16OrdinaryDigestDisplayAvailability(t *testing.T) {
	require.False(t, isHex("", 2)) // digest has not been reported
	require.True(t, isHex("01ab", 2))
	require.False(t, isHex("01AB", 2)) // noncanonical editorial spelling
}
