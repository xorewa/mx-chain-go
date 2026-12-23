package processing

import (
	"os"
	"testing"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// A valid configured identity file does not supply the node's separate
// persisted identity unit. The first open must retain the missing unit's
// local filesystem cause rather than manufacture a public input refusal.
func TestQualY17R59MissingPersistedIdentityUnitCause(t *testing.T) {
	factory, _ := qualD18StartupFactory(t)
	identity, err := factory.readConfiguredDRWAIdentity()
	require.NoError(t, err)
	require.NotNil(t, identity)
	unit, err := factory.openConfiguredDRWAIdentity()
	require.Nil(t, unit)
	require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
	require.ErrorIs(t, err, os.ErrNotExist)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
}
