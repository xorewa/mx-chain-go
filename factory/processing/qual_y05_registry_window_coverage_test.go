package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// The installed factory supplies the selected header and native pin. Losing
// this node's registry-origin reader after construction is a local wiring
// failure; it cannot select an empty root or advance the retained window.
func TestY05RegistryWindowMissingOriginReaderRefusesWithoutWrite(t *testing.T) {
	o := newQualT4Owner(t)
	o.source.registryOrigins = nil

	through, origins, err := o.source.registryWindowSnapshot(o.frontier, o.frontierHash)
	require.Zero(t, through)
	require.Nil(t, origins)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	o.unchanged()
}
