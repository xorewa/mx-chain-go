package transaction

import (
	"testing"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// No native source is installed, and no transaction or authorization is
// provided. This checks only interface availability (SP2-22/23, SP2-43/44).
func TestQualFresh19OriginalSourceUnavailable(t *testing.T) {
	p := &txProcessor{}
	auth, err := p.authenticateDRWANativeOriginal(nil, nil, process.MoveBalance, false)
	require.Nil(t, auth)
	require.ErrorIs(t, err, ErrLeaseOriginalSourceIncomplete)
	code, err := p.processDRWAHolderDecisionOriginal(nil, nil, process.MoveBalance, false, nil, nil)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	code, err = p.processDRWAOriginal(nil, nil, process.MoveBalance, false, nil, nil, nil)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
}
