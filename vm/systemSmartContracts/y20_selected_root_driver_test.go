package systemSmartContracts

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type y20SelectedRootDriver struct {
	*y20OrdinaryAllNamesDriver
	transition []byte
	lookups    int
}

func (d *y20SelectedRootDriver) DRWASelectedTransitionDriver(_ state.AccountsAdapter, function string, transition []byte) (bool, bool, error) {
	if function != "DRWAStartGasFundedRoot" {
		return false, false, nil
	}
	d.lookups++
	return true, bytes.Equal(transition, d.transition), nil
}

func TestY20SelectedRootTransitionAdmitsOnlyItsNativeDriver(t *testing.T) {
	transition := bytes.Repeat([]byte{0x42}, 32)
	owner := &y20SelectedRootDriver{y20OrdinaryAllNamesDriver: &y20OrdinaryAllNamesDriver{
		publicClassifier: &publicClassifier{}}, transition: transition}
	args := createDefaultEeiArgs()
	args.DRWAClassifier = owner
	host, err := NewVMContext(args)
	require.NoError(t, err)
	input := &vmcommon.ContractCallInput{RecipientAddr: core.ESDTSCAddress, Function: "DRWAStartGasFundedRoot",
		VMInput: vmcommon.VMInput{Arguments: [][]byte{transition}}}
	_, taken, err := host.driveDRWARegistration(input)
	require.NoError(t, err)
	require.True(t, taken)
	require.Equal(t, 1, owner.lookups)
	require.Equal(t, 1, owner.driven)
	require.Zero(t, owner.publicClassifier.calls, "a root transition has no token to classify")

	input.Arguments = [][]byte{[]byte("ORD-abcdef")}
	_, taken, err = host.driveDRWARegistration(input)
	require.NoError(t, err)
	require.False(t, taken, "an ordinary token retains the upstream unknown-method path")
	require.Equal(t, 2, owner.lookups)
	require.Equal(t, 1, owner.driven)
	require.Zero(t, owner.publicClassifier.calls)
}
