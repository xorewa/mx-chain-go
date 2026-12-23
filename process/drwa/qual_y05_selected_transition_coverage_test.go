package drwa

import (
	"bytes"
	"errors"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/vm"
)

func TestY05SelectedRootTransitionKeepsOrdinaryTokenPath(t *testing.T) {
	j := sp238JoinedOf(t, &sp238Joined{byDrivers: true})
	r := j.e.r.w.candidate
	selectedID := bytes.Repeat([]byte{0x5a}, common.HashSize)
	lookups := 0
	classification := &MetaClassification{}
	operation := func(*vmcommon.ContractCallInput, uint64) (*vmcommon.VMOutput, uint64, error) {
		return nil, 0, nil
	}
	require.NoError(t, classification.SetSelectedTransitionDriverOperation(RootGasStartFunctionName, operation,
		func(id []byte) (bool, error) {
			lookups++
			match := bytes.Equal(id, selectedID)
			id[0] ^= 0xff // the admission lookup cannot mutate the caller's operand
			return match, nil
		}))
	r.extensions = classification.extensions
	accounts := r.writer.state.accounts
	for _, operand := range [][]byte{[]byte("ORD-abcdef"), []byte("short"), bytes.Repeat([]byte{0x33}, common.HashSize)} {
		installed, selected, err := r.DRWASelectedTransitionDriver(accounts, RootGasStartFunctionName, operand)
		require.NoError(t, err)
		require.True(t, installed)
		require.False(t, selected)
	}
	require.Equal(t, 1, lookups, "only a digest-shaped non-token can reach the lookup")
	original := bytes.Clone(selectedID)
	installed, selected, err := r.DRWASelectedTransitionDriver(accounts, RootGasStartFunctionName, selectedID)
	require.NoError(t, err)
	require.True(t, installed)
	require.True(t, selected)
	require.Equal(t, original, selectedID)
	require.Equal(t, 2, lookups)

	installed, selected, err = r.DRWASelectedTransitionDriver(accounts, "DRWAUninstalledRoot", selectedID)
	require.NoError(t, err)
	require.False(t, installed)
	require.False(t, selected)
	installed, selected, err = r.DRWASelectedTransitionDriver(nil, RootGasStartFunctionName, selectedID)
	require.ErrorIs(t, err, errInvalidMetaContext)
	require.False(t, installed)
	require.False(t, selected)

	cause := errors.New("selected root source unavailable")
	r.extensions.selectedDrivers[RootGasStartFunctionName] = func([]byte) (bool, error) {
		return false, vm.DRWALocalRecordFault("root source", cause)
	}
	installed, selected, err = r.DRWASelectedTransitionDriver(accounts, RootGasStartFunctionName, selectedID)
	require.True(t, installed)
	require.False(t, selected)
	require.ErrorIs(t, err, cause)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
}
