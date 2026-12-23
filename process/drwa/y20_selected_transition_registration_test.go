package drwa

import (
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func TestY20SelectedTransitionAdmissionIsRootOnly(t *testing.T) {
	classification := &MetaClassification{}
	operation := func(*vmcommon.ContractCallInput, uint64) (*vmcommon.VMOutput, uint64, error) {
		return nil, 0, nil
	}
	selected := func([]byte) (bool, error) { return true, nil }
	require.ErrorIs(t, classification.SetSelectedTransitionDriverOperation("DRWAForeign", operation, selected),
		ErrInvalidRegistryRegistration)
	require.False(t, classification.current != nil && classification.current.IsDRWARegistrationDriver("DRWAForeign"))
}
