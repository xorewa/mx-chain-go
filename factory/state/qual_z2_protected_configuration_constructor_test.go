package state_test

import (
	"testing"

	"github.com/multiversx/mx-chain-go/errors"
	stateComp "github.com/multiversx/mx-chain-go/factory/state"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// Component construction with an incomplete dependency must fail before
// any state component or storage operation is created.
func TestQualZ2StateFactoryRejectsIncompleteConfiguration(t *testing.T) {
	args := stateComp.StateComponentsFactoryArgs{
		ProtectedCheckpoints: &state.ProtectedChildCheckpoints{},
	}
	factory, err := stateComp.NewStateComponentsFactory(args)
	require.ErrorIs(t, err, errors.ErrAccountsAdapterCreation)
	require.Nil(t, factory)
}
