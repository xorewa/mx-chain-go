package state_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	factoryErrors "github.com/multiversx/mx-chain-go/errors"
	stateComp "github.com/multiversx/mx-chain-go/factory/state"
	"github.com/multiversx/mx-chain-go/state"
	componentsMock "github.com/multiversx/mx-chain-go/testscommon/components"
)

// The existing factory composes the native decoder, not the resource
// selections. Values in r38SP220ChildConfig are inert component fixtures.
func TestQualR38SP220FactoryUnselectedCheckpointLimits(t *testing.T) {
	for _, tc := range []struct {
		name     string
		unselect func(*state.ProtectedChildCheckpoints)
	}{
		{"locator-count", func(c *state.ProtectedChildCheckpoints) { c.MaxLocators = 0 }},
		{"checkpoint-count", func(c *state.ProtectedChildCheckpoints) { c.MaxCheckpoints = 0 }},
		{"verification-bytes", func(c *state.ProtectedChildCheckpoints) { c.MaxBytes = 0 }},
		{"all-unselected", func(c *state.ProtectedChildCheckpoints) {
			c.MaxLocators, c.MaxCheckpoints, c.MaxBytes = 0, 0, 0
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			decode, checkpoints, _, _ := r38SP220ChildConfig()
			tc.unselect(checkpoints)
			args := componentsMock.GetStateFactoryArgs(componentsMock.GetCoreComponents(), componentsMock.GetStatusCoreComponents())
			args.ProtectedChildRoot, args.ProtectedCheckpoints = decode, checkpoints
			factory, err := stateComp.NewStateComponentsFactory(args)
			require.NoError(t, err)

			// No managed components can be published with an absent resource
			// selection. The wrapper identifies the failed factory creation.
			managed, err := stateComp.NewManagedStateComponents(factory)
			require.NoError(t, err)
			err = managed.Create()
			require.ErrorIs(t, err, factoryErrors.ErrStateComponentsFactoryCreate)
			require.ErrorContains(t, err, factoryErrors.ErrAccountsAdapterCreation.Error())
			require.Nil(t, managed.AccountsAdapter())
			require.Nil(t, managed.AccountsAdapterProposal())
			require.Nil(t, managed.AccountsAdapterAPI())
			require.Nil(t, managed.PeerAccounts())
			require.NoError(t, managed.Close())
		})
	}
}
