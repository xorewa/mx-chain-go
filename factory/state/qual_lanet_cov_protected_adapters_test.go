package state_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	stateComp "github.com/multiversx/mx-chain-go/factory/state"
	"github.com/multiversx/mx-chain-go/state"
	componentsMock "github.com/multiversx/mx-chain-go/testscommon/components"
)

// Lane T coverage (Contract §6): stateComponentsFactory.createAccountsAdapters'
// protected-child branch, factory/state/stateComponents.go L267–273, on
// 11a2f259ab.
//
// Expected behaviour, fixed first from the code and state.ArgsAccountsDB's
// contract (accountsDB.go L127–128: "Factory assembly binds the existing native
// decoder"): when the factory is configured with a protected child root and
// checkpoints, the factory itself supplies the native trie-node decoder, so the
// caller's checkpoints need none; the processing and proposal accounts stores
// are both created with a protected-child resolver; and the caller's own
// checkpoints are copied, not mutated (their ReadNode stays the caller's).
// Without the configuration neither store has a resolver.
func TestQualLanetCovStateFactoryBindsTheNativeDecoderForProtectedChildren(t *testing.T) {
	create := func(t *testing.T, checkpoints *state.ProtectedChildCheckpoints) factoryStateHolder {
		t.Helper()
		args := componentsMock.GetStateFactoryArgs(componentsMock.GetCoreComponents(), componentsMock.GetStatusCoreComponents())
		if checkpoints != nil {
			args.ProtectedChildRoot = func(_, _, value []byte) ([]byte, error) { return value, nil }
			args.ProtectedCheckpoints = checkpoints
		}
		scf, err := stateComp.NewStateComponentsFactory(args)
		require.NoError(t, err)
		managed, err := stateComp.NewManagedStateComponents(scf)
		require.NoError(t, err)
		require.NoError(t, managed.Create())
		t.Cleanup(func() { _ = managed.Close() })
		return managed
	}
	resolver := func(t *testing.T, adapter state.AccountsAdapter) state.ProtectedChildResolver {
		t.Helper()
		db, ok := adapter.(*state.AccountsDB)
		require.True(t, ok, "the processing and proposal stores are physical AccountsDB")
		return db.ProtectedChildResolver()
	}

	t.Run("configured: both stores resolve protected children with the factory's decoder", func(t *testing.T) {
		checkpoints := &state.ProtectedChildCheckpoints{
			Locate:      func(common.RootHashHolder) ([]state.ProtectedChildLocator, error) { return nil, nil },
			Retained:    func() ([]common.RootHashHolder, error) { return nil, nil },
			MaxLocators: 1, MaxCheckpoints: 1, MaxBytes: 1 << 20,
			// No ReadNode: an AccountsDB refuses checkpoints without one, so the
			// stores exist only if the factory bound its own decoder.
		}
		managed := create(t, checkpoints)
		require.NotNil(t, resolver(t, managed.AccountsAdapter()))
		require.NotNil(t, resolver(t, managed.AccountsAdapterProposal()))
		require.Nil(t, checkpoints.ReadNode, "the caller's checkpoints are copied, not mutated")
	})
	t.Run("not configured: no store has a resolver", func(t *testing.T) {
		managed := create(t, nil)
		require.Nil(t, resolver(t, managed.AccountsAdapter()))
		require.Nil(t, resolver(t, managed.AccountsAdapterProposal()))
	})
}

type factoryStateHolder interface {
	AccountsAdapter() state.AccountsAdapter
	AccountsAdapterProposal() state.AccountsAdapter
}
