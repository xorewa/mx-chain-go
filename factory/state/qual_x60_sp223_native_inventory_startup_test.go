package state_test

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	factoryErrors "github.com/multiversx/mx-chain-go/errors"
	stateComp "github.com/multiversx/mx-chain-go/factory/state"
	"github.com/multiversx/mx-chain-go/state"
	epochMock "github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	factoryMock "github.com/multiversx/mx-chain-go/testscommon/factory"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/stretchr/testify/require"
)

func TestQualX60SP223NativeInventoryStartupOnPhysicalTrie(t *testing.T) {
	dir := t.TempDir()
	args := r38SP220StartupArgs(t, integrationtests.CreateStorer(filepath.Join(dir, "users")),
		integrationtests.CreateStorer(filepath.Join(dir, "peers")))
	input := r38SP220StartupFixture() // inert component operands, not R2 selections
	input.NativeInventory = true
	epoch := core.OptionalUint32{Value: 1, HasValue: true}
	ignored := errors.New("fixture locator must be replaced by native inventory")
	input.OpenCheckpoints = func(_ dataRetriever.StorageService, main common.Trie) (*state.ProtectedChildCheckpoints, error) {
		root, err := main.RootHash()
		require.NoError(t, err)
		return &state.ProtectedChildCheckpoints{
			Locate: func(common.RootHashHolder) ([]state.ProtectedChildLocator, error) { return nil, ignored },
			Retained: func() ([]common.RootHashHolder, error) {
				return []common.RootHashHolder{holders.NewRootHashHolder(root, epoch)}, nil
			},
			MaxLocators: input.MaxLocators, MaxCheckpoints: input.MaxCheckpoints, MaxBytes: input.MaxBytes,
		}, nil
	}
	args.ProtectedChildStartup = &input
	factory, err := stateComp.NewStateComponentsFactory(args)
	require.NoError(t, err)
	managed, err := stateComp.NewManagedStateComponents(factory)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, managed.Close()) })
	require.NoError(t, managed.Create())
	for _, adapter := range []state.AccountsAdapter{managed.AccountsAdapter(), managed.AccountsAdapterProposal()} {
		resolver := adapter.(*state.AccountsDB).ProtectedChildResolver()
		require.NotNil(t, resolver)
		root, err := adapter.RootHash()
		require.NoError(t, err)
		refs, err := resolver(holders.NewRootHashHolder(root, epoch))
		require.NoError(t, err, "the native inventory replaces the inert supplied locator")
		require.Empty(t, refs)
		refs, err = resolver(holders.NewDefaultRootHashesHolder(root))
		require.Error(t, err, "the same root with an unauthenticated epoch refuses")
		require.Nil(t, refs)
	}
}

func TestQualX60SP223NativeInventoryConstructorRefusalPreservesCommittedState(t *testing.T) {
	args, unchanged := r38SP220CommittedRefusalFixture(t)
	input := r38SP220StartupFixture()
	input.NativeInventory = true
	opened := false
	input.OpenCheckpoints = func(_ dataRetriever.StorageService, _ common.Trie) (*state.ProtectedChildCheckpoints, error) {
		opened = true
		return r38SP220CheckpointFixture(input), nil
	}
	args.ProtectedChildStartup = &input
	coreStub := factoryMock.NewCoreComponentsHolderStubFromRealComponent(args.Core)
	handler := epochMock.NewEnableEpochsHandlerStub()
	handler.IsFlagDefinedCalled = func(core.EnableEpochFlag) bool { return !opened }
	coreStub.EnableEpochsHandlerCalled = func() common.EnableEpochsHandler { return handler }
	args.Core = coreStub
	factory, err := stateComp.NewStateComponentsFactory(args)
	require.NoError(t, err)
	managed, err := stateComp.NewManagedStateComponents(factory)
	require.NoError(t, err)
	err = managed.Create()
	require.True(t, opened, "the failure must occur after opening the native checkpoint owner")
	require.ErrorContains(t, err, factoryErrors.ErrAccountsAdapterCreation.Error())
	require.ErrorContains(t, err, core.ErrInvalidEnableEpochsHandler.Error())
	require.Nil(t, managed.AccountsAdapter())
	require.Nil(t, managed.AccountsAdapterProposal())
	require.NoError(t, managed.Close())
	unchanged(t)
}
