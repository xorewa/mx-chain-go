package state_test

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	stateComp "github.com/multiversx/mx-chain-go/factory/state"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	componentsMock "github.com/multiversx/mx-chain-go/testscommon/components"
	"github.com/stretchr/testify/require"
)

// The same factory supplies the processing and proposal adapters to both
// processor constructors. Proposal readback is from a committed root, not
// from the currently staged execution journal.
func TestQualR24SP221FactoryProposalOwnerIsolation(t *testing.T) {
	args := componentsMock.GetStateFactoryArgs(componentsMock.GetCoreComponents(), componentsMock.GetStatusCoreComponents())
	storage := dataRetriever.NewChainStorer()
	storage.AddStorer(dataRetriever.UserAccountsUnit, testscommon.CreateMemUnit())
	storage.AddStorer(dataRetriever.PeerAccountsUnit, testscommon.CreateMemUnit())
	args.StorageService = storage
	factory, err := stateComp.NewStateComponentsFactory(args)
	require.NoError(t, err)
	managed, err := stateComp.NewManagedStateComponents(factory)
	require.NoError(t, err)
	require.NoError(t, managed.Create())
	t.Cleanup(func() { require.NoError(t, managed.Close()) })
	execution, proposal, peer := managed.AccountsAdapter(), managed.AccountsAdapterProposal(), managed.PeerAccounts()
	require.NotSame(t, execution, proposal)
	require.NotSame(t, execution, peer)
	require.NotSame(t, proposal, peer)

	address := bytes.Repeat([]byte{0x24}, 32)
	key := []byte("ordinary fixture")
	put := func(increment int64, data string) {
		t.Helper()
		a, err := execution.LoadAccount(address)
		require.NoError(t, err)
		u := a.(state.UserAccountHandler)
		require.NoError(t, u.AddToBalance(big.NewInt(increment)))
		require.NoError(t, u.SaveKeyValue(key, []byte(data)))
		require.NoError(t, execution.SaveAccount(a))
	}
	read := func(store state.AccountsAdapter, expected int64, value string) {
		t.Helper()
		a, err := store.GetExistingAccount(address)
		require.NoError(t, err)
		u := a.(state.UserAccountHandler)
		require.Equal(t, big.NewInt(expected), u.GetBalance())
		actual, _, err := u.RetrieveValue(key)
		require.NoError(t, err)
		require.Equal(t, []byte(value), actual)
	}
	put(10, "committed")
	firstRoot, err := execution.Commit()
	require.NoError(t, err)
	peerRoot, err := peer.RootHash()
	require.NoError(t, err)
	require.NoError(t, proposal.RecreateTrie(holders.NewDefaultRootHashesHolder(firstRoot)))
	read(proposal, 10, "committed")

	put(7, "candidate")
	journal := execution.JournalLen()
	require.Positive(t, journal)
	read(execution, 17, "candidate")
	require.NoError(t, proposal.RecreateTrieIfNeeded(holders.NewDefaultRootHashesHolder(firstRoot)))
	read(proposal, 10, "committed")
	require.Zero(t, proposal.JournalLen())
	require.Equal(t, journal, execution.JournalLen())

	require.NoError(t, execution.RevertToSnapshot(0))
	read(execution, 10, "committed")
	read(proposal, 10, "committed")
	require.Zero(t, execution.JournalLen())

	put(7, "candidate")
	secondRoot, err := execution.Commit()
	require.NoError(t, err)
	require.NotEqual(t, firstRoot, secondRoot)
	read(proposal, 10, "committed")
	require.NoError(t, proposal.RecreateTrieIfNeeded(holders.NewDefaultRootHashesHolder(secondRoot)))
	read(proposal, 17, "candidate")
	read(execution, 17, "candidate")
	for _, adapter := range []state.AccountsAdapter{execution, proposal} {
		root, err := adapter.RootHash()
		require.NoError(t, err)
		require.Equal(t, secondRoot, root)
		require.Zero(t, adapter.JournalLen())
	}
	root, err := peer.RootHash()
	require.NoError(t, err)
	require.Equal(t, peerRoot, root)
	require.Zero(t, peer.JournalLen())
}
