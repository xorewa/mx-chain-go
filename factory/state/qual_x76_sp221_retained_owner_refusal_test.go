package state_test

import (
	"bytes"
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	stateComp "github.com/multiversx/mx-chain-go/factory/state"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/stretchr/testify/require"
)

// The installed native inventory consumes the retained owner at every read.
// A local trie recreation and equal roots cannot replace that owner after its
// source is withdrawn. The checkpoint is a labelled ordinary fixture, not an
// authenticated Round 46 root or an admission/recovery receipt.
func TestQualX76SP221InstalledRetentionWithdrawalRefusesLocalRecovery(t *testing.T) {
	rootDir := t.TempDir()
	args := r38SP220StartupArgs(t, integrationtests.CreateStorer(filepath.Join(rootDir, "users")),
		integrationtests.CreateStorer(filepath.Join(rootDir, "peers")))
	startup := r38SP220StartupFixture()
	startup.NativeInventory = true
	var available atomic.Bool
	available.Store(true)
	missing := errors.New("local retained owner unavailable")
	var checkpoint common.RootHashHolder
	startup.OpenCheckpoints = func(_ dataRetriever.StorageService, main common.Trie) (*state.ProtectedChildCheckpoints, error) {
		root, err := main.RootHash()
		require.NoError(t, err)
		checkpoint = holders.NewRootHashHolder(bytes.Clone(root), core.OptionalUint32{Value: 1, HasValue: true})
		return &state.ProtectedChildCheckpoints{
			Retained: func() ([]common.RootHashHolder, error) {
				if !available.Load() {
					return nil, missing
				}
				return []common.RootHashHolder{checkpoint}, nil
			},
			MaxLocators: startup.MaxLocators, MaxCheckpoints: startup.MaxCheckpoints, MaxBytes: startup.MaxBytes,
		}, nil
	}
	args.ProtectedChildStartup = &startup
	factory, err := stateComp.NewStateComponentsFactory(args)
	require.NoError(t, err)
	managed, err := stateComp.NewManagedStateComponents(factory)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, managed.Close()) })
	require.NoError(t, managed.Create())
	stores := []state.AccountsAdapter{managed.AccountsAdapter(), managed.AccountsAdapterProposal()}
	for _, store := range stores {
		resolver := store.(*state.AccountsDB).ProtectedChildResolver()
		require.NotNil(t, resolver)
		root, e := store.RootHash()
		require.NoError(t, e)
		require.Equal(t, checkpoint.GetRootHash(), root)
		refs, e := resolver(checkpoint)
		require.NoError(t, e)
		require.Empty(t, refs)
	}

	available.Store(false)
	for _, store := range stores {
		root := bytes.Clone(checkpoint.GetRootHash())
		require.NoError(t, store.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
		actual, e := store.RootHash()
		require.NoError(t, e)
		require.Equal(t, root, actual)
		require.Zero(t, store.JournalLen())
		refs, e := store.(*state.AccountsDB).ProtectedChildResolver()(checkpoint)
		require.Error(t, e, "equal local root cannot replace the missing retained owner")
		require.Nil(t, refs)
	}
}
