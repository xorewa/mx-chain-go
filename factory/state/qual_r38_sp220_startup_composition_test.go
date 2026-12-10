package state_test

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	factoryErrors "github.com/multiversx/mx-chain-go/errors"
	stateComp "github.com/multiversx/mx-chain-go/factory/state"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	componentsMock "github.com/multiversx/mx-chain-go/testscommon/components"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/stretchr/testify/require"
)

func r38SP220StartupArgs(t *testing.T, users, peers storage.Storer) stateComp.StateComponentsFactoryArgs {
	t.Helper()
	require.NotNil(t, users)
	require.NotNil(t, peers)
	args := componentsMock.GetStateFactoryArgs(componentsMock.GetCoreComponents(), componentsMock.GetStatusCoreComponents())
	args.StorageService = &storageMock.ChainStorerStub{GetStorerCalled: func(unit dataRetriever.UnitType) (storage.Storer, error) {
		switch unit {
		case dataRetriever.UserAccountsUnit:
			return users, nil
		case dataRetriever.PeerAccountsUnit:
			return peers, nil
		default:
			return nil, fmt.Errorf("unexpected fixture unit %d", unit)
		}
	}}
	args.Config.StateTriesConfig.SnapshotsEnabled = false
	args.Config.StateTriesConfig.AccountsStatePruningEnabled = false
	args.Config.StateTriesConfig.PeerStatePruningEnabled = false
	args.ChainHandler = &testscommon.ChainHandlerStub{}
	return args
}

// Inert component operands, not owner-selected R2 limits. The native SP2-49
// decoder is real; the SP2-22/49 checkpoint supplier is a labelled test double.
func r38SP220StartupFixture() stateComp.ProtectedChildStartup {
	return stateComp.ProtectedChildStartup{
		RecordBytes: 4096, AmountBytes: 32,
		MaxLocators: 3, MaxCheckpoints: 2, MaxBytes: 2048,
	}
}

var errR38SP220FixtureUnavailable = errors.New("synthetic component supplier has no authenticated checkpoint")

func r38SP220CheckpointFixture(s stateComp.ProtectedChildStartup) *state.ProtectedChildCheckpoints {
	return &state.ProtectedChildCheckpoints{
		Locate: func(common.RootHashHolder) ([]state.ProtectedChildLocator, error) {
			return nil, errR38SP220FixtureUnavailable
		},
		Retained:    func() ([]common.RootHashHolder, error) { return nil, errR38SP220FixtureUnavailable },
		MaxLocators: s.MaxLocators, MaxCheckpoints: s.MaxCheckpoints, MaxBytes: s.MaxBytes,
	}
}

func TestQualR38SP220CheckpointStartupAndRecoveryOrder(t *testing.T) {
	dir := t.TempDir()
	addr := bytes.Repeat([]byte{0x46}, 32)
	var priorRoot, priorValue []byte
	opens := 0
	for _, mode := range []string{"fresh", "retained-store-recovery"} {
		t.Run(mode, func(t *testing.T) {
			// The first cycle closes both native stores before the second
			// opens the same paths. This is a cold local recovery fixture.
			args := r38SP220StartupArgs(t,
				integrationtests.CreateStorer(filepath.Join(dir, "users")),
				integrationtests.CreateStorer(filepath.Join(dir, "peers")))
			input := r38SP220StartupFixture()
			var published func() bool
			input.OpenCheckpoints = func(service dataRetriever.StorageService, main common.Trie) (*state.ProtectedChildCheckpoints, error) {
				opens++
				require.Same(t, args.StorageService, service)
				require.NotNil(t, main.GetStorageManager())
				require.NotNil(t, published)
				require.False(t, published(), "neither native adapter is published when the owner opens")
				if mode == "retained-store-recovery" {
					require.NotEmpty(t, priorRoot)
					view, err := main.Recreate(holders.NewDefaultRootHashesHolder(priorRoot))
					require.NoError(t, err)
					actual, _, err := view.Get(addr)
					require.NoError(t, err)
					require.Equal(t, priorValue, bytes.Clone(actual), "the retained backing store is readable when the owner opens")
				} else {
					root, err := main.RootHash()
					require.NoError(t, err)
					require.Equal(t, common.EmptyTrieHash, root)
				}
				return r38SP220CheckpointFixture(input), nil
			}
			local := args
			local.ProtectedChildStartup = &input
			factory, err := stateComp.NewStateComponentsFactory(local)
			require.NoError(t, err)
			managed, err := stateComp.NewManagedStateComponents(factory)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, managed.Close()) })
			published = func() bool { return managed.AccountsAdapter() != nil || managed.AccountsAdapterProposal() != nil }
			require.Equal(t, map[string]int{"fresh": 0, "retained-store-recovery": 1}[mode], opens, "no owner opens in constructor")
			require.NoError(t, managed.Create())
			require.True(t, published())
			require.Equal(t, map[string]int{"fresh": 1, "retained-store-recovery": 2}[mode], opens)
			for _, adapter := range []state.AccountsAdapter{managed.AccountsAdapter(), managed.AccountsAdapterProposal()} {
				resolve := adapter.(*state.AccountsDB).ProtectedChildResolver()
				require.NotNil(t, resolve)
				before, err := adapter.RootHash()
				require.NoError(t, err)
				require.Zero(t, adapter.JournalLen())
				refs, err := resolve(holders.NewDefaultRootHashesHolder(before))
				require.ErrorIs(t, err, errR38SP220FixtureUnavailable)
				require.Nil(t, refs)
				after, err := adapter.RootHash()
				require.NoError(t, err)
				require.Equal(t, before, after)
				require.Zero(t, adapter.JournalLen())
			}
			writer := managed.AccountsAdapter()
			if mode == "fresh" {
				account, err := writer.LoadAccount(addr)
				require.NoError(t, err)
				u := account.(state.UserAccountHandler)
				require.NoError(t, u.AddToBalance(big.NewInt(12)))
				require.NoError(t, writer.SaveAccount(u))
				priorRoot, err = writer.Commit()
				require.NoError(t, err)
				priorRoot = bytes.Clone(priorRoot)
				tr, err := writer.GetTrie(priorRoot)
				require.NoError(t, err)
				priorValue, _, err = tr.Get(addr)
				require.NoError(t, err)
				require.NotEmpty(t, priorValue)
				priorValue = bytes.Clone(priorValue)
			} else {
				for _, adapter := range []state.AccountsAdapter{managed.AccountsAdapter(), managed.AccountsAdapterProposal()} {
					require.NoError(t, adapter.RecreateTrie(holders.NewDefaultRootHashesHolder(priorRoot)))
					root, err := adapter.RootHash()
					require.NoError(t, err)
					require.Equal(t, priorRoot, root)
					account, err := adapter.GetExistingAccount(addr)
					require.NoError(t, err)
					require.Equal(t, big.NewInt(12), account.(state.UserAccountHandler).GetBalance())
				}
			}
		})
	}
}

// Each refusal has its own native LevelDB fixture. The post-refusal oracle
// reopens both stores, avoiding every pre-refusal trie and storage-unit cache.
func r38SP220CommittedRefusalFixture(t *testing.T) (stateComp.StateComponentsFactoryArgs, func(*testing.T)) {
	t.Helper()
	dir := t.TempDir()
	open := func() stateComp.StateComponentsFactoryArgs {
		return r38SP220StartupArgs(t,
			integrationtests.CreateStorer(filepath.Join(dir, "users")),
			integrationtests.CreateStorer(filepath.Join(dir, "peers")))
	}
	args := open()
	base, err := stateComp.NewStateComponentsFactory(args)
	require.NoError(t, err)
	managed, err := stateComp.NewManagedStateComponents(base)
	require.NoError(t, err)
	require.NoError(t, managed.Create())
	t.Cleanup(func() { require.NoError(t, managed.Close()) })
	writer := managed.AccountsAdapter()
	addr := bytes.Repeat([]byte{0x42}, 32)
	u, err := writer.LoadAccount(addr)
	require.NoError(t, err)
	require.NoError(t, u.(state.UserAccountHandler).AddToBalance(big.NewInt(9)))
	require.NoError(t, writer.SaveAccount(u))
	root, err := writer.Commit()
	require.NoError(t, err)
	root = bytes.Clone(root)
	journal := writer.JournalLen()
	require.Zero(t, journal)
	tr, err := writer.GetTrie(root)
	require.NoError(t, err)
	prior, _, err := tr.Get(addr)
	require.NoError(t, err)
	require.NotEmpty(t, prior)
	prior = bytes.Clone(prior)
	unchanged := func(t *testing.T) {
		t.Helper()
		current, err := writer.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, current)
		require.Equal(t, journal, writer.JournalLen())
		// Keep the immediate live comparison; it alone cannot establish
		// persistence because the trie may still hold decoded leaf bytes.
		got, _, err := tr.Get(addr)
		require.NoError(t, err)
		require.Equal(t, prior, bytes.Clone(got))

		require.NoError(t, managed.Close())
		reopenedFactory, err := stateComp.NewStateComponentsFactory(open())
		require.NoError(t, err)
		reopened, err := stateComp.NewManagedStateComponents(reopenedFactory)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, reopened.Close()) })
		require.NoError(t, reopened.Create())
		reader := reopened.AccountsAdapter()
		require.NotSame(t, writer, reader)
		require.NoError(t, reader.RecreateTrie(holders.NewDefaultRootHashesHolder(bytes.Clone(root))))
		persistedRoot, err := reader.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, bytes.Clone(persistedRoot), "cold committed root")
		persistedTrie, err := reader.GetTrie(bytes.Clone(root))
		require.NoError(t, err)
		require.NotSame(t, tr, persistedTrie)
		persistedRecord, _, err := persistedTrie.Get(addr)
		require.NoError(t, err)
		require.Equal(t, prior, bytes.Clone(persistedRecord), "cold committed account record")
		require.Equal(t, journal, reader.JournalLen(), "cold journal")
	}
	return args, unchanged
}

func TestQualR38SP220CheckpointPartialCompositionPreservesCommittedState(t *testing.T) {
	for label, change := range map[string]func(*stateComp.ProtectedChildStartup){
		"no membership/retention owner": func(s *stateComp.ProtectedChildStartup) { s.OpenCheckpoints = nil },
		"no record width":               func(s *stateComp.ProtectedChildStartup) { s.RecordBytes = 0 },
		"no amount width":               func(s *stateComp.ProtectedChildStartup) { s.AmountBytes = 0 },
		"no locator limit":              func(s *stateComp.ProtectedChildStartup) { s.MaxLocators = 0 },
		"no checkpoint limit":           func(s *stateComp.ProtectedChildStartup) { s.MaxCheckpoints = 0 },
		"no byte limit":                 func(s *stateComp.ProtectedChildStartup) { s.MaxBytes = 0 },
	} {
		t.Run(label, func(t *testing.T) {
			args, unchanged := r38SP220CommittedRefusalFixture(t)
			input := r38SP220StartupFixture()
			calls := 0
			input.OpenCheckpoints = func(dataRetriever.StorageService, common.Trie) (*state.ProtectedChildCheckpoints, error) {
				calls++
				return nil, nil
			}
			change(&input)
			local := args
			local.ProtectedChildStartup = &input
			factory, err := stateComp.NewStateComponentsFactory(local)
			require.ErrorIs(t, err, factoryErrors.ErrAccountsAdapterCreation)
			require.Nil(t, factory)
			require.Zero(t, calls)
			unchanged(t)
		})
	}
	t.Run("two owners", func(t *testing.T) {
		args, unchanged := r38SP220CommittedRefusalFixture(t)
		input := r38SP220StartupFixture()
		input.OpenCheckpoints = func(dataRetriever.StorageService, common.Trie) (*state.ProtectedChildCheckpoints, error) {
			t.Fatal("ambiguous owner opened")
			return nil, nil
		}
		local := args
		decode, cp, _, _ := r38SP220ChildConfig()
		local.ProtectedChildRoot, local.ProtectedCheckpoints, local.ProtectedChildStartup = decode, cp, &input
		factory, err := stateComp.NewStateComponentsFactory(local)
		require.ErrorIs(t, err, factoryErrors.ErrAccountsAdapterCreation)
		require.Nil(t, factory)
		unchanged(t)
	})
	cause := errors.New("synthetic owner open refused")
	for _, tc := range []struct {
		label        string
		invalidCodec bool
		output       func(*state.ProtectedChildCheckpoints) (*state.ProtectedChildCheckpoints, error)
	}{
		{"invalid codec", true, nil},
		{"owner open error", false, func(*state.ProtectedChildCheckpoints) (*state.ProtectedChildCheckpoints, error) { return nil, cause }},
		{"no owner", false, func(*state.ProtectedChildCheckpoints) (*state.ProtectedChildCheckpoints, error) { return nil, nil }},
		{"no locator", false, func(c *state.ProtectedChildCheckpoints) (*state.ProtectedChildCheckpoints, error) {
			c.Locate = nil
			return c, nil
		}},
		{"no retained reader", false, func(c *state.ProtectedChildCheckpoints) (*state.ProtectedChildCheckpoints, error) {
			c.Retained = nil
			return c, nil
		}},
		{"locator mismatch", false, func(c *state.ProtectedChildCheckpoints) (*state.ProtectedChildCheckpoints, error) {
			c.MaxLocators++
			return c, nil
		}},
		{"checkpoint mismatch", false, func(c *state.ProtectedChildCheckpoints) (*state.ProtectedChildCheckpoints, error) {
			c.MaxCheckpoints++
			return c, nil
		}},
		{"byte mismatch", false, func(c *state.ProtectedChildCheckpoints) (*state.ProtectedChildCheckpoints, error) {
			c.MaxBytes++
			return c, nil
		}},
	} {
		t.Run(tc.label, func(t *testing.T) {
			args, unchanged := r38SP220CommittedRefusalFixture(t)
			input := r38SP220StartupFixture()
			if tc.invalidCodec {
				input.AmountBytes = input.RecordBytes + 1
			}
			calls := 0
			input.OpenCheckpoints = func(dataRetriever.StorageService, common.Trie) (*state.ProtectedChildCheckpoints, error) {
				calls++
				return tc.output(r38SP220CheckpointFixture(input))
			}
			local := args
			local.ProtectedChildStartup = &input
			factory, err := stateComp.NewStateComponentsFactory(local)
			require.NoError(t, err)
			failed, err := factory.Create()
			require.ErrorIs(t, err, factoryErrors.ErrAccountsAdapterCreation)
			require.Nil(t, failed)
			if tc.label == "owner open error" {
				require.ErrorIs(t, err, cause)
			}
			if tc.invalidCodec {
				require.Zero(t, calls)
			} else {
				require.Equal(t, 1, calls)
			}
			unchanged(t)
		})
	}
}
