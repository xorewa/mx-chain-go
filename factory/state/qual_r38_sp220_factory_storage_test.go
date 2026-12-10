package state_test

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	factoryErrors "github.com/multiversx/mx-chain-go/errors"
	stateComp "github.com/multiversx/mx-chain-go/factory/state"
	"github.com/multiversx/mx-chain-go/state"
)

// Labelled component-only supplier for the existing protected-child factory
// contract. No real appointment, programme state, retention or finality.
func r38SP220ChildConfig() (state.ProtectedChildRoot, *state.ProtectedChildCheckpoints, *[]state.ProtectedChildLocator, *error) {
	key := []byte(core.ProtectedKeyPrefix + "fixture/sp220")
	locators := []state.ProtectedChildLocator{}
	var readErr error
	decode := func(address, recordKey, value []byte) ([]byte, error) {
		if !bytes.Equal(address, core.SystemAccountAddress) || !bytes.Equal(recordKey, key) || len(value) != 1+len(common.EmptyTrieHash) || value[0] != 1 {
			return nil, errors.New("unavailable synthetic locator")
		}
		return bytes.Clone(value[1:]), nil
	}
	checkpoints := &state.ProtectedChildCheckpoints{
		Locate: func(common.RootHashHolder) ([]state.ProtectedChildLocator, error) {
			return locators, readErr
		},
		Retained:    func() ([]common.RootHashHolder, error) { return nil, nil },
		MaxLocators: 1, MaxCheckpoints: 1, MaxBytes: 1 << 20,
	}
	return decode, checkpoints, &locators, &readErr
}

func TestQualR38SP220FactoryProtectedChildReadback(t *testing.T) {
	for _, proposal := range []bool{false, true} {
		t.Run(fmt.Sprint(proposal), func(t *testing.T) {
			decode, checkpoints, locators, readErr := r38SP220ChildConfig()
			f, _ := r38SP220StateFactory(t, func(args *stateComp.StateComponentsFactoryArgs) {
				args.ProtectedChildRoot, args.ProtectedCheckpoints = decode, checkpoints
			})
			writer := f.AccountsAdapter()
			if proposal {
				writer = f.AccountsAdapterProposal()
			}
			db := writer.(*state.AccountsDB)
			key := []byte(core.ProtectedKeyPrefix + "fixture/sp220")
			before := append([]byte{1}, common.EmptyTrieHash...)
			account, err := db.LoadAccount(core.SystemAccountAddress)
			require.NoError(t, err)
			require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(key, before))
			require.NoError(t, db.SaveAccount(account))
			_, err = db.Commit()
			require.NoError(t, err)
			leaf := core.TrieData{Key: []byte("fixture-leaf"), Value: []byte("retained"), Version: core.AutoBalanceEnabled}
			successor, err := db.StageDerivedProtectedChildTrie(core.SystemAccountAddress, key, before, [][]byte{leaf.Key},
				func(current []core.TrieData) ([]core.TrieData, error) {
					require.Len(t, current, 1)
					require.Empty(t, current[0].Value)
					return []core.TrieData{leaf}, nil
				}, func(root []byte) ([]byte, error) {
					return append([]byte{1}, root...), nil
				})
			require.NoError(t, err)
			root, err := db.Commit()
			require.NoError(t, err)
			require.Zero(t, db.JournalLen())
			*locators = []state.ProtectedChildLocator{{Address: core.SystemAccountAddress, Key: key, Record: successor}}
			resolve := db.ProtectedChildResolver()
			require.NotNil(t, resolve)
			refs, err := resolve(holders.NewDefaultRootHashesHolder(root))
			require.NoError(t, err)
			require.Len(t, refs, 1)
			require.Equal(t, successor[1:], refs[0].RootHash())
			require.NoError(t, refs[0].Verify(), "factory-installed native node decoder reads the committed child")
			got, err := db.ReadProtectedChildLeaves(core.SystemAccountAddress, key, successor, [][]byte{leaf.Key})
			require.NoError(t, err)
			require.Equal(t, []core.TrieData{leaf}, got)
			require.Nil(t, checkpoints.ReadNode, "caller supplied no trie decoder and was not mutated")

			// Unavailable retained locator source is a read error, not an
			// empty result. No state change on this component refusal.
			cause := errors.New("fixture checkpoint unavailable")
			*readErr = cause
			refs, err = resolve(holders.NewDefaultRootHashesHolder(root))
			require.ErrorIs(t, err, cause)
			require.Nil(t, refs)
			after, err := db.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after)
			require.Zero(t, db.JournalLen())
		})
	}
}

func TestQualR38SP220FactoryOrdinaryStorageComposition(t *testing.T) {
	for _, proposal := range []bool{false, true} {
		t.Run(fmt.Sprint(proposal), func(t *testing.T) {
			ordinary, chain := r38SP220StateFactory(t, nil)
			want := r38SP220ObserveOrdinary(t, ordinary, chain, proposal)
			decode, checkpoints, _, _ := r38SP220ChildConfig()
			configured, configuredChain := r38SP220StateFactory(t, func(args *stateComp.StateComponentsFactoryArgs) {
				args.ProtectedChildRoot, args.ProtectedCheckpoints = decode, checkpoints
			})
			got := r38SP220ObserveOrdinary(t, configured, configuredChain, proposal)
			require.Equal(t, want, got, "ordinary native account, child and peer bytes are identical")
		})
	}
}

func TestQualR38SP220FactoryPartialProtectionRefuses(t *testing.T) {
	decode, checkpoints, _, _ := r38SP220ChildConfig()
	for _, args := range []stateComp.StateComponentsFactoryArgs{
		{ProtectedChildRoot: decode}, {ProtectedCheckpoints: checkpoints},
	} {
		factory, err := stateComp.NewStateComponentsFactory(args)
		require.ErrorIs(t, err, factoryErrors.ErrAccountsAdapterCreation)
		require.Nil(t, factory)
	}
}
