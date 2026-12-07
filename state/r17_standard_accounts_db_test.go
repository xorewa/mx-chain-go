package state_test

import (
	"context"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core/keyValStorage"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/multiversx/mx-chain-go/testscommon/storageManager"
	trieMock "github.com/multiversx/mx-chain-go/testscommon/trie"
	"github.com/multiversx/mx-chain-go/trie/statistics"
)

func TestR17StandardAccountsPruningDelegation(t *testing.T) {
	args := createMockAccountsDBArgs()
	sm := &storageManager.StorageManagerStub{}
	args.Trie = &trieMock.TrieStub{GetStorageManagerCalled: func() common.StorageManager { return sm }}
	count := 3
	args.StoragePruningManager = &stateMock.StoragePruningManagerStub{
		EvictionWaitingListCacheLenCalled: func() int { return count },
		CancelPruneCalled: func(root []byte, id state.TriePruningIdentifier, manager common.StorageManager) {
			require.Equal(t, []byte("ordinary previous root"), root)
			require.Equal(t, state.OldRoot, id)
			require.Same(t, sm, manager)
			count--
		},
		ResetCalled: func() { count = 0 },
	}
	adb, err := state.NewAccountsDB(args)
	require.NoError(t, err)
	require.Equal(t, 3, adb.GetEvictionWaitingListSize())
	adb.CancelPrune([]byte("ordinary previous root"), state.OldRoot)
	require.Equal(t, 2, adb.GetEvictionWaitingListSize())
	adb.ResetPruning()
	require.Zero(t, adb.GetEvictionWaitingListSize())
}

type r17StatsTrie struct {
	trieMock.TrieStub
	stats func(string, []byte) (common.TrieStatisticsHandler, error)
}

func (s *r17StatsTrie) GetTrieStats(address string, root []byte) (common.TrieStatisticsHandler, error) {
	return s.stats(address, root)
}

func TestR17StandardAccountsStatsReadFailures(t *testing.T) {
	failure := errors.New("ordinary state unavailable")
	root := []byte("root")
	address := []byte("account")
	t.Run("statistics interface missing", func(t *testing.T) {
		adb, err := state.NewAccountsDB(createMockAccountsDBArgs())
		require.NoError(t, err)
		stats, err := adb.GetStatsForRootHash(root)
		require.ErrorContains(t, err, "invalid trie")
		require.Nil(t, stats)
	})
	for _, stage := range []string{"iterator open", "account factory", "address encoding", "iterator completion"} {
		t.Run(stage, func(t *testing.T) {
			args := createMockAccountsDBArgs()
			var visited int
			tr := &r17StatsTrie{stats: func(a string, r []byte) (common.TrieStatisticsHandler, error) {
				require.Empty(t, a)
				require.Equal(t, root, r)
				visited++
				return statistics.NewTrieStatistics(), nil
			}}
			tr.GetStorageManagerCalled = func() common.StorageManager { return &storageManager.StorageManagerStub{} }
			tr.GetAllLeavesOnChannelCalled = func(ch *common.TrieIteratorChannels, _ context.Context, r []byte, _ common.KeyBuilder, _ common.TrieLeafParser) error {
				require.Equal(t, root, r)
				if stage == "iterator open" {
					return failure
				}
				if stage == "iterator completion" {
					ch.ErrChan.WriteInChanNonBlocking(failure)
				} else {
					ch.LeavesChan <- keyValStorage.NewKeyValStorage(address, []byte("ordinary account bytes"))
				}
				close(ch.LeavesChan)
				ch.ErrChan.Close()
				return nil
			}
			args.Trie = tr
			args.AccountFactory = &stateMock.AccountsFactoryStub{CreateAccountCalled: func(addr []byte) (vmcommon.AccountHandler, error) {
				require.Equal(t, address, addr)
				if stage == "account factory" {
					return nil, failure
				}
				return &stateMock.UserAccountStub{GetRootHashCalled: func() []byte { return []byte("child") }}, nil
			}}
			args.Marshaller = &marshallerMock.MarshalizerStub{}
			args.AddressConverter = &testscommon.PubkeyConverterStub{EncodeCalled: func([]byte) (string, error) {
				require.Equal(t, "address encoding", stage)
				return "", failure
			}}
			adb, err := state.NewAccountsDB(args)
			require.NoError(t, err)
			stats, err := adb.GetStatsForRootHash(root)
			require.ErrorIs(t, err, failure)
			require.Nil(t, stats)
			require.Equal(t, 1, visited)
		})
	}
}

func TestR17StandardAccountsRecreateOrdinaryTries(t *testing.T) {
	root, child, address := []byte("main root"), []byte("child root"), []byte("ordinary account")
	failure := errors.New("cannot restore trie")
	for _, stage := range []string{"iterator", "main", "account", "child", "success"} {
		t.Run(stage, func(t *testing.T) {
			args := createMockAccountsDBArgs()
			mainView, childView := &trieMock.TrieStub{}, &trieMock.TrieStub{}
			var opened [][]byte
			args.Trie = &trieMock.TrieStub{
				GetStorageManagerCalled: func() common.StorageManager { return &storageManager.StorageManagerStub{} },
				GetAllLeavesOnChannelCalled: func(ch *common.TrieIteratorChannels, _ context.Context, got []byte, _ common.KeyBuilder, _ common.TrieLeafParser) error {
					require.Equal(t, root, got)
					if stage == "iterator" {
						return failure
					}
					ch.LeavesChan <- keyValStorage.NewKeyValStorage(address, []byte("ordinary account bytes"))
					close(ch.LeavesChan)
					ch.ErrChan.Close()
					return nil
				},
				RecreateCalled: func(h common.RootHashHolder) (common.Trie, error) {
					got := h.GetRootHash()
					opened = append(opened, got)
					if string(got) == string(root) {
						if stage == "main" {
							return nil, failure
						}
						return mainView, nil
					}
					require.Equal(t, child, got)
					if stage == "child" {
						return nil, failure
					}
					return childView, nil
				},
			}
			args.AccountFactory = &stateMock.AccountsFactoryStub{CreateAccountCalled: func(addr []byte) (vmcommon.AccountHandler, error) {
				require.Equal(t, address, addr)
				if stage == "account" {
					return nil, failure
				}
				return &stateMock.UserAccountStub{GetRootHashCalled: func() []byte { return child }}, nil
			}}
			args.Marshaller = &marshallerMock.MarshalizerStub{}
			adb, err := state.NewAccountsDB(args)
			require.NoError(t, err)
			tries, err := adb.RecreateAllTries(root)
			if stage == "success" {
				require.NoError(t, err)
				require.Len(t, tries, 2)
				require.Same(t, mainView, tries[string(root)])
				require.Same(t, childView, tries[string(child)])
			} else {
				require.ErrorIs(t, err, failure)
				require.Nil(t, tries)
			}
			switch stage {
			case "iterator":
				require.Empty(t, opened)
			case "main", "account":
				require.Equal(t, [][]byte{root}, opened)
			default:
				require.Equal(t, [][]byte{root, child}, opened)
			}
		})
	}
}
