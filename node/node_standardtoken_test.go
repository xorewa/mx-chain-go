package node

import (
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	nodeFactoryMock "github.com/multiversx/mx-chain-go/node/mock/factory"
	processMock "github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/cache"
	poolMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	stateFactoryMock "github.com/multiversx/mx-chain-go/testscommon/factory"
	"github.com/multiversx/mx-chain-go/testscommon/hashingMocks"
	"github.com/multiversx/mx-chain-go/testscommon/mainFactoryMocks"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/testscommon/storageManager"
	trieMock "github.com/multiversx/mx-chain-go/testscommon/trie"
)

func TestStandardTokenNodeExecutionResultRoot(t *testing.T) {
	m := &marshal.GogoProtoMarshalizer{}
	headerHash := []byte("header hash")
	persistedRoot, previousRoot := []byte("current execution root"), []byte("last notarized execution root")
	header := &block.HeaderV3{Nonce: 7, LastExecutionResult: &block.ExecutionResultInfo{
		ExecutionResult: &block.BaseExecutionResult{RootHash: previousRoot, HeaderNonce: 6},
	}}
	result := &block.ExecutionResult{
		BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: headerHash, HeaderNonce: 7, RootHash: persistedRoot},
		DeveloperFees:       big.NewInt(3), AccumulatedFees: big.NewInt(20),
	}
	data, err := m.Marshal(result)
	require.NoError(t, err)
	readErr := errors.New("execution result missing")
	for _, tc := range []struct {
		name     string
		storeErr bool
		readErr  bool
		want     []byte
	}{
		{"executed block", false, false, persistedRoot},
		{"storage unavailable", true, false, previousRoot},
		{"execution pending", false, true, previousRoot},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads := 0
			n := &Node{
				coreComponents: &nodeFactoryMock.CoreComponentsMock{IntMarsh: m},
				dataComponents: &nodeFactoryMock.DataComponentsMock{Store: &storageMock.ChainStorerStub{
					GetStorerCalled: func(unit dataRetriever.UnitType) (storage.Storer, error) {
						require.Equal(t, dataRetriever.ExecutionResultsUnit, unit)
						if tc.storeErr {
							return nil, readErr
						}
						return &storageMock.StorerStub{GetCalled: func(key []byte) ([]byte, error) {
							reads++
							require.Equal(t, headerHash, key)
							if tc.readErr {
								return nil, readErr
							}
							return data, nil
						}}, nil
					},
				}},
			}
			require.Equal(t, tc.want, n.getBlockRootHash(headerHash, header))
			if tc.storeErr {
				require.Zero(t, reads)
			} else {
				require.Equal(t, 1, reads)
			}
			require.Equal(t, previousRoot, header.LastExecutionResult.ExecutionResult.RootHash, "queries must not mutate the header")
		})
	}
}

func TestStandardTokenNodeAccountSyncerInstallation(t *testing.T) {
	unavailable := errors.New("account storage unavailable")
	for _, tc := range []struct {
		name          string
		shard         uint32
		failAt        string
		expectedOrder []string
	}{
		{"shard snapshot", 0, "", []string{"user install", "user snapshot"}},
		{"metachain snapshot", core.MetachainShardId, "", []string{"peer install", "peer snapshot", "user install", "user snapshot"}},
		{"peer syncer install fails", core.MetachainShardId, "peer install", []string{"peer install"}},
		{"peer snapshot fails", core.MetachainShardId, "peer snapshot", []string{"peer install", "peer snapshot"}},
		{"user syncer install fails", 0, "user install", []string{"user install"}},
		{"user snapshot fails", 0, "user snapshot", []string{"user install", "user snapshot"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var order []string
			action := func(label string) error {
				order = append(order, label)
				if label == tc.failAt {
					return unavailable
				}
				return nil
			}
			accounts := func(prefix string) *stateMock.AccountsStub {
				return &stateMock.AccountsStub{
					SetSyncerCalled: func(syncer state.AccountsDBSyncer) error {
						require.NotNil(t, syncer)
						require.False(t, syncer.IsInterfaceNil())
						return action(prefix + " install")
					},
					StartSnapshotIfNeededCalled: func() error { return action(prefix + " snapshot") },
				}
			}
			coord := &processMock.CoordinatorStub{SelfIdCalled: func() uint32 { return tc.shard }}
			cfg := &config.Config{TrieSync: config.TrieSyncConfig{NumConcurrentTrieSyncers: 2, MaxHardCapForMissingNodes: 100, TrieSyncerVersion: 3}}
			corer := &nodeFactoryMock.CoreComponentsMock{
				Hash: &hashingMocks.HasherMock{}, IntMarsh: &marshal.GogoProtoMarshalizer{},
				AddrPubKeyConv:           &testscommon.PubkeyConverterStub{},
				EnableEpochsHandlerField: &enableEpochsHandlerMock.EnableEpochsHandlerStub{},
			}
			dataCmp := &nodeFactoryMock.DataComponentsMock{DataPool: &poolMock.PoolsHolderStub{TrieNodesCalled: func() storage.Cacher { return cache.NewCacherMock() }}}
			var tried []string
			stateCmp := &stateFactoryMock.StateComponentsMock{
				Accounts: accounts("user"), PeersAcc: accounts("peer"),
				Tries: &trieMock.TriesHolderStub{GetCalled: func(key []byte) common.Trie {
					tried = append(tried, string(key))
					return &trieMock.TrieStub{GetStorageManagerCalled: func() common.StorageManager { return &storageManager.StorageManagerStub{} }}
				}},
			}
			bootstrap := &mainFactoryMocks.BootstrapComponentsStub{ShCoordinator: coord}
			proc := &factoryMock.ProcessComponentsMock{ReqHandler: &testscommon.RequestHandlerStub{}}
			err := addSyncersToAccountsDB(cfg, corer, dataCmp, stateCmp, bootstrap, proc)
			if tc.failAt == "" {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, unavailable)
			}
			require.Equal(t, tc.expectedOrder, order)
			if tc.shard == core.MetachainShardId {
				require.Equal(t, dataRetriever.PeerAccountsUnit.String(), tried[0])
				if tc.failAt == "" {
					require.Equal(t, []string{dataRetriever.PeerAccountsUnit.String(), dataRetriever.UserAccountsUnit.String()}, tried)
				} else {
					require.Len(t, tried, 1)
				}
			} else {
				require.Equal(t, []string{dataRetriever.UserAccountsUnit.String()}, tried)
			}
		})
	}
}
