//go:build !race

package process

import (
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/genesis"
	"github.com/multiversx/mx-chain-go/genesis/mock"
	nodeProcess "github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	updateMock "github.com/multiversx/mx-chain-go/update/mock"
	"github.com/stretchr/testify/require"
)

func ordinaryCoverageGenesisArgs(t *testing.T) ArgsGenesisBlockCreator {
	return createMockArgument(t, "testdata/genesisTest1.json", &mock.InitialNodesHandlerStub{}, big.NewInt(22000))
}

func TestQualSP281COrdinaryGenesisPipelineDependencyRefusals(t *testing.T) {
	for _, tc := range []struct {
		name        string
		mutate      func(*ArgsGenesisBlockCreator)
		want        error
		meta, shard bool
	}{
		{"block signer", func(a *ArgsGenesisBlockCreator) { a.BlockSignKeyGen = nil }, genesis.ErrNilKeyGenerator, true, false},
		{"chain", func(a *ArgsGenesisBlockCreator) { a.Data.(*mock.DataComponentsMock).Blkc = nil }, nodeProcess.ErrNilBlockChain, true, true},
		{"economics", func(a *ArgsGenesisBlockCreator) { a.Economics = nil }, nodeProcess.ErrNilEconomicsData, true, false},
		{"invalid gas limits", func(a *ArgsGenesisBlockCreator) { a.FeeSettings.BlockCapacityOverestimationFactor = 0 }, nodeProcess.ErrInvalidValue, true, true},
		{"logs", func(a *ArgsGenesisBlockCreator) { a.TxLogsProcessor = nil }, nodeProcess.ErrNilTxLogsProcessor, true, true},
		{"wasm config", func(a *ArgsGenesisBlockCreator) { a.VirtualMachineConfig.TransferAndExecuteByUserAddresses = nil }, nodeProcess.ErrTransferAndExecuteByUserAddressesAreNil, false, true},
		{"proposal accounts", func(a *ArgsGenesisBlockCreator) { a.AccountsProposal = nil }, nodeProcess.ErrNilAccountsAdapter, true, true},
		{"history", func(a *ArgsGenesisBlockCreator) { a.HistoryRepository = nil }, nodeProcess.ErrNilHistoryRepository, true, true},
		{"missing fee data", func(a *ArgsGenesisBlockCreator) { a.Economics = nil }, nodeProcess.ErrNilEconomicsFeeHandler, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.shard {
				a := ordinaryCoverageGenesisArgs(t)
				tc.mutate(&a)
				p, err := createProcessorsForShardGenesisBlock(a, a.EpochConfig.EnableEpochs, a.RoundConfig)
				require.Nil(t, p)
				require.ErrorIs(t, err, tc.want)
			}
			if tc.meta {
				a := ordinaryCoverageGenesisArgs(t)
				a.ShardCoordinator = &mock.ShardCoordinatorMock{NumOfShards: 2, SelfShardId: core.MetachainShardId}
				tc.mutate(&a)
				p, err := createProcessorsForMetaGenesisBlock(a, a.EpochConfig.EnableEpochs, a.RoundConfig)
				require.Nil(t, p)
				require.ErrorIs(t, err, tc.want)
			}
		})
	}
}

func TestQualSP281COrdinaryGenesisPipelineParserFailure(t *testing.T) {
	failure := errors.New("fixture parser unavailable")
	for _, source := range []string{"contracts", "accounts", "round wiring"} {
		t.Run(source, func(t *testing.T) {
			a := ordinaryCoverageGenesisArgs(t)
			if source == "contracts" {
				a.SmartContractParser = &mock.SmartContractParserStub{InitialSmartContractsSplitOnOwnersShardsCalled: func(sharding.Coordinator) (map[uint32][]genesis.InitialSmartContractHandler, error) {
					return nil, failure
				}}
			} else if source == "accounts" {
				a.SmartContractParser = &mock.SmartContractParserStub{}
				a.AccountsParser = &mock.AccountsParserStub{InitialAccountsSplitOnAddressesShardsCalled: func(sharding.Coordinator) (map[uint32][]genesis.InitialAccountHandler, error) { return nil, failure }}
			} else {
				a.BlockSignKeyGen = nil
				a.ShardCoordinator = &mock.ShardCoordinatorMock{NumOfShards: 2, SelfShardId: core.MetachainShardId}
				h, addresses, indexing, err := CreateMetaGenesisBlock(a, &block.Body{}, nil, nil)
				require.ErrorIs(t, err, genesis.ErrNilKeyGenerator)
				require.Nil(t, h)
				require.Nil(t, addresses)
				require.Nil(t, indexing)
				return
			}
			h, addresses, indexing, err := CreateShardGenesisBlock(a, &block.Body{}, nil, nil)
			require.ErrorIs(t, err, failure)
			require.Nil(t, h)
			require.Nil(t, addresses)
			require.Nil(t, indexing)
		})
	}
}

func TestQualSP281COrdinaryGenesisImportConstructor(t *testing.T) {
	a := ordinaryCoverageGenesisArgs(t)
	a.WorkingDir = t.TempDir()
	a.HardForkConfig.AfterHardFork = true
	a.HardForkConfig.ImportKeysStorageConfig = ordinaryCoverageStorageConfig()
	a.HardForkConfig.ImportStateStorageConfig = ordinaryCoverageStorageConfig()
	g, err := NewGenesisBlockCreator(a)
	require.NoError(t, err)
	require.NotNil(t, g.ImportHandler())
	require.NoError(t, g.ImportHandler().Close())
	a.HardForkConfig.ImportKeysStorageConfig = config.StorageConfig{}
	g, err = NewGenesisBlockCreator(a)
	require.ErrorContains(t, err, "while creating keys storer")
	require.Nil(t, g)
}

func TestQualSP281COrdinaryGenesisImportDependencyRefusal(t *testing.T) {
	failure := errors.New("fixture previous data unavailable")
	a := ordinaryCoverageGenesisArgs(t)
	a.HardForkConfig.AfterHardFork = true
	a.SmartContractParser = &mock.SmartContractParserStub{}
	a.importHandler = &updateMock.ImportHandlerStub{}
	a.HeaderVersionConfigs = config.VersionsConfig{}
	g := &genesisBlockCreator{arg: a}
	h, err := g.CreateGenesisBlocks()
	require.Error(t, err)
	require.Nil(t, h)
	a = ordinaryCoverageGenesisArgs(t)
	a.importHandler = &updateMock.ImportHandlerStub{ImportAllCalled: func() error { return failure }}
	a.HardForkConfig.AfterHardFork = true
	a.Accounts = &stateMock.AccountsStub{}
	g = &genesisBlockCreator{arg: a}
	h, err = g.CreateGenesisBlocks()
	require.ErrorIs(t, err, failure)
	require.Nil(t, h)
}

func TestQualSP281COrdinaryGenesisPipelineLateFailures(t *testing.T) {
	failure := errors.New("fixture later dependency unavailable")
	for _, tc := range []string{"invalid shard configuration", "delegation", "nonce parser", "cross-shard parser", "commit", "header type"} {
		t.Run(tc, func(t *testing.T) {
			a := ordinaryCoverageGenesisArgs(t)
			a.SmartContractParser = &mock.SmartContractParserStub{}
			a.AccountsParser = &mock.AccountsParserStub{}
			var want = failure
			var splitter genesis.NodesListSplitter = &mock.NodesListSplitterStub{}
			calls := 0
			switch tc {
			case "invalid shard configuration":
				a.VirtualMachineConfig.TransferAndExecuteByUserAddresses = nil
				want = nodeProcess.ErrTransferAndExecuteByUserAddressesAreNil
			case "delegation":
				splitter = nil
				want = genesis.ErrNilNodesListSplitter
			case "nonce parser", "cross-shard parser":
				a.AccountsParser = &mock.AccountsParserStub{InitialAccountsSplitOnAddressesShardsCalled: func(sharding.Coordinator) (map[uint32][]genesis.InitialAccountHandler, error) {
					calls++
					if (tc == "nonce parser" && calls == 2) || (tc == "cross-shard parser" && calls == 3) {
						return nil, failure
					}
					return nil, nil
				}}
			case "commit":
				a.Accounts = &stateMock.AccountsStub{CommitCalled: func() ([]byte, error) { return nil, failure }}
			case "header type":
				a.versionedHeaderFactory = &testscommon.VersionedHeaderFactoryStub{CreateCalled: func(uint32, uint64) data.HeaderHandler { return &block.MetaBlock{} }}
				want = nodeProcess.ErrWrongTypeAssertion
			}
			h, addresses, indexing, err := CreateShardGenesisBlock(a, &block.Body{}, splitter, nil)
			require.ErrorIs(t, err, want)
			require.Nil(t, h)
			require.Nil(t, addresses)
			require.Nil(t, indexing)
		})
	}
}

func TestQualSP281COrdinaryGenesisMetaLateFailures(t *testing.T) {
	for _, tc := range []string{"commit", "genesis string", "validator root", "metadata store"} {
		t.Run(tc, func(t *testing.T) {
			a := ordinaryCoverageGenesisArgs(t)
			a.ShardCoordinator = &mock.ShardCoordinatorMock{NumOfShards: 2, SelfShardId: core.MetachainShardId}
			failure := errors.New("fixture meta dependency unavailable")
			switch tc {
			case "commit":
				// An ordinary account-store delegate keeps all existing behaviour except commit.
				a.Accounts = &ordinaryCoverageCommitFailure{AccountsAdapter: a.Accounts, err: failure}
			case "genesis string":
				a.GenesisString = "not-hex"
			case "validator root":
				a.ValidatorAccounts.(*stateMock.AccountsStub).RootHashCalled = func() ([]byte, error) { return nil, failure }
			case "metadata store":
				a.Data.(*mock.DataComponentsMock).Storage = &storageMock.ChainStorerStub{GetStorerCalled: func(u dataRetriever.UnitType) (storage.Storer, error) { return nil, failure }}
			}
			h, addresses, indexing, err := CreateMetaGenesisBlock(a, &block.Body{}, &mock.NodesListSplitterStub{}, nil)
			if tc == "genesis string" {
				require.ErrorContains(t, err, "invalid byte")
			} else {
				require.ErrorIs(t, err, failure)
			}
			require.Nil(t, h)
			require.Nil(t, addresses)
			require.Nil(t, indexing)
		})
	}
}

type ordinaryCoverageCommitFailure struct {
	state.AccountsAdapter
	err error
}

func (a *ordinaryCoverageCommitFailure) Commit() ([]byte, error) { return nil, a.err }

func TestQualSP281COrdinaryGenesisDNSDependencies(t *testing.T) {
	for _, after := range []bool{false, true} {
		a := ordinaryCoverageGenesisArgs(t)
		a.Data.(*mock.DataComponentsMock).Blkc = nil
		a.HardForkConfig.AfterHardFork = after
		if after {
			a.importHandler = &updateMock.ImportHandlerStub{}
		} else {
			a.StartEpochNum = 1
		}
		g := &genesisBlockCreator{arg: a}
		h, err := g.CreateGenesisBlocks()
		require.ErrorIs(t, err, nodeProcess.ErrNilBlockChain)
		require.Nil(t, h)
	}
}
