package process

import (
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/genesis"
	genData "github.com/multiversx/mx-chain-go/genesis/data"
	"github.com/multiversx/mx-chain-go/genesis/mock"
	nodeProcess "github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/update"
	updateMock "github.com/multiversx/mx-chain-go/update/mock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func TestQualSP281COrdinaryGenesisHeaderMaterialization(t *testing.T) {
	for _, meta := range []bool{false, true} {
		for _, fail := range []bool{false, true} {
			root := []byte("fixture-root")
			failure := errors.New("fixture trie unavailable")
			recreates := 0
			storageWrites := 0
			arg := ArgsGenesisBlockCreator{
				Core:           &mock.CoreComponentsMock{Chain: "fixture", IntMarsh: &mock.MarshalizerMock{}},
				HardForkConfig: config.HardforkConfig{AfterHardFork: true, StartEpoch: 7, StartRound: 8, StartNonce: 9},
				GenesisTime:    123, StartEpochNum: 7,
				Accounts: &stateMock.AccountsStub{RecreateTrieCalled: func(holder common.RootHashHolder) error {
					recreates++
					require.Equal(t, root, holder.GetRootHash())
					if fail {
						return failure
					}
					return nil
				}},
				Data: &mock.DataComponentsMock{Storage: &storageMock.ChainStorerStub{GetStorerCalled: func(unit dataRetriever.UnitType) (storage.Storer, error) {
					return &storageMock.StorerStub{PutCalled: func(key, value []byte) error {
						storageWrites++
						require.NotEmpty(t, key)
						require.NotEmpty(t, value)
						return nil
					}}, nil
				}}},
			}
			body := &block.Body{}
			var header data.HeaderHandler = &block.Header{RootHash: root, Epoch: 7, Round: 8, Nonce: 9}
			if meta {
				header = &block.MetaBlock{RootHash: root, Epoch: 7, Round: 8, Nonce: 9}
			}
			p := &updateMock.HardForkBlockProcessor{CreateBlockCalled: func(b *block.Body, chain string, r, n uint64, e uint32) (data.HeaderHandler, error) {
				require.Same(t, body, b)
				require.Equal(t, "fixture", chain)
				require.Equal(t, uint64(8), r)
				require.Equal(t, uint64(9), n)
				require.Equal(t, uint32(7), e)
				return header, nil
			}}
			var got data.HeaderHandler
			var addresses [][]byte
			var indexing *genesis.IndexingData
			var err error
			if meta {
				got, addresses, indexing, err = CreateMetaGenesisBlock(arg, body, nil, p)
			} else {
				got, addresses, indexing, err = CreateShardGenesisBlock(arg, body, nil, p)
			}
			require.Equal(t, 1, recreates)
			if fail {
				require.ErrorIs(t, err, failure)
				require.Nil(t, got)
				require.Nil(t, indexing)
				require.Zero(t, storageWrites)
				continue
			}
			require.NoError(t, err)
			require.Same(t, header, got)
			require.Equal(t, uint64(123), got.GetTimeStamp())
			require.Empty(t, addresses)
			require.NotNil(t, indexing)
			require.Empty(t, indexing.DelegationTxs)
			require.Empty(t, indexing.StakingTxs)
			require.Empty(t, indexing.ScrsTxs)
			if meta {
				require.Equal(t, 2, storageWrites)
			} else {
				require.Zero(t, storageWrites)
			}
		}
	}
	// A shard header is not valid metadata for the metachain reader.
	arg := ArgsGenesisBlockCreator{Core: &mock.CoreComponentsMock{Chain: "fixture"}}
	p := &updateMock.HardForkBlockProcessor{CreateBlockCalled: func(*block.Body, string, uint64, uint64, uint32) (data.HeaderHandler, error) {
		return &block.Header{}, nil
	}}
	got, addresses, indexing, err := createMetaGenesisBlockAfterHardFork(arg, &block.Body{}, p)
	require.ErrorIs(t, err, nodeProcess.ErrWrongTypeAssertion)
	require.Nil(t, got)
	require.Nil(t, addresses)
	require.Nil(t, indexing)
}

func TestQualSP281COrdinaryGenesisStorageErrorsAreNotSwallowed(t *testing.T) {
	failure := errors.New("fixture write unavailable")
	for _, mode := range []string{"marshal", "meta", "bootstrap"} {
		t.Run(mode, func(t *testing.T) {
			writes := 0
			chain := &storageMock.ChainStorerStub{GetStorerCalled: func(unit dataRetriever.UnitType) (storage.Storer, error) {
				return &storageMock.StorerStub{PutCalled: func([]byte, []byte) error {
					writes++
					if (mode == "meta" && unit == dataRetriever.MetaBlockUnit) || (mode == "bootstrap" && unit == dataRetriever.BootstrapUnit) {
						return failure
					}
					return nil
				}}, nil
			}}
			err := saveGenesisMetaToStorage(chain, &mock.MarshalizerMock{Fail: mode == "marshal"}, &block.MetaBlock{})
			if mode == "marshal" {
				require.Error(t, err)
				require.Zero(t, writes)
			} else {
				require.ErrorIs(t, err, failure)
				if mode == "meta" {
					require.Equal(t, 1, writes)
				} else {
					require.Equal(t, 2, writes)
				}
			}
		})
	}
	creator := &genesisBlockCreator{arg: ArgsGenesisBlockCreator{Core: &mock.CoreComponentsMock{IntMarsh: &mock.MarshalizerMock{Fail: true}}}}
	require.Error(t, creator.saveGenesisBlock(&block.Header{}))
	require.Nil(t, creator.ImportHandler())
}

func TestQualSP281COrdinaryGenesisBalanceFailures(t *testing.T) {
	failure := errors.New("fixture account unavailable")
	ia := &genData.InitialAccount{Balance: big.NewInt(5)}
	ia.SetAddressBytes([]byte("fixture"))
	arg := ArgsGenesisBlockCreator{ShardCoordinator: &mock.ShardCoordinatorMock{},
		AccountsParser: &mock.AccountsParserStub{InitialAccountsSplitOnAddressesShardsCalled: func(sharding.Coordinator) (map[uint32][]genesis.InitialAccountHandler, error) { return nil, failure }},
	}
	count, err := setBalancesToTrie(arg)
	require.ErrorIs(t, err, failure)
	require.Zero(t, count)
	arg.AccountsParser = &mock.AccountsParserStub{InitialAccountsSplitOnAddressesShardsCalled: func(sharding.Coordinator) (map[uint32][]genesis.InitialAccountHandler, error) {
		return map[uint32][]genesis.InitialAccountHandler{0: {ia}}, nil
	}}
	arg.Accounts = &stateMock.AccountsStub{LoadAccountCalled: func(address []byte) (vmcommon.AccountHandler, error) {
		require.Equal(t, ia.AddressBytes(), address)
		return nil, failure
	}}
	count, err = setBalancesToTrie(arg)
	require.ErrorIs(t, err, failure)
	require.Zero(t, count)
	arg.Accounts = &stateMock.AccountsStub{LoadAccountCalled: func([]byte) (vmcommon.AccountHandler, error) { return &stateMock.PeerAccountHandlerMock{}, nil }}
	require.ErrorIs(t, setBalanceToTrie(arg, ia), nodeProcess.ErrWrongTypeAssertion)
}

func TestQualSP281COrdinaryGenesisParserRefusals(t *testing.T) {
	failure := errors.New("fixture parser unavailable")
	arg := ArgsGenesisBlockCreator{ShardCoordinator: &mock.ShardCoordinatorMock{}, Accounts: &stateMock.AccountsStub{},
		AccountsParser: &mock.AccountsParserStub{InitialAccountsSplitOnAddressesShardsCalled: func(sharding.Coordinator) (map[uint32][]genesis.InitialAccountHandler, error) { return nil, failure }},
		SmartContractParser: &mock.SmartContractParserStub{InitialSmartContractsSplitOnOwnersShardsCalled: func(sharding.Coordinator) (map[uint32][]genesis.InitialSmartContractHandler, error) {
			return nil, failure
		}},
	}
	gp := &genesisProcessors{}
	n, err := increaseStakersNonces(gp, arg)
	require.ErrorIs(t, err, nodeProcess.ErrNilTxProcessor)
	require.Zero(t, n)
	n, err = incrementNoncesForCrossShardDelegations(gp, arg)
	require.ErrorIs(t, err, nodeProcess.ErrNilTxProcessor)
	require.Zero(t, n)
	_, txs, err := executeDelegation(gp, arg, nil)
	require.ErrorIs(t, err, nodeProcess.ErrNilTxProcessor)
	require.Nil(t, txs)
	_, txs, err = deployInitialSmartContract(gp, &genData.InitialSmartContract{}, arg, &deployedScMetrics{})
	require.ErrorIs(t, err, nodeProcess.ErrNilTxProcessor)
	require.Nil(t, txs)
	gp.txProcessor = &testscommon.TxProcessorStub{}
	n, err = increaseStakersNonces(gp, arg)
	require.ErrorIs(t, err, failure)
	require.Zero(t, n)
	n, err = incrementNoncesForCrossShardDelegations(gp, arg)
	require.ErrorIs(t, err, failure)
	require.Zero(t, n)
	addresses, txs, err := deployInitialSmartContracts(gp, arg, &deployedScMetrics{})
	require.ErrorIs(t, err, failure)
	require.Nil(t, addresses)
	require.Nil(t, txs)
}

func TestQualSP281COrdinaryGenesisDelegationReferenceValidation(t *testing.T) {
	empty := &genData.InitialAccount{}
	noAddress := &genData.InitialAccount{Delegation: &genData.DelegationData{}}
	target := &genData.DelegationData{Address: "fixture-delegation"}
	target.SetAddressBytes([]byte("fixture-delegation"))
	account := &genData.InitialAccount{Address: "fixture-user", Delegation: target}
	args := ArgsGenesisBlockCreator{AccountsParser: &mock.AccountsParserStub{InitialAccountsCalled: func() []genesis.InitialAccountHandler {
		return []genesis.InitialAccountHandler{empty, noAddress, account}
	}}}
	creator := &genesisBlockCreator{}
	require.ErrorIs(t, creator.checkDelegationsAgainstDeployedSC([][]byte{[]byte("different")}, args), genesis.ErrMissingDeployedSC)
	require.NoError(t, creator.checkDelegationsAgainstDeployedSC([][]byte{target.AddressBytes()}, args))
}

func TestQualSP281COrdinaryGenesisNonceAndBalancePropagateStorageFailure(t *testing.T) {
	failure := errors.New("fixture account unavailable")
	ia := &genData.InitialAccount{StakingValue: big.NewInt(10), Balance: big.NewInt(-1), Delegation: &genData.DelegationData{}}
	ia.SetAddressBytes([]byte{1})
	arg := ArgsGenesisBlockCreator{ShardCoordinator: &mock.ShardCoordinatorMock{NumOfShards: 2, SelfShardId: 1}, GenesisNodePrice: big.NewInt(5),
		Accounts: &stateMock.AccountsStub{LoadAccountCalled: func([]byte) (vmcommon.AccountHandler, error) { return nil, failure }},
		AccountsParser: &mock.AccountsParserStub{InitialAccountsSplitOnAddressesShardsCalled: func(sharding.Coordinator) (map[uint32][]genesis.InitialAccountHandler, error) {
			return map[uint32][]genesis.InitialAccountHandler{1: {ia}}, nil
		}},
	}
	gp := &genesisProcessors{txProcessor: &testscommon.TxProcessorStub{}}
	n, err := increaseStakersNonces(gp, arg)
	require.ErrorIs(t, err, failure)
	require.Zero(t, n)
	n, err = incrementNoncesForCrossShardDelegations(gp, arg)
	require.ErrorIs(t, err, failure)
	require.Zero(t, n)
	arg.Accounts = &stateMock.AccountsStub{LoadAccountCalled: func([]byte) (vmcommon.AccountHandler, error) {
		return stateMock.NewAccountWrapMock(ia.AddressBytes()), nil
	}}
	require.Error(t, setBalanceToTrie(arg, ia))
}

func TestQualSP281COrdinaryGenesisDelegationMissingInput(t *testing.T) {
	arg := ArgsGenesisBlockCreator{Accounts: &stateMock.AccountsStub{}, ShardCoordinator: &mock.ShardCoordinatorMock{},
		AccountsParser: &mock.AccountsParserStub{}, SmartContractParser: &mock.SmartContractParserStub{}}
	_, txs, err := executeDelegation(&genesisProcessors{txProcessor: &testscommon.TxProcessorStub{}}, arg, nil)
	require.ErrorIs(t, err, genesis.ErrNilNodesListSplitter)
	require.Nil(t, txs)
	require.ErrorIs(t, setInitialDataInHeader(&block.MetaBlock{}, arg, 0, 0, 0, nil), nodeProcess.ErrWrongTypeAssertion)
}

func TestQualSP281COrdinaryGenesisHeaderInputsAreMandatory(t *testing.T) {
	g := &genesisBlockCreator{}
	require.ErrorIs(t, g.createHeaders(nil, nil, nil, nil, nil), genesis.ErrNilNodesSetup)
}

func TestQualSP281COrdinaryGenesisPriorStateReaderRefusals(t *testing.T) {
	// Invalid round configuration refuses construction before either processor can use state.
	for _, sid := range []uint32{0, core.MetachainShardId} {
		arg := ArgsGenesisBlockCreator{ShardCoordinator: &mock.ShardCoordinatorMock{NumOfShards: 2, SelfShardId: sid},
			importHandler: &updateMock.ImportHandlerStub{}}
		installed := make(map[uint32]update.HardForkBlockProcessor)
		err := createHardForkBlockProcessors(sid, []uint32{sid}, map[uint32]ArgsGenesisBlockCreator{sid: arg}, installed)
		require.ErrorContains(t, err, string(common.DisableAsyncCallV1Flag))
		require.Empty(t, installed)
	}
}

func TestQualSP281COrdinaryGenesisMetaMaterializationStoreRefusal(t *testing.T) {
	failure := errors.New("fixture output unavailable")
	arg := ArgsGenesisBlockCreator{
		Core:     &mock.CoreComponentsMock{Chain: "fixture", IntMarsh: &mock.MarshalizerMock{}},
		Accounts: &stateMock.AccountsStub{RecreateTrieCalled: func(common.RootHashHolder) error { return nil }},
		Data:     &mock.DataComponentsMock{Storage: &storageMock.ChainStorerStub{GetStorerCalled: func(dataRetriever.UnitType) (storage.Storer, error) { return nil, failure }}},
	}
	p := &updateMock.HardForkBlockProcessor{CreateBlockCalled: func(*block.Body, string, uint64, uint64, uint32) (data.HeaderHandler, error) {
		return &block.MetaBlock{}, nil
	}}
	h, addresses, indexing, err := createMetaGenesisBlockAfterHardFork(arg, &block.Body{}, p)
	require.ErrorIs(t, err, failure)
	require.Nil(t, h)
	require.Nil(t, addresses)
	require.Nil(t, indexing)
}
