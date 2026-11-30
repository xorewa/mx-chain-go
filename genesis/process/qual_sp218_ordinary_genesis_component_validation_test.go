package process

import (
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/genesis"
	"github.com/multiversx/mx-chain-go/genesis/mock"
	processMx "github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/testscommon"
	commonMock "github.com/multiversx/mx-chain-go/testscommon/common"
	dataMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/dblookupext"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/hashingMocks"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/stretchr/testify/require"
)

// Verify stock ordinary detached genesis-component initialization diagnostics.
// No network, execution, deployment or state mutation occurs.
func TestQualSP218OrdinaryGenesisComponentValidation(t *testing.T) {
	accounts := &stateMock.AccountsStub{}
	arg := ArgsGenesisBlockCreator{
		Accounts: accounts, AccountsProposal: accounts,
		Core:              &mock.CoreComponentsMock{IntMarsh: &mock.MarshalizerMock{}, Hash: &hashingMocks.HasherMock{}, AddrPubKeyConv: testscommon.NewPubkeyConverterMock(32)},
		Data:              &mock.DataComponentsMock{Storage: &storageMock.ChainStorerStub{}, DataPool: dataMock.NewPoolsHolderMock()},
		InitialNodesSetup: &mock.InitialNodesSetupHandlerStub{},
		Economics:         &economicsmocks.EconomicsHandlerMock{},
		ShardCoordinator:  &mock.ShardCoordinatorMock{NumOfShards: 2},
		AccountsParser:    &mock.AccountsParserStub{}, SmartContractParser: &mock.SmartContractParserStub{},
		GasSchedule:         &testscommon.GasScheduleNotifierMock{},
		TrieStorageManagers: map[string]common.StorageManager{},
		HistoryRepository:   &dblookupext.HistoryRepositoryStub{}, TxExecutionOrderHandler: &commonMock.TxExecutionOrderHandlerStub{},
		SystemSCConfig: config.SystemSmartContractsConfig{StakingSystemSCConfig: config.StakingSystemSCConfig{GenesisNodePrice: "5000"}},
		GenesisTime:    1234, GenesisRound: 17, GenesisNonce: 23, GenesisEpoch: 5, StartEpochNum: 6,
	}
	require.NoError(t, checkArgumentsForBlockCreator(arg))
	cases := []struct {
		name   string
		change func(*ArgsGenesisBlockCreator)
		want   error
	}{
		{"accounts", func(a *ArgsGenesisBlockCreator) { a.Accounts = nil }, processMx.ErrNilAccountsAdapter},
		{"proposal accounts", func(a *ArgsGenesisBlockCreator) { a.AccountsProposal = nil }, processMx.ErrNilAccountsAdapter},
		{"core", func(a *ArgsGenesisBlockCreator) { a.Core = nil }, processMx.ErrNilCoreComponentsHolder},
		{"data", func(a *ArgsGenesisBlockCreator) { a.Data = nil }, processMx.ErrNilDataComponentsHolder},
		{"converter", func(a *ArgsGenesisBlockCreator) { a.Core = &mock.CoreComponentsMock{} }, processMx.ErrNilPubkeyConverter},
		{"initial nodes", func(a *ArgsGenesisBlockCreator) { a.InitialNodesSetup = nil }, processMx.ErrNilNodesSetup},
		{"economics", func(a *ArgsGenesisBlockCreator) { a.Economics = nil }, processMx.ErrNilEconomicsData},
		{"shard coordinator", func(a *ArgsGenesisBlockCreator) { a.ShardCoordinator = nil }, processMx.ErrNilShardCoordinator},
		{"storage", func(a *ArgsGenesisBlockCreator) { a.Data = &mock.DataComponentsMock{} }, processMx.ErrNilStore},
		{"marshalizer", func(a *ArgsGenesisBlockCreator) {
			a.Core = &mock.CoreComponentsMock{AddrPubKeyConv: testscommon.NewPubkeyConverterMock(32)}
		}, processMx.ErrNilMarshalizer},
		{"hasher", func(a *ArgsGenesisBlockCreator) {
			a.Core = &mock.CoreComponentsMock{IntMarsh: &mock.MarshalizerMock{}, AddrPubKeyConv: testscommon.NewPubkeyConverterMock(32)}
		}, processMx.ErrNilHasher},
		{"pool", func(a *ArgsGenesisBlockCreator) {
			a.Data = &mock.DataComponentsMock{Storage: &storageMock.ChainStorerStub{}}
		}, processMx.ErrNilPoolsHolder},
		{"accounts parser", func(a *ArgsGenesisBlockCreator) { a.AccountsParser = nil }, genesis.ErrNilAccountsParser},
		{"gas schedule", func(a *ArgsGenesisBlockCreator) { a.GasSchedule = nil }, processMx.ErrNilGasSchedule},
		{"contract parser", func(a *ArgsGenesisBlockCreator) { a.SmartContractParser = nil }, genesis.ErrNilSmartContractParser},
		{"trie managers", func(a *ArgsGenesisBlockCreator) { a.TrieStorageManagers = nil }, genesis.ErrNilTrieStorageManager},
		{"history", func(a *ArgsGenesisBlockCreator) { a.HistoryRepository = nil }, processMx.ErrNilHistoryRepository},
		{"execution ordering", func(a *ArgsGenesisBlockCreator) { a.TxExecutionOrderHandler = nil }, processMx.ErrNilTxExecutionOrderHandler},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			changed := arg
			tc.change(&changed)
			require.ErrorIs(t, checkArgumentsForBlockCreator(changed), tc.want)
		})
	}
	require.NoError(t, checkArgumentsForBlockCreator(arg))
}
