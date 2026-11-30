package process

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/genesis/mock"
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

// An ordinary constructor and its empty header path on detached holders. No
// VM, native deployment, installed chain state or transaction is involved.
func TestQualSP218OrdinaryGenesisConstructor(t *testing.T) {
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
	holder, err := NewGenesisBlockCreator(arg)
	require.NoError(t, err)
	require.NotNil(t, holder)
	require.Equal(t, big.NewInt(5000), holder.arg.GenesisNodePrice)
	require.Empty(t, holder.GetIndexingData())
	headers, err := holder.CreateGenesisBlocks()
	require.NoError(t, err)
	require.Len(t, headers, 3)
	for _, header := range headers {
		require.Equal(t, uint64(17), header.GetRound())
		require.Equal(t, uint64(23), header.GetNonce())
		require.Equal(t, uint32(5), header.GetEpoch())
		require.Equal(t, uint64(1234), header.GetTimeStamp())
	}
}
