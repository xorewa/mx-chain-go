package processorV2

import (
	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
	"math/big"
	"testing"
)

func TestQualSP218Z4ContOrdinaryV2RewardAllocation(t *testing.T) {
	mainAddress, secondaryAddress := make([]byte, 32), make([]byte, 32)
	mainAddress[8], mainAddress[31] = 5, 11
	secondaryAddress[8], secondaryAddress[31] = 5, 12
	require.True(t, core.IsSmartContractAddress(mainAddress))
	require.True(t, core.IsSmartContractAddress(secondaryAddress))
	main, secondary := createAccount(mainAddress), createAccount(secondaryAddress)
	accounts := map[string]state.UserAccountHandler{string(mainAddress): main, string(secondaryAddress): secondary}
	saved := make(map[string]int)
	sc := &scProcessor{
		shardCoordinator: mock.NewMultiShardsCoordinatorMock(2),
		economicsFee: &economicsmocks.EconomicsHandlerMock{
			DeveloperPercentageCalled: func() float64 { return 0.25 },
			ComputeGasLimitCalled:     func(data.TransactionWithFeeHandler) uint64 { return 10 },
			ComputeFeeForProcessingCalled: func(tx data.TransactionWithFeeHandler, gas uint64) *big.Int {
				return core.SafeMul(tx.GetGasPrice(), gas)
			},
		},
		accounts: &stateMock.AccountsStub{
			LoadAccountCalled: func(addr []byte) (vmcommon.AccountHandler, error) {
				account := accounts[string(addr)]
				require.NotNil(t, account)
				return account, nil
			},
			SaveAccountCalled: func(acc vmcommon.AccountHandler) error { saved[string(acc.AddressBytes())]++; return nil },
		},
	}
	tx := &transaction.Transaction{SndAddr: make([]byte, 32), RcvAddr: mainAddress, GasLimit: 200, GasPrice: 4}
	tx.SndAddr[0] = 1
	output := &vmcommon.VMOutput{GasRemaining: 30, OutputAccounts: map[string]*vmcommon.OutputAccount{
		string(mainAddress):      {Address: mainAddress},
		string(secondaryAddress): {Address: secondaryAddress, GasUsed: 20, OutputTransfers: []vmcommon.OutputTransfer{{GasLimit: 15, GasLocked: 5}}},
	}}
	require.NoError(t, sc.updateDeveloperRewards(tx, output, 5))
	// (200-30-5-15-5-20-10) * 4 * 25%
	require.Equal(t, big.NewInt(115), main.GetDeveloperReward())
	require.Equal(t, big.NewInt(20), secondary.GetDeveloperReward())
	require.Equal(t, map[string]int{string(mainAddress): 1, string(secondaryAddress): 1}, saved)
}
