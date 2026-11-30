package smartContract

import (
	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	enableEpochsHandlerMock "github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
	"math/big"
	"testing"
)

func TestQualSP218Z4R39OrdinaryDeveloperRewardAccounting(t *testing.T) {
	for _, modern := range []bool{false, true} {
		name := "legacy"
		if modern {
			name = "trimmed"
		}
		t.Run(name, func(t *testing.T) {
			address := make([]byte, 32)
			address[8], address[31] = 5, 36
			require.True(t, core.IsSmartContractAddress(address))
			account := createAccount(address)
			saves := 0
			epochs := enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
			if modern {
				epochs = enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.StakingV2FlagAfterEpoch)
			}
			sc := &scProcessor{
				shardCoordinator:    mock.NewMultiShardsCoordinatorMock(2),
				enableEpochsHandler: epochs,
				economicsFee:        &economicsmocks.EconomicsHandlerMock{DeveloperPercentageCalled: func() float64 { return 0.25 }},
				accounts: &stateMock.AccountsStub{
					LoadAccountCalled: func(addr []byte) (vmcommon.AccountHandler, error) {
						require.Equal(t, address, addr)
						return account, nil
					},
					SaveAccountCalled: func(saved vmcommon.AccountHandler) error { require.Same(t, account, saved); saves++; return nil },
				},
			}
			require.NoError(t, sc.addToDevRewardsV1(address, 40, 10))
			require.Equal(t, big.NewInt(100), account.GetDeveloperReward())
			require.NoError(t, sc.addToDevRewardsV1(address, 12, 10))
			require.Equal(t, big.NewInt(130), account.GetDeveloperReward())
			require.Equal(t, 2, saves)
		})
	}
}

// Verify ordinary per-contract reward allocation after successful calls to two
// local contracts, with explicit fees, transfer gas and reserved VM remainder.
func TestQualSP218Z4R39OrdinaryRewardAllocation(t *testing.T) {
	for _, modern := range []bool{false, true} {
		name := "legacy"
		if modern {
			name = "modern"
		}
		t.Run(name, func(t *testing.T) {
			mainAddress, secondaryAddress := make([]byte, 32), make([]byte, 32)
			mainAddress[8], mainAddress[31] = 5, 11
			secondaryAddress[8], secondaryAddress[31] = 5, 12
			require.True(t, core.IsSmartContractAddress(mainAddress))
			require.True(t, core.IsSmartContractAddress(secondaryAddress))
			main, secondary := createAccount(mainAddress), createAccount(secondaryAddress)
			accounts := map[string]state.UserAccountHandler{string(mainAddress): main, string(secondaryAddress): secondary}
			saved := make(map[string]int)
			sc := &scProcessor{
				shardCoordinator:    mock.NewMultiShardsCoordinatorMock(2),
				enableEpochsHandler: enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.SCDeployFlag, common.StakingV2FlagAfterEpoch),
				economicsFee: &economicsmocks.EconomicsHandlerMock{
					DeveloperPercentageCalled: func() float64 { return 0.25 },
					ComputeGasLimitCalled:     func(data.TransactionWithFeeHandler) uint64 { return 10 },
					ComputeFeeForProcessingCalled: func(tx data.TransactionWithFeeHandler, gas uint64) *big.Int {
						return core.SafeMul(tx.GetGasPrice(), gas)
					},
				},
				accounts: &stateMock.AccountsStub{
					LoadAccountCalled: func(addr []byte) (vmcommon.AccountHandler, error) {
						acc := accounts[string(addr)]
						require.NotNil(t, acc)
						return acc, nil
					},
					SaveAccountCalled: func(acc vmcommon.AccountHandler) error { saved[string(acc.AddressBytes())]++; return nil },
				},
			}
			tx := &transaction.Transaction{SndAddr: make([]byte, 32), RcvAddr: mainAddress, GasLimit: 200, GasPrice: 4}
			tx.SndAddr[0] = 1
			vmOutput := &vmcommon.VMOutput{GasRemaining: 30, OutputAccounts: map[string]*vmcommon.OutputAccount{
				string(mainAddress):      {Address: mainAddress},
				string(secondaryAddress): {Address: secondaryAddress, GasUsed: 20, OutputTransfers: []vmcommon.OutputTransfer{{GasLimit: 15, GasLocked: 5}}},
			}}
			if modern {
				require.NoError(t, sc.updateDeveloperRewardsV2(tx, vmOutput, 5))
				// (200-30-5-15-5-20-10) * 4 * 25%
				require.Equal(t, big.NewInt(115), main.GetDeveloperReward())
			} else {
				require.NoError(t, sc.updateDeveloperRewardsV1(tx, vmOutput, 5))
				// (200-30-5-15-20) * 4 * 25%
				require.Equal(t, big.NewInt(130), main.GetDeveloperReward())
			}
			require.Equal(t, big.NewInt(20), secondary.GetDeveloperReward())
			require.Equal(t, map[string]int{string(mainAddress): 1, string(secondaryAddress): 1}, saved)
		})
	}
}
