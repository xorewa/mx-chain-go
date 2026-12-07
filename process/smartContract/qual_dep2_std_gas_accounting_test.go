package smartContract

import (
	"errors"
	"math"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func TestDep2StandardGasOutputAccounting(t *testing.T) {
	sc := &scProcessor{shardCoordinator: &mock.CoordinatorStub{ComputeIdCalled: func([]byte) uint32 { return 0 }}}
	tx := &transaction.Transaction{GasLimit: 100}
	for _, tc := range []struct {
		name                                                        string
		provided, locked, remaining, transfer, transferLocked, used uint64
		want                                                        error
	}{
		{"conserved", 60, 40, 25, 30, 15, 30, nil},
		{"excess output", 60, 40, 26, 30, 15, 30, process.ErrMoreGasConsumedThanProvided},
		{"total budget overflow", math.MaxUint64, 1, 0, 0, 0, 0, core.ErrAdditionOverflow},
		{"transfer sum overflow", 100, 0, 0, math.MaxUint64, 1, 0, core.ErrAdditionOverflow},
		{"remaining plus transfer overflow", 100, 0, math.MaxUint64, 1, 0, 0, core.ErrAdditionOverflow},
		{"remaining plus used overflow", 100, 0, math.MaxUint64, 0, 0, 1, core.ErrAdditionOverflow},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := &vmcommon.VMOutput{GasRemaining: tc.remaining, OutputAccounts: map[string]*vmcommon.OutputAccount{
				"ordinary": {GasUsed: tc.used, OutputTransfers: []vmcommon.OutputTransfer{{GasLimit: tc.transfer, GasLocked: tc.transferLocked}}},
			}}
			require.ErrorIs(t, sc.gasConsumedChecks(tx, tc.provided, tc.locked, out), tc.want)
		})
	}
}

func TestDep2StandardDeveloperGasBudgetRefusal(t *testing.T) {
	main := standardTokenContractAddress(1)
	child := standardTokenContractAddress(2)
	tx := &transaction.Transaction{RcvAddr: main, GasLimit: 100, GasPrice: 1}
	failure := errors.New("ordinary account read unavailable")
	for _, tc := range []struct {
		name               string
		transfers          []vmcommon.OutputTransfer
		childUsed, moveGas uint64
		want               error
		wantLoads          int
	}{
		{"addition of child transfers", []vmcommon.OutputTransfer{{GasLimit: math.MaxUint64}, {GasLimit: 1}}, 0, 0, core.ErrAdditionOverflow, 0},
		{"addition of locked gas", []vmcommon.OutputTransfer{{GasLimit: math.MaxUint64, GasLocked: 1}}, 0, 0, core.ErrAdditionOverflow, 0},
		{"child transfer exceeds budget", []vmcommon.OutputTransfer{{GasLimit: 101}}, 0, 0, core.ErrSubtractionOverflow, 0},
		{"child consumed exceeds remaining budget", []vmcommon.OutputTransfer{{GasLimit: 30}}, 71, 0, core.ErrSubtractionOverflow, 0},
		{"base fee exceeds budget", nil, 0, 101, core.ErrSubtractionOverflow, 0},
		{"main reward storage unavailable", nil, 0, 10, failure, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := createMockSmartContractProcessorArguments()
			args.EnableEpochsHandler = enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.SCDeployFlag)
			args.ShardCoordinator = &mock.CoordinatorStub{ComputeIdCalled: func([]byte) uint32 { return 0 }}
			loads, saves := 0, 0
			args.AccountsDB = &stateMock.AccountsStub{
				LoadAccountCalled: func(address []byte) (vmcommon.AccountHandler, error) {
					loads++
					require.Equal(t, main, address)
					return nil, failure
				},
				SaveAccountCalled: func(vmcommon.AccountHandler) error { saves++; return nil },
			}
			args.EconomicsFee = &economicsmocks.EconomicsHandlerMock{
				ComputeGasLimitCalled: func(data.TransactionWithFeeHandler) uint64 { return tc.moveGas },
				ComputeFeeForProcessingCalled: func(tx data.TransactionWithFeeHandler, gas uint64) *big.Int {
					return core.SafeMul(tx.GetGasPrice(), gas)
				},
				DeveloperPercentageCalled: func() float64 { return 0.1 },
			}
			sc, err := NewSmartContractProcessor(args)
			require.NoError(t, err)
			out := &vmcommon.VMOutput{OutputAccounts: map[string]*vmcommon.OutputAccount{
				string(child): {Address: child, GasUsed: tc.childUsed, OutputTransfers: tc.transfers},
			}}
			require.ErrorIs(t, sc.updateDeveloperRewardsV2(tx, out, 0), tc.want)
			require.Equal(t, tc.wantLoads, loads)
			require.Zero(t, saves)
		})
	}
}
