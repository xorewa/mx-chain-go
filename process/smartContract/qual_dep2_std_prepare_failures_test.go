package smartContract

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func TestDep2StandardCallPreparationUnavailable(t *testing.T) {
	sender, recipient := bytes.Repeat([]byte{1}, 32), standardTokenContractAddress(2)
	failure := errors.New("ordinary preparation unavailable")
	for _, mode := range []string{"economics", "hash", "storage"} {
		t.Run(mode, func(t *testing.T) {
			tx := &transaction.Transaction{SndAddr: sender, RcvAddr: recipient, Value: big.NewInt(3), GasLimit: 20, GasPrice: 1, Data: []byte("ordinaryFunction")}
			snd, dst := createAccount(sender), createAccount(recipient)
			require.NoError(t, snd.AddToBalance(big.NewInt(100)))
			args := createMockSmartContractProcessorArguments()
			args.EconomicsFee = &economicsmocks.EconomicsHandlerMock{CheckValidityTxValuesCalled: func(data.TransactionWithFeeHandler) error {
				if mode == "economics" {
					return failure
				}
				return nil
			}, ComputeTxFeeCalled: func(data.TransactionWithFeeHandler) *big.Int { return big.NewInt(20) }}
			args.Marshalizer = &mock.MarshalizerMock{Fail: mode == "hash"}
			saves := 0
			args.AccountsDB = &stateMock.AccountsStub{SaveAccountCalled: func(a vmcommon.AccountHandler) error {
				saves++
				require.Same(t, snd, a)
				return failure
			}}
			sc, err := NewSmartContractProcessor(args)
			require.NoError(t, err)
			_, input, hash, err := sc.prepareExecution(tx, snd, dst, false)
			require.Error(t, err)
			if mode != "hash" {
				require.ErrorIs(t, err, failure)
			}
			require.Nil(t, input)
			require.Nil(t, hash)
			if mode == "economics" {
				require.Equal(t, big.NewInt(100), snd.GetBalance())
			} else {
				require.Equal(t, big.NewInt(77), snd.GetBalance())
			}
			if mode == "storage" {
				require.Equal(t, 1, saves)
			} else {
				require.Zero(t, saves)
			}
			require.Zero(t, dst.GetBalance().Sign())
		})
	}
}
