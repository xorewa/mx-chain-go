package txsFee

import (
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/integrationTests"
	"github.com/multiversx/mx-chain-go/integrationTests/vm"
	"github.com/multiversx/mx-chain-go/integrationTests/vm/txsFee/utils"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// LEAD 69 (Lane S, MEASUREMENT, test only): where an ORDINARY cross-shard
// asynchronous call's gas refund goes after its callback, on unmodified
// upstream code. No system contract upstream sends an asynchronous call
// (vm/systemSmartContracts eei.Transfer is a DirectCall), so the ordinary
// analogue is upstream's own contract-to-contract test, TestAsyncCallShouldWork
// of multiShard/asyncCall_test.go, copied unchanged up to its end (this file
// lives in txsFee, a listed DRWA package; only the package and the two
// contract paths, relative to it, differ); then the results the
// callback's processing produced are logged and their receiver pinned.
// The rule read: processorV2/processV2.go L2742-2745 (upstream 5123176d1f
// L2667-2670): a refund goes to the transaction's sender, after an
// AsynchronousCallBack to the callback's receiver.
func TestQualLEAD69OrdinaryAsyncCallbackRefundReceiver(t *testing.T) {
	if testing.Short() {
		t.Skip("this is not a short test")
	}

	enableEpochs := config.EnableEpochs{
		DynamicGasCostForDataTrieStorageLoadEnableEpoch: integrationTests.UnreachableEpoch,
	}

	testContextFirstContract, err := vm.CreatePreparedTxProcessorWithVMsMultiShard(0, enableEpochs, 1)
	require.Nil(t, err)
	defer testContextFirstContract.Close()

	testContextSecondContract, err := vm.CreatePreparedTxProcessorWithVMsMultiShard(1, enableEpochs, 1)
	require.Nil(t, err)
	defer testContextSecondContract.Close()

	testContextSender, err := vm.CreatePreparedTxProcessorWithVMsMultiShard(2, enableEpochs, 1)
	require.Nil(t, err)
	defer testContextSender.Close()

	firstContractOwner := []byte("12345678901234567890123456789010")
	require.Equal(t, uint32(0), testContextSender.ShardCoordinator.ComputeId(firstContractOwner))

	secondContractOwner := []byte("12345678901234567890123456789011")
	require.Equal(t, uint32(1), testContextSender.ShardCoordinator.ComputeId(secondContractOwner))

	senderAddr := []byte("12345678901234567890123456789032")
	require.Equal(t, uint32(2), testContextSender.ShardCoordinator.ComputeId(senderAddr))

	egldBalance := big.NewInt(1000000000)

	_, _ = vm.CreateAccount(testContextSender.Accounts, senderAddr, 0, egldBalance)
	_, _ = vm.CreateAccount(testContextFirstContract.Accounts, firstContractOwner, 0, egldBalance)
	_, _ = vm.CreateAccount(testContextSecondContract.Accounts, secondContractOwner, 0, egldBalance)

	gasPrice := uint64(10)
	deployGasLimit := uint64(50000)
	firstAccount, _ := testContextFirstContract.Accounts.LoadAccount(firstContractOwner)

	pathToContract := "testdata/first/output/first.wasm"
	firstScAddress := utils.DoDeploySecond(t, testContextFirstContract, pathToContract, firstAccount, gasPrice, deployGasLimit, nil, big.NewInt(50))

	args := [][]byte{[]byte(hex.EncodeToString(firstScAddress))}
	secondAccount, _ := testContextSecondContract.Accounts.LoadAccount(secondContractOwner)
	pathToContract = "testdata/second/output/async.wasm"
	secondSCAddress := utils.DoDeploySecond(t, testContextSecondContract, pathToContract, secondAccount, gasPrice, deployGasLimit, args, big.NewInt(50))

	utils.CleanAccumulatedIntermediateTransactions(t, testContextFirstContract)
	utils.CleanAccumulatedIntermediateTransactions(t, testContextSecondContract)

	testContextFirstContract.TxFeeHandler.CreateBlockStarted(getZeroGasAndFees())
	testContextSecondContract.TxFeeHandler.CreateBlockStarted(getZeroGasAndFees())

	gasLimit := uint64(5000000)
	tx := vm.CreateTransaction(0, big.NewInt(0), senderAddr, secondSCAddress, gasPrice, gasLimit, []byte("doSomething"))

	// execute on the sender shard
	retCode, err := testContextSender.TxProcessor.ProcessTransaction(tx)
	require.Equal(t, vmcommon.Ok, retCode)
	require.Nil(t, err)

	require.Equal(t, big.NewInt(120), testContextSender.TxFeeHandler.GetAccumulatedFees())

	utils.TestAccount(t, testContextSender.Accounts, senderAddr, 1, big.NewInt(950000000))

	// execute on the destination shard
	retCode, err = testContextSecondContract.TxProcessor.ProcessTransaction(tx)
	require.Equal(t, vmcommon.Ok, retCode)
	require.Nil(t, err)

	require.Equal(t, big.NewInt(3830), testContextSecondContract.TxFeeHandler.GetAccumulatedFees())
	require.Equal(t, big.NewInt(383), testContextSecondContract.TxFeeHandler.GetDeveloperFees())

	intermediateTxs := testContextSecondContract.GetIntermediateTransactions(t)

	// execute async call first contract shard
	scr := intermediateTxs[0]
	utils.ProcessSCRResult(t, testContextFirstContract, scr, vmcommon.Ok, nil)

	res := vm.GetIntValueFromSC(nil, testContextFirstContract.Accounts, firstScAddress, "numCalled")
	require.Equal(t, big.NewInt(1), res)

	require.Equal(t, big.NewInt(158400), testContextFirstContract.TxFeeHandler.GetAccumulatedFees())
	require.Equal(t, big.NewInt(15840), testContextFirstContract.TxFeeHandler.GetDeveloperFees())

	intermediateTxs = testContextFirstContract.GetIntermediateTransactions(t)
	require.NotNil(t, intermediateTxs)

	testContextSecondContract.TxFeeHandler.CreateBlockStarted(getZeroGasAndFees())
	scr = intermediateTxs[0]
	t.Logf("LEAD69 the callback: rcv=%s snd=%s calltype? gas=%d data=%.60q", hex.EncodeToString(scr.GetRcvAddr()), hex.EncodeToString(scr.GetSndAddr()), scr.GetGasLimit(), scr.GetData())
	balance := func(ctx *vm.VMTestContext, address []byte) *big.Int {
		account, loadErr := ctx.Accounts.LoadAccount(address)
		require.NoError(t, loadErr)
		return account.(interface{ GetBalance() *big.Int }).GetBalance()
	}
	secondBefore := balance(testContextSecondContract, secondSCAddress)
	utils.CleanAccumulatedIntermediateTransactions(t, testContextSecondContract)
	utils.ProcessSCRResult(t, testContextSecondContract, scr, vmcommon.Ok, nil)
	secondAfter := balance(testContextSecondContract, secondSCAddress)
	t.Logf("LEAD69 second contract balance %s -> %s; callback fees %s", secondBefore, secondAfter, testContextSecondContract.TxFeeHandler.GetAccumulatedFees())
	require.Equal(t, secondBefore, secondAfter, "MEASURED: nothing credited to the calling contract")
	require.Zero(t, new(big.Int).Mul(big.NewInt(int64(scr.GetGasLimit())), big.NewInt(int64(gasPrice))).Cmp(testContextSecondContract.TxFeeHandler.GetAccumulatedFees()),
		"MEASURED: the callback's whole gas is the fee")

	require.Equal(t, big.NewInt(49837650), testContextSecondContract.TxFeeHandler.GetAccumulatedFees())
	require.Equal(t, big.NewInt(4983765), testContextSecondContract.TxFeeHandler.GetDeveloperFees())

	intermediateTxs = testContextSecondContract.GetIntermediateTransactions(t)
	require.NotNil(t, intermediateTxs)
	refunds := 0
	for _, result := range intermediateTxs {
		t.Logf("LEAD69 after the callback: rcv=%s snd=%s value=%s gas=%d data=%q", hex.EncodeToString(result.GetRcvAddr()), hex.EncodeToString(result.GetSndAddr()),
			result.GetValue(), result.GetGasLimit(), result.GetData())
		if result.GetValue().Sign() > 0 {
			refunds++
			require.Equal(t, secondSCAddress, result.GetRcvAddr(), "MEASURED: the refund goes to the contract that made the async call (the callback's receiver)")
			require.NotEqual(t, senderAddr, result.GetRcvAddr(), "MEASURED: not to the original transaction's sender")
		}
	}
	t.Logf("LEAD69 sender=%s first=%s second=%s refunds=%d", hex.EncodeToString(senderAddr), hex.EncodeToString(firstScAddress), hex.EncodeToString(secondSCAddress), refunds)
	t.Logf("LEAD69 refunds after the callback: %d", refunds)
	require.Zero(t, refunds, "MEASURED: no refund result after the ordinary callback - none to the original sender")
	for _, result := range intermediateTxs {
		require.NotEqual(t, senderAddr, result.GetRcvAddr(), "MEASURED: nothing to the original transaction's sender")
	}
}
