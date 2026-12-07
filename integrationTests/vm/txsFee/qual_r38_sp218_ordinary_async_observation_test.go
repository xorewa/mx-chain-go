package txsFee

import (
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/integrationTests"
	"github.com/multiversx/mx-chain-go/integrationTests/vm"
	"github.com/multiversx/mx-chain-go/integrationTests/vm/txsFee/utils"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Use the same stock async application and process owner as
// TestAsyncESDTCallShouldWork, with a separately comparable ordinary
// account/token projection and ordered native outputs. No DRWA route or
// consensus receipt is asserted; SS-02 retains its WASM race limitation.
func TestQualR38SP218OrdinaryAsyncObservation(t *testing.T) {
	ctx, err := vm.CreatePreparedTxProcessorWithVMs(config.EnableEpochs{
		DynamicGasCostForDataTrieStorageLoadEnableEpoch: integrationTests.UnreachableEpoch,
	}, 1)
	require.NoError(t, err)
	defer ctx.Close()
	owner, sender, token := []byte("12345678901234567890123456789010"), []byte("12345678901234567890123456789012"), []byte("miiutoken")
	_, err = vm.CreateAccount(ctx.Accounts, owner, 0, big.NewInt(100000000))
	require.NoError(t, err)
	utils.CreateAccountWithESDTBalance(t, ctx.Accounts, sender, big.NewInt(100000000), token, 0, big.NewInt(100000000), uint32(core.Fungible))
	ownerAccount, err := ctx.Accounts.LoadAccount(owner)
	require.NoError(t, err)
	second := utils.DoDeploySecond(t, ctx, "../esdt/testdata/second-contract.wasm", ownerAccount, gasPrice, 50000,
		[][]byte{[]byte(hex.EncodeToString(token))}, new(big.Int))
	ownerAccount, err = ctx.Accounts.LoadAccount(owner)
	require.NoError(t, err)
	first := utils.DoDeploySecond(t, ctx, "../esdt/testdata/first-contract.wasm", ownerAccount, gasPrice, 50000,
		[][]byte{[]byte(hex.EncodeToString(token)), []byte(hex.EncodeToString(second))}, new(big.Int))
	_, err = ctx.Accounts.Commit()
	require.NoError(t, err)
	ctx.TxFeeHandler.CreateBlockStarted(getZeroGasAndFees())
	utils.CleanAccumulatedIntermediateTransactions(t, ctx)
	ctx.TxsLogsProcessor.Clean()
	pre := r38ObserveOrdinaryAccounts(t, ctx, token, owner, sender, first, second)
	tx := utils.CreateESDTTransferTx(0, sender, first, token, big.NewInt(5000), gasPrice, 500000)
	tx.Data = []byte(string(tx.Data) + "@" + hex.EncodeToString([]byte("transferToSecondContractHalf")))
	code, err := ctx.TxProcessor.ProcessTransaction(tx)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	_, err = ctx.Accounts.Commit()
	require.NoError(t, err)
	utils.CheckESDTBalance(t, ctx, sender, token, big.NewInt(99995000))
	utils.CheckESDTBalance(t, ctx, first, token, big.NewInt(2500))
	utils.CheckESDTBalance(t, ctx, second, token, big.NewInt(2500))
	utils.TestAccount(t, ctx.Accounts, sender, 1, big.NewInt(98223470))
	require.Equal(t, big.NewInt(1776530), ctx.TxFeeHandler.GetAccumulatedFees())
	observation := r38ObserveOrdinaryExecution(t, ctx, token, pre, code, owner, sender, first, second)
	if path := os.Getenv("R38_SP218_ASYNC_OBSERVATION"); path != "" {
		body, err := json.Marshal(observation)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(path, body, 0o600))
	}
}
