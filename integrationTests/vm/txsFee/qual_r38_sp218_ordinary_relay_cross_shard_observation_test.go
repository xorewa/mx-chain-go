package txsFee

import (
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/integrationTests"
	"github.com/multiversx/mx-chain-go/integrationTests/vm"
	"github.com/multiversx/mx-chain-go/integrationTests/vm/txsFee/utils"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// An independently runnable ordinary projection of the stock native relay and
// two-shard processing fixtures. No protected token, authority or canonical
// block receipt is supplied by this component fixture. Both pins use identical
// ordinary prestates and the same input bytes; the later installed-world
// consumer must supply its own matched extended prestate and receipt owner.
func TestQualR38SP218OrdinaryRelayCrossShardObservation(t *testing.T) {
	token := []byte("miiutoken")
	observations := make([]map[string]interface{}, 0, 3)
	t.Run("legacy-relay", func(t *testing.T) {
		ctx, err := vm.CreatePreparedTxProcessorWithVMs(config.EnableEpochs{FixRelayedBaseCostEnableEpoch: 0,
			RelayedTransactionsV1V2DisableEpoch: integrationTests.UnreachableEpoch}, gasPriceModifier)
		require.NoError(t, err)
		defer ctx.Close()
		sender, receiver, relayer := []byte("12345678901234567890123456789012"), []byte("12345678901234567890123456789022"), []byte("12345678901234567890123456789033")
		utils.CreateAccountWithESDTBalance(t, ctx.Accounts, sender, new(big.Int), token, 0, big.NewInt(100000000), uint32(core.Fungible))
		_, err = vm.CreateAccount(ctx.Accounts, relayer, 0, big.NewInt(10000000))
		require.NoError(t, err)
		_, err = ctx.Accounts.Commit()
		require.NoError(t, err)
		pre := r38ObserveOrdinaryAccounts(t, ctx, token, sender, receiver, relayer)
		inner := utils.CreateESDTTransferTx(0, sender, receiver, token, big.NewInt(100), gasPrice, 40)
		relayData := integrationTests.PrepareRelayedTxDataV1(inner)
		tx := vm.CreateTransaction(0, inner.Value, relayer, sender, gasPrice, minGasLimit+40+uint64(len(relayData)), relayData)
		code, err := ctx.TxProcessor.ProcessTransaction(tx)
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, code)
		_, err = ctx.Accounts.Commit()
		require.NoError(t, err)
		utils.CheckESDTBalance(t, ctx, sender, token, big.NewInt(99999900))
		utils.CheckESDTBalance(t, ctx, receiver, token, big.NewInt(100))
		utils.TestAccount(t, ctx.Accounts, sender, 1, new(big.Int))
		utils.TestAccount(t, ctx.Accounts, relayer, 1, big.NewInt(9997299))
		require.Equal(t, big.NewInt(2701), ctx.TxFeeHandler.GetAccumulatedFees())
		observations = append(observations, r38ObserveOrdinaryExecution(t, ctx, token, pre, code, sender, receiver, relayer))
	})
	t.Run("cross-shard-original", func(t *testing.T) {
		src, err := vm.CreatePreparedTxProcessorWithVMsMultiShard(0, config.EnableEpochs{}, 1)
		require.NoError(t, err)
		defer src.Close()
		dst, err := vm.CreatePreparedTxProcessorWithVMsMultiShard(1, config.EnableEpochs{}, 1)
		require.NoError(t, err)
		defer dst.Close()
		sender, receiver := []byte("12345678901234567890123456789010"), []byte("12345678901234567890123456789011")
		require.Equal(t, uint32(0), src.ShardCoordinator.ComputeId(sender))
		require.Equal(t, uint32(1), dst.ShardCoordinator.ComputeId(receiver))
		utils.CreateAccountWithESDTBalance(t, src.Accounts, sender, big.NewInt(100000000), token, 0, big.NewInt(100000000), uint32(core.Fungible))
		_, err = src.Accounts.Commit()
		require.NoError(t, err)
		_, err = dst.Accounts.Commit()
		require.NoError(t, err)
		preSrc, preDst := r38ObserveOrdinaryAccounts(t, src, token, sender), r38ObserveOrdinaryAccounts(t, dst, token, receiver)
		tx := utils.CreateESDTTransferTx(0, sender, receiver, token, big.NewInt(100), 10, 40)
		code, err := src.TxProcessor.ProcessTransaction(tx)
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, code)
		_, err = src.Accounts.Commit()
		require.NoError(t, err)
		utils.CheckESDTBalance(t, src, sender, token, big.NewInt(99999900))
		require.Equal(t, big.NewInt(360), src.TxFeeHandler.GetAccumulatedFees())
		observations = append(observations, r38ObserveOrdinaryExecution(t, src, token, preSrc, code, sender))
		// Deliver the unchanged ordinary original only after the native source debit.
		code, err = dst.TxProcessor.ProcessTransaction(tx)
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, code)
		_, err = dst.Accounts.Commit()
		require.NoError(t, err)
		utils.CheckESDTBalance(t, dst, receiver, token, big.NewInt(100))
		observations = append(observations, r38ObserveOrdinaryExecution(t, dst, token, preDst, code, receiver))
	})
	require.Len(t, observations, 3)
	if path := os.Getenv("R38_SP218_RELAY_CROSS_OBSERVATION"); path != "" {
		body, err := json.Marshal(observations)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(path, body, 0o600))
	}
}

func r38ObserveOrdinaryAccounts(t *testing.T, ctx *vm.VMTestContext, token []byte, addresses ...[]byte) []map[string]interface{} {
	t.Helper()
	out := make([]map[string]interface{}, 0, len(addresses))
	for _, address := range addresses {
		item := map[string]interface{}{"address": address}
		account, err := ctx.Accounts.GetExistingAccount(address)
		if err == state.ErrAccNotFound {
			item["exists"] = false
		} else {
			require.NoError(t, err)
			user := account.(state.UserAccountHandler)
			value, err := ctx.BlockchainHook.GetESDTToken(address, token, 0)
			require.NoError(t, err)
			encoded, err := ctx.Marshalizer.Marshal(value)
			require.NoError(t, err)
			item["exists"], item["balance"], item["nonce"] = true, user.GetBalance().String(), user.GetNonce()
			item["token_value"], item["token_bytes"] = value.Value.String(), encoded
		}
		out = append(out, item)
	}
	return out
}
func r38ObserveOrdinaryExecution(t *testing.T, ctx *vm.VMTestContext, token []byte, pre []map[string]interface{}, code vmcommon.ReturnCode, addresses ...[]byte) map[string]interface{} {
	t.Helper()
	after := r38ObserveOrdinaryAccounts(t, ctx, token, addresses...)
	deltas := make([]map[string]interface{}, 0, len(after))
	for i, a := range after {
		delta := map[string]interface{}{"address": a["address"], "exists_before": pre[i]["exists"], "exists_after": a["exists"]}
		for _, field := range []string{"balance", "token_value"} {
			before, post := new(big.Int), new(big.Int)
			if pre[i]["exists"] == true {
				_, ok := before.SetString(pre[i][field].(string), 10)
				require.True(t, ok)
			}
			if a["exists"] == true {
				_, ok := post.SetString(a[field].(string), 10)
				require.True(t, ok)
			}
			delta[field] = post.Sub(post, before).String()
		}
		deltas = append(deltas, delta)
	}
	intermediate := make([]map[string]interface{}, 0)
	for _, item := range ctx.GetIntermediateTransactions(t) {
		raw, err := ctx.Marshalizer.Marshal(item)
		require.NoError(t, err)
		intermediate = append(intermediate, map[string]interface{}{"type": fmt.Sprintf("%T", item), "bytes": raw})
	}
	logs := make([]map[string]interface{}, 0)
	for _, entry := range ctx.TxsLogsProcessor.GetAllCurrentLogs() {
		log := entry.GetLogHandler()
		events := make([]map[string]interface{}, 0)
		for _, event := range log.GetLogEvents() {
			events = append(events, map[string]interface{}{"address": event.GetAddress(), "identifier": event.GetIdentifier(), "topics": event.GetTopics(), "data": event.GetData()})
		}
		logs = append(logs, map[string]interface{}{"hash": []byte(entry.GetTxHash()), "address": log.GetAddress(), "events": events})
	}
	return map[string]interface{}{"pre": pre, "post": after, "delta": deltas, "code": code, "error": nil,
		"fee": ctx.TxFeeHandler.GetAccumulatedFees().String(), "gas_remaining": ctx.GetGasRemaining(), "intermediate": intermediate, "logs": logs}
}
