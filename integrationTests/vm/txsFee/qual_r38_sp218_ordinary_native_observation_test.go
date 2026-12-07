package txsFee

import (
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/integrationTests/vm"
	"github.com/multiversx/mx-chain-go/integrationTests/vm/txsFee/utils"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// These ordinary success cases use the stock VM test context. The observation
// is a local execution projection, not a consensus receipt or installed-world
// claim. Identical fixture bytes can run against the pinned upstream module.
func TestQualR38SP218OrdinaryNativeObservation(t *testing.T) {
	observations := make([]json.RawMessage, 0, 3)
	for _, kind := range []string{"balance", "fungible", "multi"} {
		t.Run(kind, func(t *testing.T) {
			ctx, err := vm.CreatePreparedTxProcessorWithVMs(config.EnableEpochs{}, 1)
			require.NoError(t, err)
			defer ctx.Close()
			sender := []byte("12345678901234567890123456789012")
			receiver := []byte("12345678901234567890123456789022")
			token := []byte("miiutoken")
			secondToken := []byte("SCND-123456")
			var tx *transaction.Transaction
			var senderBalance, receiverBalance, fee int64
			if kind == "balance" {
				_, err = vm.CreateAccount(ctx.Accounts, sender, 0, big.NewInt(10000))
				require.NoError(t, err)
				tx = vm.CreateTransaction(0, big.NewInt(100), sender, receiver, 10, 100, []byte("aaaa"))
				senderBalance, receiverBalance, fee = 9850, 100, 50
			} else if kind == "fungible" {
				utils.CreateAccountWithESDTBalance(t, ctx.Accounts, sender, big.NewInt(100000000), token, 0, big.NewInt(100000000), uint32(core.Fungible))
				tx = utils.CreateESDTTransferTx(0, sender, receiver, token, big.NewInt(100), 10, 40)
				senderBalance, receiverBalance, fee = 99999640, 0, 360
			} else {
				token = []byte("MIIU-123456")
				utils.CreateAccountWithESDTBalance(t, ctx.Accounts, sender, big.NewInt(100000000), token, 0, big.NewInt(100000000), uint32(core.Fungible))
				utils.CreateAccountWithESDTBalance(t, ctx.Accounts, sender, big.NewInt(0), secondToken, 0, big.NewInt(100000000), uint32(core.Fungible))
				tx = utils.CreateMultiTransferTX(0, sender, receiver, 10, 4000,
					&utils.TransferESDTData{Token: token, Value: big.NewInt(100)},
					&utils.TransferESDTData{Token: secondToken, Value: big.NewInt(200)})
				senderBalance, receiverBalance, fee = 99960000, 0, 40000
			}
			preRoot, err := ctx.Accounts.Commit()
			require.NoError(t, err)
			preRoot = append([]byte(nil), preRoot...)
			preAccounts := make([]map[string]interface{}, 0, 2)
			for _, address := range [][]byte{sender, receiver} {
				account, err := ctx.Accounts.GetExistingAccount(address)
				if err == state.ErrAccNotFound {
					preAccounts = append(preAccounts, map[string]interface{}{"address": address, "exists": false})
					continue
				}
				require.NoError(t, err)
				user := account.(state.UserAccountHandler)
				item := map[string]interface{}{"address": address, "exists": true, "balance": user.GetBalance().String(), "nonce": user.GetNonce()}
				if kind != "balance" {
					value, err := ctx.BlockchainHook.GetESDTToken(address, token, 0)
					require.NoError(t, err)
					item["token_balance"] = value.Value.String()
				}
				if kind == "multi" {
					value, err := ctx.BlockchainHook.GetESDTToken(address, secondToken, 0)
					require.NoError(t, err)
					item["second_token_balance"] = value.Value.String()
				}
				preAccounts = append(preAccounts, item)
			}
			require.Equal(t, true, preAccounts[0]["exists"])
			require.Equal(t, false, preAccounts[1]["exists"])
			require.Equal(t, uint64(0), preAccounts[0]["nonce"])
			if kind == "balance" {
				require.Equal(t, "10000", preAccounts[0]["balance"])
			} else {
				require.Equal(t, "100000000", preAccounts[0]["balance"])
				require.Equal(t, "100000000", preAccounts[0]["token_balance"])
			}
			if kind == "multi" {
				require.Equal(t, "100000000", preAccounts[0]["second_token_balance"])
			}
			result, err := ctx.TxProcessor.ProcessTransaction(tx)
			require.NoError(t, err)
			require.Equal(t, vmcommon.Ok, result)
			root, err := ctx.Accounts.Commit()
			require.NoError(t, err)
			vm.TestAccount(t, ctx.Accounts, sender, 1, big.NewInt(senderBalance))
			vm.TestAccount(t, ctx.Accounts, receiver, 0, big.NewInt(receiverBalance))
			require.Equal(t, big.NewInt(fee), ctx.TxFeeHandler.GetAccumulatedFees())

			accounts := make([]map[string]interface{}, 0, 2)
			for _, address := range [][]byte{sender, receiver} {
				account, err := ctx.Accounts.LoadAccount(address)
				require.NoError(t, err)
				user := account.(state.UserAccountHandler)
				item := map[string]interface{}{"address": address, "balance": user.GetBalance().String(), "nonce": user.GetNonce()}
				if kind != "balance" {
					value, err := ctx.BlockchainHook.GetESDTToken(address, token, 0)
					require.NoError(t, err)
					item["token_balance"] = value.Value.String()
				}
				if kind == "multi" {
					value, err := ctx.BlockchainHook.GetESDTToken(address, secondToken, 0)
					require.NoError(t, err)
					item["second_token_balance"] = value.Value.String()
				}
				accounts = append(accounts, item)
			}
			if kind != "balance" {
				require.Equal(t, "99999900", accounts[0]["token_balance"])
				require.Equal(t, "100", accounts[1]["token_balance"])
			}
			if kind == "multi" {
				require.NoError(t, ctx.GetCompositeTestError())
				require.Equal(t, "99999800", accounts[0]["second_token_balance"])
				require.Equal(t, "200", accounts[1]["second_token_balance"])
			}
			// Use the actual captured values. The receiver is explicitly absent in
			// prestate, so its positive holdings are all newly created in this fixture.
			delta := make([]map[string]interface{}, 0, 2)
			for index, after := range accounts {
				before := preAccounts[index]
				change := map[string]interface{}{"address": after["address"], "created": before["exists"] == false}
				for _, field := range []string{"balance", "token_balance", "second_token_balance"} {
					value, present := after[field]
					if !present {
						continue
					}
					post, ok := new(big.Int).SetString(value.(string), 10)
					require.True(t, ok)
					pre := big.NewInt(0)
					if before["exists"] == true {
						pre, ok = new(big.Int).SetString(before[field].(string), 10)
						require.True(t, ok)
					}
					change[field] = post.Sub(post, pre).String()
				}
				delta = append(delta, change)
			}
			wantDebit := -fee
			if kind == "balance" {
				wantDebit -= 100
			}
			require.Equal(t, big.NewInt(wantDebit).String(), delta[0]["balance"])
			require.Equal(t, big.NewInt(receiverBalance).String(), delta[1]["balance"])
			if kind != "balance" {
				require.Equal(t, "-100", delta[0]["token_balance"])
				require.Equal(t, "100", delta[1]["token_balance"])
			}
			if kind == "multi" {
				require.Equal(t, "-200", delta[0]["second_token_balance"])
				require.Equal(t, "200", delta[1]["second_token_balance"])
			}
			intermediate := make([]map[string]interface{}, 0)
			for _, output := range ctx.GetIntermediateTransactions(t) {
				encoded, err := ctx.Marshalizer.Marshal(output)
				require.NoError(t, err)
				intermediate = append(intermediate, map[string]interface{}{"type": fmt.Sprintf("%T", output), "bytes": encoded})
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
			// Each fresh context executes exactly one transaction; event order and
			// returned intermediate order are preserved, not sorted or filtered.
			observation, err := json.Marshal(map[string]interface{}{
				"case": kind, "pre_root": preRoot, "post_root": root, "result": result,
				"error": nil, "fee": ctx.TxFeeHandler.GetAccumulatedFees().String(), "gas_remaining": ctx.GetGasRemaining(),
				"pre_accounts": preAccounts, "accounts": accounts, "ordinary_delta": delta, "intermediate": intermediate, "logs": logs,
			})
			require.NoError(t, err)
			observations = append(observations, observation)
		})
	}
	if t.Failed() {
		return
	}
	if output := os.Getenv("R38_ORDINARY_OBSERVATION_FILE"); output != "" {
		encoded, err := json.Marshal(observations)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(output, encoded, 0o600))
	}
}
