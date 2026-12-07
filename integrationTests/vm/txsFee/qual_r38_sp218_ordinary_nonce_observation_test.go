package txsFee

import (
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/integrationTests/vm"
	"github.com/multiversx/mx-chain-go/integrationTests/vm/txsFee/utils"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Ordinary nonce-bearing transfer and metadata readback in the stock test
// world. The fixture contains no regulated token or admission changes.
func TestQualR38SP218OrdinaryNonceObservation(t *testing.T) {
	fixtures := []struct {
		name           string
		kind           uint32
		initial, moved int64
	}{
		{"nft", uint32(core.NonFungible), 1, 1},
		{"sft", uint32(core.SemiFungible), 10, 4},
		{"meta", uint32(core.MetaFungible), 12, 5},
	}
	observations := make([]json.RawMessage, 0, len(fixtures))
	for _, fixture := range fixtures {
		t.Run(fixture.name, func(t *testing.T) {
			ctx, err := vm.CreatePreparedTxProcessorWithVMs(config.EnableEpochs{}, 1)
			require.NoError(t, err)
			defer ctx.Close()
			sender := []byte("12345678901234567890123456789012")
			receiver := []byte("12345678901234567890123456789022")
			token := []byte("ARTS-123456")
			const nonce = uint64(1)
			const startingBalance = int64(100000000)
			utils.CreateAccountWithESDTBalance(t, ctx.Accounts, sender, big.NewInt(startingBalance), token, nonce, big.NewInt(fixture.initial), fixture.kind)
			preRoot, err := ctx.Accounts.Commit()
			require.NoError(t, err)
			before, err := ctx.BlockchainHook.GetESDTToken(sender, token, nonce)
			require.NoError(t, err)
			require.Equal(t, big.NewInt(fixture.initial), before.Value)
			require.NotNil(t, before.TokenMetaData)
			require.Equal(t, []byte("Token 1"), before.TokenMetaData.Name)
			require.Equal(t, [][]byte{[]byte("URI for token 1")}, before.TokenMetaData.URIs)
			require.Equal(t, sender, before.TokenMetaData.Creator)
			require.Equal(t, nonce, before.TokenMetaData.Nonce)
			preBytes, err := ctx.Marshalizer.Marshal(before)
			require.NoError(t, err)
			tx := utils.CreateESDTNFTTransferTx(0, sender, receiver, token, nonce, big.NewInt(fixture.moved), 10, 4000, "")
			status, err := ctx.TxProcessor.ProcessTransaction(tx)
			require.NoError(t, err)
			require.Equal(t, vmcommon.Ok, status)
			require.NoError(t, ctx.GetCompositeTestError())
			postRoot, err := ctx.Accounts.Commit()
			require.NoError(t, err)
			require.NotEqual(t, preRoot, postRoot)
			fee := ctx.TxFeeHandler.GetAccumulatedFees()
			vm.TestAccount(t, ctx.Accounts, sender, 1, new(big.Int).Sub(big.NewInt(startingBalance), fee))
			vm.TestAccount(t, ctx.Accounts, receiver, 0, big.NewInt(0))
			accounts := make([]map[string]interface{}, 0, 2)
			for index, address := range [][]byte{sender, receiver} {
				account, err := ctx.Accounts.GetExistingAccount(address)
				require.NoError(t, err)
				user := account.(state.UserAccountHandler)
				after, err := ctx.BlockchainHook.GetESDTToken(address, token, nonce)
				require.NoError(t, err)
				want := fixture.initial - fixture.moved
				if index == 1 {
					want = fixture.moved
					require.NotNil(t, after.TokenMetaData)
					require.Equal(t, []byte("Token 1"), after.TokenMetaData.Name)
					require.Equal(t, [][]byte{[]byte("URI for token 1")}, after.TokenMetaData.URIs)
					require.Equal(t, sender, after.TokenMetaData.Creator)
					require.Equal(t, nonce, after.TokenMetaData.Nonce)
				}
				require.Equal(t, big.NewInt(want), after.Value)
				encoded, err := ctx.Marshalizer.Marshal(after)
				require.NoError(t, err)
				accounts = append(accounts, map[string]interface{}{"address": address, "balance": user.GetBalance().String(), "nonce": user.GetNonce(), "token_bytes": encoded, "token_value": after.Value.String()})
			}
			intermediates := make([]map[string]interface{}, 0)
			for _, output := range ctx.GetIntermediateTransactions(t) {
				encoded, err := ctx.Marshalizer.Marshal(output)
				require.NoError(t, err)
				intermediates = append(intermediates, map[string]interface{}{"type": fmt.Sprintf("%T", output), "bytes": encoded})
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
			projection, err := json.Marshal(map[string]interface{}{"case": fixture.name, "pre_root": preRoot, "post_root": postRoot,
				"pre_token": preBytes, "result": status, "error": nil, "fee": fee.String(), "gas_remaining": ctx.GetGasRemaining(),
				"accounts": accounts, "intermediate": intermediates, "logs": logs})
			require.NoError(t, err)
			observations = append(observations, projection)
		})
	}
	if t.Failed() {
		return
	}
	if target := os.Getenv("R38_ORDINARY_NONCE_OBSERVATION_FILE"); target != "" {
		encoded, err := json.Marshal(observations)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(target, encoded, 0o600))
	}
}
