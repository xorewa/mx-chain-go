package vm

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/factory"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Use the unchanged ordinary constructor so the identical source runs at the
// upstream reference. The transcript is a comparator, not regulated evidence.
func TestQualF1CDispatchPlainReadbackUpstream(t *testing.T) {
	ctx, err := CreatePreparedTxProcessorWithVMs(config.EnableEpochs{}, 1)
	require.NoError(t, err)
	t.Cleanup(ctx.Close)
	raw, err := os.ReadFile("wasm/testdata/counter/output/counter_old.wasm")
	require.NoError(t, err)
	sender := bytes.Repeat([]byte{0x11}, 32)
	account, err := ctx.Accounts.LoadAccount(sender)
	require.NoError(t, err)
	require.NoError(t, account.(state.UserAccountHandler).AddToBalance(big.NewInt(1_000_000_000_000)))
	require.NoError(t, ctx.Accounts.SaveAccount(account))
	_, err = ctx.Accounts.Commit()
	require.NoError(t, err)
	nonce := account.GetNonce()
	address, err := ctx.BlockchainHook.NewAddress(sender, nonce, factory.WasmVirtualMachine)
	require.NoError(t, err)
	code, err := ctx.TxProcessor.ProcessTransaction(CreateDeployTx(sender, nonce, big.NewInt(0), 10, 600_000, hex.EncodeToString(raw)+"@0500@0102"))
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	root, err := ctx.Accounts.Commit()
	require.NoError(t, err)
	root = bytes.Clone(root)
	require.Zero(t, ctx.Accounts.JournalLen())
	machine, err := ctx.VMContainer.Get(factory.WasmVirtualMachine)
	require.NoError(t, err)
	outputs := make([]*vmcommon.VMOutput, 0, 3)
	for _, call := range []struct {
		name string
		code vmcommon.ReturnCode
	}{
		{"get", vmcommon.Ok}, {"ordinaryMissingCounterEndpoint", vmcommon.FunctionNotFound}, {"get", vmcommon.Ok},
	} {
		output, callErr := machine.RunSmartContractCall(&vmcommon.ContractCallInput{
			VMInput:       vmcommon.VMInput{CallerAddr: bytes.Clone(sender), CallValue: big.NewInt(0), GasProvided: 600_000},
			RecipientAddr: bytes.Clone(address), Function: call.name,
		})
		require.NoError(t, callErr)
		require.NotNil(t, output)
		require.Equal(t, call.code, output.ReturnCode)
		if call.code == vmcommon.Ok {
			require.Len(t, output.ReturnData, 1)
			require.EqualValues(t, 1, new(big.Int).SetBytes(output.ReturnData[0]).Uint64())
		} else {
			require.Empty(t, output.ReturnData)
		}
		current, rootErr := ctx.Accounts.RootHash()
		require.NoError(t, rootErr)
		require.Equal(t, root, current)
		require.Zero(t, ctx.Accounts.JournalLen())
		outputs = append(outputs, output)
	}
	require.Equal(t, outputs[0], outputs[2])
	transcript, err := json.Marshal(struct {
		Root    []byte
		Outputs []*vmcommon.VMOutput
	}{root, outputs})
	require.NoError(t, err)
	t.Logf("ORDINARY_READBACK=%s", transcript)
}
