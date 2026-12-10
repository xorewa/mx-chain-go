package vm

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-go/process/factory"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Ordinary counter queries use the real WASM VM and account reader on both
// sides. No regulated token, receipt, or authority data participates.
func TestQualF1CDispatchOrdinaryWasmReadback(t *testing.T) {
	raw, err := os.ReadFile("wasm/testdata/counter/output/counter_old.wasm")
	require.NoError(t, err)
	var baseline []*vmcommon.VMOutput
	var baselineRoot []byte
	for _, enabled := range []bool{false, true} {
		ctx := qualSP218STx(t, enabled)
		sender := qualSP218SSender
		account, e := ctx.Accounts.LoadAccount(sender)
		require.NoError(t, e)
		require.NoError(t, account.(state.UserAccountHandler).AddToBalance(big.NewInt(1_000_000_000_000)))
		require.NoError(t, ctx.Accounts.SaveAccount(account))
		_, e = ctx.Accounts.Commit()
		require.NoError(t, e)
		nonce := qualSP218SNonce(t, ctx, sender)
		address, e := ctx.BlockchainHook.NewAddress(sender, nonce, factory.WasmVirtualMachine)
		require.NoError(t, e)
		deploy := CreateDeployTx(sender, nonce, big.NewInt(0), qualSP218SGasPrice, 600_000, hex.EncodeToString(raw)+"@0500@0102")
		code, e := ctx.TxProcessor.ProcessTransaction(deploy)
		require.NoError(t, e)
		require.Equal(t, vmcommon.Ok, code)
		root, e := ctx.Accounts.Commit()
		require.NoError(t, e)
		root = bytes.Clone(root)
		journal := ctx.Accounts.JournalLen()
		require.Zero(t, journal)
		machine, e := ctx.VMContainer.Get(factory.WasmVirtualMachine)
		require.NoError(t, e)
		outputs := make([]*vmcommon.VMOutput, 0, 3)
		for _, call := range []struct {
			name string
			code vmcommon.ReturnCode
		}{
			{"get", vmcommon.Ok}, {"ordinaryMissingCounterEndpoint", vmcommon.FunctionNotFound}, {"get", vmcommon.Ok},
		} {
			input := &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(sender), CallValue: big.NewInt(0), GasProvided: 600_000}, RecipientAddr: bytes.Clone(address), Function: call.name}
			out, callErr := machine.RunSmartContractCall(input)
			require.NoError(t, callErr)
			require.NotNil(t, out)
			require.Equal(t, call.code, out.ReturnCode)
			if call.code == vmcommon.Ok {
				require.Len(t, out.ReturnData, 1)
				require.EqualValues(t, 1, new(big.Int).SetBytes(out.ReturnData[0]).Uint64())
			} else {
				require.Empty(t, out.ReturnData)
			}
			now, rootErr := ctx.Accounts.RootHash()
			require.NoError(t, rootErr)
			require.Equal(t, root, now)
			require.Equal(t, journal, ctx.Accounts.JournalLen())
			outputs = append(outputs, out)
		}
		require.Equal(t, outputs[0], outputs[2])
		if !enabled {
			baseline, baselineRoot = outputs, root
		} else {
			require.Equal(t, baseline, outputs)
			require.Equal(t, baselineRoot, root)
		}
	}
}
