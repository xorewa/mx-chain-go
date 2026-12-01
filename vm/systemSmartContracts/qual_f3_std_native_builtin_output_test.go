package systemSmartContracts

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/vm/mock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The VM context forwards the native ordinary-token call and merges returned
// transfers and events in execution order, without fabricating account output.
func TestQualF3StdNativeBuiltinOutput(t *testing.T) {
	sender := bytes.Repeat([]byte{1}, 32)
	receiver := bytes.Repeat([]byte{2}, 32)
	unchanged := bytes.Repeat([]byte{3}, 32)
	token := []byte("SAMPLE-abcdef")
	a := []byte{7}
	b := []byte{11}
	payments := [][]byte{a, b}
	transfers := []vmcommon.OutputTransfer{
		{Value: big.NewInt(0), Data: []byte("ESDTTransfer@53414d504c452d616263646566@07")},
		{Value: big.NewInt(0), Data: []byte("ESDTTransfer@53414d504c452d616263646566@0b")},
	}
	logs := []*vmcommon.LogEntry{
		{Identifier: []byte(core.BuiltInFunctionESDTTransfer), Address: sender, Topics: [][]byte{token, nil, a, receiver}},
		{Identifier: []byte(core.BuiltInFunctionESDTTransfer), Address: sender, Topics: [][]byte{token, nil, b, receiver}},
	}
	calls := 0
	args := createDefaultEeiArgs()
	args.BlockChainHook = &mock.BlockChainHookStub{ProcessBuiltInFunctionCalled: func(input *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
		require.Equal(t, sender, input.CallerAddr)
		require.Equal(t, receiver, input.RecipientAddr)
		require.Equal(t, core.BuiltInFunctionESDTTransfer, input.Function)
		require.Equal(t, [][]byte{token, payments[calls]}, input.Arguments)
		require.Equal(t, big.NewInt(0), input.CallValue)
		require.Equal(t, uint64(1000), input.GasProvided)
		out := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, OutputAccounts: map[string]*vmcommon.OutputAccount{
			string(receiver):  {Address: receiver, OutputTransfers: []vmcommon.OutputTransfer{transfers[calls]}},
			string(unchanged): {Address: unchanged},
		}, Logs: []*vmcommon.LogEntry{logs[calls]}}
		calls++
		return out, nil
	}}
	host, err := NewVMContext(args)
	require.NoError(t, err)
	host.SetGasProvided(1000)
	for i, amount := range payments {
		out, err := host.ProcessBuiltInFunction(sender, receiver, core.BuiltInFunctionESDTTransfer, [][]byte{token, amount})
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, out.ReturnCode)
		require.Equal(t, []*vmcommon.LogEntry{logs[i]}, out.Logs)
		merged := host.CreateVMOutput()
		require.Len(t, merged.OutputAccounts, 1)
		require.Equal(t, receiver, merged.OutputAccounts[string(receiver)].Address)
		require.Equal(t, transfers[:i+1], merged.OutputAccounts[string(receiver)].OutputTransfers)
		require.Equal(t, logs[:i+1], merged.Logs)
	}
	require.Equal(t, 2, calls)
}

// An ordinary token refusal and a temporarily unavailable built-in service are
// distinct results. Neither publishes transfers or success events.
func TestQualF3StdNativeBuiltinRefusal(t *testing.T) {
	sender, receiver := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	failure := errors.New("native token storage unavailable")
	for _, tc := range []struct {
		name   string
		result *vmcommon.VMOutput
		err    error
	}{
		{"insufficient balance", &vmcommon.VMOutput{ReturnCode: vmcommon.UserError, ReturnMessage: "insufficient ordinary token balance"}, nil},
		{"storage unavailable", nil, failure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := createDefaultEeiArgs()
			calls := 0
			args.BlockChainHook = &mock.BlockChainHookStub{ProcessBuiltInFunctionCalled: func(input *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
				calls++
				require.Equal(t, core.BuiltInFunctionESDTTransfer, input.Function)
				require.Equal(t, [][]byte{[]byte("SAMPLE-abcdef"), {7}}, input.Arguments)
				return tc.result, tc.err
			}}
			host, err := NewVMContext(args)
			require.NoError(t, err)
			host.SetGasProvided(1000)
			out, err := host.ProcessBuiltInFunction(sender, receiver, core.BuiltInFunctionESDTTransfer, [][]byte{[]byte("SAMPLE-abcdef"), {7}})
			if tc.err == nil {
				require.EqualError(t, err, tc.result.ReturnMessage)
			} else {
				require.ErrorIs(t, err, tc.err)
			}
			require.Nil(t, out)
			require.Equal(t, 1, calls)
			merged := host.CreateVMOutput()
			require.Empty(t, merged.OutputAccounts)
			require.Empty(t, merged.Logs)
		})
	}
}
