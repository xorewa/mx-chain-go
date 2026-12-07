package processorV2

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// This qualifies the ordinary result-producing owner at its forwarding
// boundary, using successful VM output and standard refund handling. It does
// not qualify native execution, persisted history, or holder authorization.
func TestQualF1OrdinarySuccessResultForwarding(t *testing.T) {
	for _, tc := range []struct {
		name    string
		gas     uint64
		relayed bool
	}{
		{"direct_full_gas", 0, false},
		{"direct_unused_gas", 7, false},
		{"relayed_full_gas", 0, true},
		{"relayed_unused_gas", 7, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := createMockSmartContractProcessorArguments()
			args.ArgsParser = smartContract.NewArgumentParser()
			forwarder := &mock.IntermediateTransactionHandlerMock{}
			args.ScrForwarder = forwarder
			sc, err := NewSmartContractProcessorV2(args)
			require.NoError(t, err)

			tx := &transaction.Transaction{
				SndAddr: bytes.Repeat([]byte{1}, 32),
				RcvAddr: bytes.Repeat([]byte{2}, 32),
				Value:   big.NewInt(0), GasPrice: 3, GasLimit: 100,
				Data: []byte("ESDTTransfer@544f4b454e2d616263646566@01"),
			}
			if tc.relayed {
				tx.RelayerAddr = bytes.Repeat([]byte{3}, 32)
			}
			original, err := core.CalculateHash(&marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), tx)
			require.NoError(t, err)
			output := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: tc.gas}
			sender, relayer := sc.createSCRForSenderAndRelayer(output, tx, original, vmData.DirectCall)
			require.Equal(t, original, sender.OriginalTxHash)
			require.Equal(t, original, sender.PrevTxHash)
			require.Equal(t, []byte("@"+hex.EncodeToString([]byte(vmcommon.Ok.String()))), sender.Data)
			results := []data.TransactionHandler{sender}
			if tc.relayed && tc.gas > 0 {
				require.NotNil(t, relayer)
				results = append(results, relayer)
			} else {
				require.Nil(t, relayer)
			}

			code, err := sc.finishSCExecution(results, original, tx, output, 0)
			require.NoError(t, err)
			require.Equal(t, vmcommon.Ok, code)
			forwarded := forwarder.GetIntermediateTransactions()
			if tc.gas == 0 {
				require.Empty(t, forwarded)
				require.NotEmpty(t, output.Logs)
				return
			}
			require.Len(t, forwarded, 1)
			retained, ok := forwarded[0].(*smartContractResult.SmartContractResult)
			require.True(t, ok)
			require.Equal(t, original, retained.OriginalTxHash)
			require.Equal(t, original, retained.PrevTxHash)
			require.Equal(t, big.NewInt(21), retained.Value)
			if tc.relayed {
				require.Equal(t, tx.RelayerAddr, retained.RcvAddr)
				require.Equal(t, relayer, retained)
				require.Empty(t, retained.Data)
			} else {
				require.Equal(t, sender, retained)
			}
		})
	}
}
