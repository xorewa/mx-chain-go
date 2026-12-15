package preprocess

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/testscommon"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type x46EmergencyGate struct{ final bool }

func (g *x46EmergencyGate) IsInterfaceNil() bool { return g == nil }
func (g *x46EmergencyGate) Ready(result *smartContractResult.SmartContractResult) (bool, bool, error) {
	if !bytes.Equal(result.Data, []byte("z-first")) {
		return false, false, nil
	}
	return true, g.final, nil
}

// TEST ONLY availability switch. Both native SCR execution routes must keep
// the exact selected result and its gas untouched until final proof exists.
func TestX46EmergencyPendingSCRRetainsGasInBothExecutionRoutes(t *testing.T) {
	for _, route := range []string{"miniblock", "block"} {
		t.Run(route, func(t *testing.T) {
			args, mb, entries := qualDRWASCRReceiverArgs(t)
			gate := &x46EmergencyGate{}
			args.EmergencyReady = gate
			var executed [][]byte
			args.ScrProcessor = &testscommon.TxProcessorMock{ProcessSmartContractResultCalled: func(result *smartContractResult.SmartContractResult) (vmcommon.ReturnCode, error) {
				executed = append(executed, bytes.Clone(result.Data))
				return vmcommon.Ok, nil
			}}
			var gas [][]byte
			args.GasHandler = &testscommon.GasHandlerStub{SetGasProvidedCalled: func(_ uint64, hash []byte) {
				gas = append(gas, bytes.Clone(hash))
			}}
			receiver, err := NewSmartContractResultPreprocessor(args)
			require.NoError(t, err)
			incoming := make([]data.TransactionHandler, 0, len(mb.TxHashes))
			for _, hash := range mb.TxHashes {
				incoming = append(incoming, entries[string(hash)].(*smartContractResult.SmartContractResult))
			}
			pending, err := receiver.EmergencyPendingForProposal(incoming)
			require.NoError(t, err)
			require.True(t, pending, "a proposer must leave the native miniblock in its pending pool")
			processOne := func() error {
				if route == "miniblock" {
					_, last, revert, runErr := receiver.ProcessMiniBlock(mb, haveTimeTrue, haveAdditionalTimeFalse,
						false, true, -1, &testscommon.PreProcessorExecutionInfoHandlerMock{}, process.GasProcessingPolicy{})
					require.Equal(t, -1, last)
					require.False(t, revert)
					return runErr
				}
				for _, hash := range mb.TxHashes {
					receiver.scrForBlock.AddTransaction(hash, entries[string(hash)].(*smartContractResult.SmartContractResult),
						mb.SenderShardID, mb.ReceiverShardID)
				}
				hash, hashErr := core.CalculateHash(args.Marshalizer, args.Hasher, mb)
				require.NoError(t, hashErr)
				header := &block.Header{MiniBlockHeaders: []block.MiniBlockHeader{{Hash: hash, TxCount: 3}}}
				return receiver.ProcessBlockTransactions(header, &block.Body{MiniBlocks: []*block.MiniBlock{mb}}, haveTimeTrue)
			}
			err = processOne()
			require.ErrorIs(t, err, ErrEmergencyCarrierPending)
			require.Empty(t, executed)
			require.Empty(t, gas)
			gate.final = true
			pending, err = receiver.EmergencyPendingForProposal(incoming)
			require.NoError(t, err)
			require.False(t, pending)
			if route == "miniblock" {
				_, last, revert, runErr := receiver.ProcessMiniBlock(mb, haveTimeTrue, haveAdditionalTimeFalse,
					false, true, -1, &testscommon.PreProcessorExecutionInfoHandlerMock{}, process.GasProcessingPolicy{})
				require.NoError(t, runErr)
				require.Equal(t, 2, last)
				require.False(t, revert)
			} else {
				require.NoError(t, processOne())
			}
			require.Equal(t, mb.TxHashes, executed)
		})
	}
}
