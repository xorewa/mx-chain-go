package preprocess

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Ordinary incoming ESDT transactions preserve miniblock order and gas
// accounting. A local time budget or temporary backend failure stops execution
// at the exact recorded prefix.
func TestQualF3StdReceivedTokenTransactions(t *testing.T) {
	failure := errors.New("ordinary transaction service unavailable")
	for _, tc := range []struct {
		name                                           string
		gasFail, executionFail, timeExpired, scheduled bool
		want                                           error
		wantGas, wantExecution                         int
	}{
		{"complete", false, false, false, false, nil, 2, 2},
		{"time exhausted", false, false, true, false, process.ErrTimeIsOut, 0, 0},
		{"gas provider unavailable", true, false, false, false, failure, 0, 0},
		{"execution provider unavailable", false, true, false, false, failure, 1, 1},
		{"scheduled", false, false, false, true, nil, 2, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sender := bytes.Repeat([]byte{1}, 32)
			receiver := bytes.Repeat([]byte{2}, 32)
			receiver[0] = 0
			first := &transaction.Transaction{Nonce: 1, SndAddr: sender, RcvAddr: receiver, Value: big.NewInt(0), GasLimit: 10000, GasPrice: 1, Data: []byte("ESDTTransfer@53414d504c452d616263646566@07")}
			second := &transaction.Transaction{Nonce: 2, SndAddr: sender, RcvAddr: receiver, Value: big.NewInt(0), GasLimit: 10000, GasPrice: 1, Data: []byte("ESDTTransfer@53414d504c452d616263646566@09")}
			known := []*transaction.Transaction{first, second}
			args := createDefaultTransactionsProcessorArgs()
			args.ShardCoordinator = createAddressShardCoordinator()
			seen := []*transaction.Transaction{}
			if tc.scheduled {
				args.EnableEpochsHandler = enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.ScheduledMiniBlocksFlag)
			}
			args.TxProcessor = &testscommon.TxProcessorMock{ProcessTransactionCalled: func(tx *transaction.Transaction) (vmcommon.ReturnCode, error) {
				require.False(t, tc.scheduled)
				require.Same(t, known[len(seen)], tx)
				seen = append(seen, tx)
				if tc.executionFail {
					return vmcommon.ExecutionFailed, failure
				}
				return vmcommon.Ok, nil
			}}
			var scheduledHashes [][]byte
			args.ScheduledTxsExecutionHandler = &testscommon.ScheduledTxsExecutionStub{AddScheduledTxCalled: func(hash []byte, tx data.TransactionHandler) bool {
				require.True(t, tc.scheduled)
				require.Same(t, known[len(seen)], tx)
				seen = append(seen, tx.(*transaction.Transaction))
				scheduledHashes = append(scheduledHashes, append([]byte(nil), hash...))
				return true
			}}
			gasHashes := [][]byte{}
			totalGas := uint64(0)
			args.GasHandler = &mock.GasHandlerMock{
				ComputeGasProvidedByTxCalled: func(src, dst uint32, tx data.TransactionHandler) (uint64, uint64, error) {
					require.Equal(t, uint32(1), src)
					require.Equal(t, uint32(0), dst)
					require.Same(t, known[len(gasHashes)], tx)
					if tc.gasFail {
						return 0, 0, failure
					}
					return 5000, 4000, nil
				},
				SetGasProvidedCalled: func(gas uint64, hash []byte) {
					require.False(t, tc.scheduled)
					require.Equal(t, uint64(4000), gas)
					gasHashes = append(gasHashes, append([]byte(nil), hash...))
					totalGas += gas
				},
				TotalGasProvidedCalled: func() uint64 {
					if tc.scheduled {
						return 0
					}
					return totalGas
				},
				SetGasProvidedAsScheduledCalled: func(gas uint64, hash []byte) {
					require.True(t, tc.scheduled)
					require.Equal(t, uint64(4000), gas)
					gasHashes = append(gasHashes, append([]byte(nil), hash...))
					totalGas += gas
				},
				TotalGasProvidedAsScheduledCalled: func() uint64 {
					if tc.scheduled {
						return totalGas
					}
					return 0
				},
			}
			holder := &stateMock.UserAccountStub{Address: receiver, Balance: big.NewInt(37)}
			args.Accounts = &stateMock.AccountsStub{GetExistingAccountCalled: func(addr []byte) (vmcommon.AccountHandler, error) {
				require.Equal(t, receiver, addr)
				return holder, nil
			}}
			var recordedBalance *big.Int
			args.BalanceComputation = &testscommon.BalanceComputationStub{
				IsAddressSetCalled:        func([]byte) bool { return recordedBalance != nil },
				SetBalanceToAddressCalled: func(addr []byte, v *big.Int) { require.Equal(t, receiver, addr); recordedBalance = new(big.Int).Set(v) },
			}
			p, err := NewTransactionPreprocessor(args)
			require.NoError(t, err)
			hashes := [][]byte{}
			for _, tx := range known {
				hash, err := core.CalculateHash(p.marshalizer, p.hasher, tx)
				require.NoError(t, err)
				p.AddTxForCurrentBlock(hash, tx, 1, 0)
				hashes = append(hashes, hash)
			}
			mb := &block.MiniBlock{TxHashes: hashes, SenderShardID: 1, ReceiverShardID: 0, Type: block.TxBlock}
			mbHash, err := core.CalculateHash(p.marshalizer, p.hasher, mb)
			require.NoError(t, err)
			header := &block.Header{MiniBlockHeaders: []block.MiniBlockHeader{{Hash: mbHash, TxCount: 2}}}
			if tc.scheduled {
				require.NoError(t, header.MiniBlockHeaders[0].SetProcessingType(int32(block.Scheduled)))
			}
			err = p.ProcessTxsToMe(header, &block.Body{MiniBlocks: []*block.MiniBlock{mb}}, func() bool { return !tc.timeExpired })
			require.ErrorIs(t, err, tc.want)
			require.Len(t, gasHashes, tc.wantGas)
			require.Len(t, seen, tc.wantExecution)
			require.Equal(t, hashes[:tc.wantGas], gasHashes)
			if tc.scheduled {
				require.Equal(t, hashes, scheduledHashes)
			} else {
				require.Empty(t, scheduledHashes)
			}
			require.Equal(t, uint64(tc.wantGas)*4000, totalGas)
			if tc.wantExecution > 0 {
				require.Equal(t, big.NewInt(37), recordedBalance)
			} else {
				require.Nil(t, recordedBalance)
			}
		})
	}
}
