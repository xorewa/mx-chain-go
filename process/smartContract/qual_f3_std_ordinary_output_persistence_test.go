package smartContract

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/state/accounts"
	"github.com/multiversx/mx-chain-go/testscommon"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/multiversx/mx-chain-go/testscommon/trie"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// A normal contract accepting a native payment persists its application record
// and resulting balance. An unavailable account/storage provider returns the
// exact error instead of successful processor outputs.
func TestQualF3StdOrdinaryOutputPersistence(t *testing.T) {
	failure := errors.New("ordinary account persistence unavailable")
	for _, tc := range []struct {
		name                     string
		value                    int64
		loadErr, keyErr, saveErr error
		want                     error
		wantWrites, wantSaves    int
	}{
		{"paid application record", 7, nil, nil, nil, nil, 1, 1},
		{"zero-value application record", 0, nil, nil, nil, nil, 1, 1},
		{"account read unavailable", 7, failure, nil, nil, failure, 0, 0},
		{"application record unavailable", 7, nil, failure, nil, failure, 1, 0},
		{"paid account save unavailable", 7, nil, nil, failure, failure, 1, 1},
		{"zero-value account save unavailable", 0, nil, nil, failure, failure, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sender := bytes.Repeat([]byte{1}, 32)
			receiver := make([]byte, 32)
			receiver[8], receiver[31] = 5, 1
			tx := &transaction.Transaction{SndAddr: sender, RcvAddr: receiver, Value: big.NewInt(tc.value)}
			key, value := []byte("invoice:paid"), []byte("confirmed")
			writes, saves := 0, 0
			stored := map[string][]byte{}
			acc, err := accounts.NewUserAccount(receiver, &trie.DataTrieTrackerStub{
				SaveKeyValueCalled: func(k, v []byte) error {
					writes++
					require.Equal(t, key, k)
					require.Equal(t, value, v)
					if tc.keyErr != nil {
						return tc.keyErr
					}
					stored[string(k)] = append([]byte(nil), v...)
					return nil
				},
			}, &trie.TrieLeafParserStub{})
			require.NoError(t, err)
			require.NoError(t, acc.AddToBalance(big.NewInt(13)))
			args := createMockSmartContractProcessorArguments()
			args.AccountsDB = &stateMock.AccountsStub{
				LoadAccountCalled: func(addr []byte) (vmcommon.AccountHandler, error) {
					require.Equal(t, receiver, addr)
					if tc.loadErr != nil {
						return nil, tc.loadErr
					}
					return acc, nil
				},
				SaveAccountCalled: func(account vmcommon.AccountHandler) error {
					saves++
					require.Same(t, acc, account)
					require.Equal(t, big.NewInt(13+tc.value), acc.GetBalance())
					require.Equal(t, value, stored[string(key)])
					return tc.saveErr
				},
			}
			sc, err := NewSmartContractProcessor(args)
			require.NoError(t, err)
			output := &vmcommon.OutputAccount{Address: receiver, BalanceDelta: big.NewInt(tc.value), StorageUpdates: map[string]*vmcommon.StorageUpdate{
				string(key): {Offset: key, Data: value},
			}}
			created, results, err := sc.processSCOutputAccounts(&vmcommon.VMInput{}, &vmcommon.VMOutput{}, []*vmcommon.OutputAccount{output}, tx, []byte("ordinary-tx"))
			require.ErrorIs(t, err, tc.want)
			require.False(t, created)
			require.Empty(t, results)
			require.Equal(t, tc.wantWrites, writes)
			require.Equal(t, tc.wantSaves, saves)
			if tc.want == nil {
				require.Equal(t, value, stored[string(key)])
				require.Equal(t, big.NewInt(13+tc.value), acc.GetBalance())
			}
			if tc.loadErr != nil || tc.keyErr != nil {
				require.Empty(t, stored)
				require.Equal(t, big.NewInt(13), acc.GetBalance())
			}
		})
	}
}

// Storage failure before ordinary result dispatch preserves the recipient and
// must not emit a success event or invoke a native transfer.
func TestQualF3StdOrdinaryResultReadUnavailable(t *testing.T) {
	sender, receiver := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	result := &smartContractResult.SmartContractResult{SndAddr: sender, RcvAddr: receiver, Value: big.NewInt(0), Data: []byte("ESDTTransfer@53414d504c452d616263646566@07"), GasLimit: 5000, GasPrice: 1}
	holder := createAccount(receiver)
	require.NoError(t, holder.AddToBalance(big.NewInt(37)))
	failure := errors.New("sender state storage unavailable")
	for _, hashUnavailable := range []bool{false, true} {
		args := createMockSmartContractProcessorArguments()
		args.Marshalizer = &mock.MarshalizerMock{Fail: hashUnavailable}
		calls := 0
		args.AccountsDB = &stateMock.AccountsStub{LoadAccountCalled: func(addr []byte) (vmcommon.AccountHandler, error) {
			calls++
			if calls == 1 {
				require.Equal(t, receiver, addr)
				return holder, nil
			}
			require.Equal(t, sender, addr)
			return nil, failure
		}}
		invoked, saved := 0, 0
		args.TxLogsProcessor = &mock.TxLogsProcessorStub{SaveLogCalled: func([]byte, data.TransactionHandler, []*vmcommon.LogEntry) error { saved++; return nil }}
		args.BlockChainHook = &testscommon.BlockChainHookStub{ProcessBuiltInFunctionCalled: func(*vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
			invoked++
			return nil, errors.New("unexpected transfer dispatch")
		}}
		sc, err := NewSmartContractProcessor(args)
		require.NoError(t, err)
		code, err := sc.ProcessSmartContractResult(result)
		require.Equal(t, vmcommon.UserError, code)
		if hashUnavailable {
			require.EqualError(t, err, "MarshalizerMock generic error")
			require.Zero(t, calls)
		} else {
			require.ErrorIs(t, err, failure)
			require.Equal(t, 2, calls)
		}
		require.Zero(t, invoked)
		require.Zero(t, saved)
		require.Equal(t, big.NewInt(37), holder.GetBalance())
		require.Zero(t, holder.GetNonce())
	}
}
