package smartContract

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
)

func standardTokenContractAddress(tag byte) []byte {
	addr := make([]byte, 32)
	addr[10], addr[31] = 5, tag
	return addr
}

func TestStandardTokenDeveloperRewardDistribution(t *testing.T) {
	main, child := standardTokenContractAddress(1), standardTokenContractAddress(2)
	remote := bytes.Repeat([]byte{3}, 32)
	tx := &transaction.Transaction{SndAddr: remote, RcvAddr: main, GasLimit: 1000, GasPrice: 10, Value: big.NewInt(0)}
	vmOutput := &vmcommon.VMOutput{
		GasRemaining: 300,
		OutputAccounts: map[string]*vmcommon.OutputAccount{
			string(child): {Address: child, GasUsed: 100, OutputTransfers: []vmcommon.OutputTransfer{{GasLimit: 40, GasLocked: 10}}},
		},
	}
	for _, tc := range []struct {
		name      string
		failLoad  bool
		failSave  bool
		gasLeft   uint64
		builtIn   uint64
		wantMain  int64
		wantChild int64
	}{
		{"normal legacy cross-shard gas", false, false, 300, 50, 450, 100},
		{"failed child load", true, false, 300, 50, 0, 0},
		{"failed child save", false, true, 300, 50, 0, 100},
		{"remaining gas exceeds budget", false, false, 1001, 50, 0, 0},
		{"builtin gas exceeds used", false, false, 999, 50, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mainAcc, childAcc := createAccount(main), createAccount(child)
			saved := map[string]int{}
			args := createMockSmartContractProcessorArguments()
			args.EnableEpochsHandler = enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.StakingV2FlagAfterEpoch)
			args.ShardCoordinator = &mock.CoordinatorStub{SelfIdCalled: func() uint32 { return 0 }, ComputeIdCalled: func(addr []byte) uint32 {
				if bytes.Equal(addr, remote) {
					return 1
				}
				return 0
			}}
			expectedErr := errors.New("database unavailable")
			args.AccountsDB = &stateMock.AccountsStub{
				LoadAccountCalled: func(address []byte) (vmcommon.AccountHandler, error) {
					switch {
					case bytes.Equal(address, child):
						if tc.failLoad {
							return nil, expectedErr
						}
						return childAcc, nil
					case bytes.Equal(address, main):
						return mainAcc, nil
					default:
						t.Fatalf("unexpected address %x", address)
						return nil, expectedErr
					}
				},
				SaveAccountCalled: func(a vmcommon.AccountHandler) error {
					if tc.failSave {
						return expectedErr
					}
					saved[string(a.AddressBytes())]++
					return nil
				},
			}
			args.EconomicsFee = &economicsmocks.EconomicsHandlerMock{
				ComputeGasLimitCalled:         func(data.TransactionWithFeeHandler) uint64 { return 50 },
				ComputeFeeForProcessingCalled: func(tx data.TransactionWithFeeHandler, g uint64) *big.Int { return core.SafeMul(tx.GetGasPrice(), g) },
				DeveloperPercentageCalled:     func() float64 { return 0.1 },
			}
			sc, err := NewSmartContractProcessor(args)
			require.NoError(t, err)
			out := *vmOutput
			out.GasRemaining = tc.gasLeft
			err = sc.updateDeveloperRewardsV2(tx, &out, tc.builtIn)
			switch {
			case tc.failLoad || tc.failSave:
				require.ErrorIs(t, err, expectedErr)
				require.Empty(t, saved)
			case tc.gasLeft > tx.GasLimit || tc.gasLeft+tc.builtIn > tx.GasLimit:
				require.Error(t, err)
				require.Empty(t, saved)
			default:
				require.NoError(t, err)
				require.Equal(t, map[string]int{string(main): 1, string(child): 1}, saved)
			}
			require.Equal(t, big.NewInt(tc.wantMain), mainAcc.GetDeveloperReward())
			require.Equal(t, big.NewInt(tc.wantChild), childAcc.GetDeveloperReward())
		})
	}
}

func TestStandardTokenRefundFailedCallback(t *testing.T) {
	sender, recipient, relayer := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32)
	for _, tc := range []struct {
		name     string
		callback bool
		loadErr  bool
		saveErr  bool
		relayed  bool
	}{
		{"callback credits receiver", true, false, false, false},
		{"callback load fails", true, true, false, false},
		{"callback save fails", true, false, true, false},
		{"ordinary refund credits sender", false, false, false, false},
		{"ordinary refund save fails", false, false, true, false},
		{"relayed refund excludes relayer share", false, false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snd, dst := createAccount(sender), createAccount(recipient)
			require.NoError(t, snd.AddToBalance(big.NewInt(10)))
			require.NoError(t, dst.AddToBalance(big.NewInt(20)))
			var saved []state.UserAccountHandler
			expectedErr := errors.New("cannot persist account")
			args := createMockSmartContractProcessorArguments()
			args.ShardCoordinator = &mock.CoordinatorStub{ComputeIdCalled: func([]byte) uint32 { return 0 }}
			args.EnableEpochsHandler = enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.SenderInOutTransferFlag)
			args.AccountsDB = &stateMock.AccountsStub{
				LoadAccountCalled: func(address []byte) (vmcommon.AccountHandler, error) {
					require.Equal(t, recipient, address)
					if tc.loadErr {
						return nil, expectedErr
					}
					return dst, nil
				},
				SaveAccountCalled: func(a vmcommon.AccountHandler) error {
					if tc.saveErr {
						return expectedErr
					}
					saved = append(saved, a.(state.UserAccountHandler))
					return nil
				},
			}
			sc, err := NewSmartContractProcessor(args)
			require.NoError(t, err)
			var original data.TransactionHandler = &transaction.Transaction{SndAddr: sender, RcvAddr: recipient}
			if tc.callback {
				original = &smartContractResult.SmartContractResult{SndAddr: sender, RcvAddr: recipient, CallType: vmData.AsynchronousCallBack}
			}
			if tc.relayed {
				original = &smartContractResult.SmartContractResult{SndAddr: sender, RcvAddr: recipient, RelayerAddr: relayer, RelayedValue: big.NewInt(4)}
			}
			refund := &smartContractResult.SmartContractResult{Value: big.NewInt(9)}
			err = sc.addBackTxValues(snd, refund, original)
			if tc.loadErr || tc.saveErr {
				require.ErrorIs(t, err, expectedErr)
				require.Empty(t, saved)
			} else {
				require.NoError(t, err)
				require.Len(t, saved, 1)
			}
			switch {
			case tc.loadErr:
				require.Equal(t, big.NewInt(10), snd.GetBalance())
				require.Equal(t, big.NewInt(20), dst.GetBalance())
			case tc.callback:
				require.Equal(t, big.NewInt(10), snd.GetBalance())
				require.Equal(t, big.NewInt(29), dst.GetBalance())
				if !tc.saveErr {
					require.Same(t, dst, saved[0])
				}
			case tc.relayed:
				require.Equal(t, big.NewInt(15), snd.GetBalance())
				require.Equal(t, big.NewInt(5), refund.Value)
				require.Same(t, snd, saved[0])
			default:
				require.Equal(t, big.NewInt(19), snd.GetBalance())
				require.Equal(t, big.NewInt(20), dst.GetBalance())
				if !tc.saveErr {
					require.Same(t, snd, saved[0])
				}
			}
		})
	}
}

func TestStandardTokenSCRWithoutOutputTransfer(t *testing.T) {
	sender, receiver, hash := bytes.Repeat([]byte{1}, 32), standardTokenContractAddress(2), []byte("origin transaction")
	tx := &transaction.Transaction{SndAddr: sender, RcvAddr: receiver, GasPrice: 10}
	out := &vmcommon.OutputAccount{Address: sender, Nonce: 7, BalanceDelta: big.NewInt(12)}
	vmOut := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: 100, ReturnData: [][]byte{[]byte("paid")}}
	for _, tc := range []struct {
		name      string
		flags     []core.EnableEpochFlag
		callType  vmData.CallType
		wantCount int
		callback  bool
	}{
		{"async return", []core.EnableEpochFlag{common.SCDeployFlag}, vmData.AsynchronousCall, 1, true},
		{"legacy value-only", nil, vmData.DirectCall, 1, false},
		{"current direct no transfer", []core.EnableEpochFlag{common.SCDeployFlag}, vmData.DirectCall, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := createMockSmartContractProcessorArguments()
			args.EnableEpochsHandler = enableEpochsHandlerMock.NewEnableEpochsHandlerStub(tc.flags...)
			sc, err := NewSmartContractProcessor(args)
			require.NoError(t, err)
			callback, results := sc.createSCRIfNoOutputTransfer(vmOut, tc.callType, out, tx, hash)
			require.Equal(t, tc.callback, callback)
			require.Len(t, results, tc.wantCount)
			if tc.wantCount == 0 {
				return
			}
			scr, ok := results[0].(*smartContractResult.SmartContractResult)
			require.True(t, ok)
			require.Equal(t, sender, scr.RcvAddr)
			require.Equal(t, receiver, scr.SndAddr)
			require.Equal(t, hash, scr.PrevTxHash)
			require.Equal(t, hash, scr.OriginalTxHash)
			require.Equal(t, uint64(7), scr.Nonce)
			if tc.callback {
				require.Equal(t, vmData.AsynchronousCallBack, scr.CallType)
				require.Equal(t, uint64(100), scr.GasLimit)
				require.Equal(t, []byte("@00@70616964"), scr.Data)
				require.Zero(t, scr.Value.Sign())
			} else {
				require.Equal(t, vmData.DirectCall, scr.CallType)
				require.Equal(t, big.NewInt(12), scr.Value)
				require.Equal(t, sender, scr.OriginalSender)
			}
		})
	}
}

func TestStandardTokenCodeHashLogTopics(t *testing.T) {
	codeHash, existing := []byte("code hash"), []byte("existing topic")
	for _, id := range []string{core.SCDeployIdentifier, core.SCUpgradeIdentifier, "ESDTTransfer"} {
		t.Run(id, func(t *testing.T) {
			entry := &vmcommon.LogEntry{Identifier: []byte(id), Topics: [][]byte{existing}}
			addCodeHashInLogEntryTopics(entry, codeHash)
			if id == core.SCDeployIdentifier || id == core.SCUpgradeIdentifier {
				require.Equal(t, [][]byte{existing, codeHash}, entry.Topics)
			} else {
				require.Equal(t, [][]byte{existing}, entry.Topics)
			}
		})
	}
}

func TestStandardTokenRelayerRefundOutcome(t *testing.T) {
	sender, receiver, relayer := bytes.Repeat([]byte{1}, 32), standardTokenContractAddress(2), bytes.Repeat([]byte{3}, 32)
	hash, originalHash, message := []byte("failed result"), []byte("original transaction"), []byte("contract refused")
	for _, tc := range []struct {
		name        string
		remote      bool
		loadFail    bool
		saveFail    bool
		forwardFail bool
	}{
		{"local relayer", false, false, false, false},
		{"remote relayer", true, false, false, false},
		{"lookup failure", false, true, false, false},
		{"save failure", false, false, true, false},
		{"forward failure", false, false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			account := createAccount(relayer)
			require.NoError(t, account.AddToBalance(big.NewInt(10)))
			expectedErr := errors.New("refund unavailable")
			saves, forwards := 0, 0
			args := createMockSmartContractProcessorArguments()
			args.ShardCoordinator = &mock.CoordinatorStub{ComputeIdCalled: func(addr []byte) uint32 {
				if tc.remote && bytes.Equal(addr, relayer) {
					return 1
				}
				return 0
			}}
			args.AccountsDB = &stateMock.AccountsStub{
				LoadAccountCalled: func(addr []byte) (vmcommon.AccountHandler, error) {
					require.Equal(t, relayer, addr)
					if tc.loadFail {
						return nil, expectedErr
					}
					return account, nil
				},
				SaveAccountCalled: func(a vmcommon.AccountHandler) error {
					require.Same(t, account, a)
					saves++
					if tc.saveFail {
						return expectedErr
					}
					return nil
				},
			}
			args.ScrForwarder = &mock.IntermediateTransactionHandlerMock{AddIntermediateTransactionsCalled: func(txs []data.TransactionHandler, key []byte) error {
				forwards++
				require.Equal(t, hash, key)
				require.Len(t, txs, 1)
				scr := txs[0].(*smartContractResult.SmartContractResult)
				require.Equal(t, relayer, scr.RcvAddr)
				require.Equal(t, receiver, scr.SndAddr)
				require.Equal(t, big.NewInt(4), scr.Value)
				require.Equal(t, originalHash, scr.OriginalTxHash)
				require.Equal(t, hash, scr.PrevTxHash)
				require.Equal(t, message, scr.ReturnMessage)
				if tc.forwardFail {
					return expectedErr
				}
				return nil
			}}
			sc, err := NewSmartContractProcessor(args)
			require.NoError(t, err)
			tx := &smartContractResult.SmartContractResult{SndAddr: sender, RcvAddr: receiver, RelayerAddr: relayer, RelayedValue: big.NewInt(4), Value: big.NewInt(9), OriginalTxHash: originalHash}
			entry, err := sc.processForRelayerWhenError(tx, hash, message)
			switch {
			case tc.loadFail || tc.saveFail || tc.forwardFail:
				require.ErrorIs(t, err, expectedErr)
				require.Nil(t, entry)
			default:
				require.NoError(t, err)
				require.Equal(t, []byte(core.SignalErrorOperation), entry.Identifier)
				require.Equal(t, receiver, entry.Address)
				require.Equal(t, [][]byte{relayer, message}, entry.Topics)
			}
			if tc.remote || tc.loadFail {
				require.Equal(t, big.NewInt(10), account.GetBalance())
				require.Zero(t, saves)
			} else {
				require.Equal(t, big.NewInt(14), account.GetBalance())
				require.Equal(t, 1, saves)
			}
			if tc.loadFail || tc.saveFail {
				require.Zero(t, forwards)
			} else {
				require.Equal(t, 1, forwards)
			}
		})
	}
}
