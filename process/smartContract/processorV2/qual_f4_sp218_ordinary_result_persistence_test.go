package processorV2

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/block/postprocess"
	"github.com/multiversx/mx-chain-go/process/coordinator"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/process/transactionLog"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/genericMocks"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

// Ordinary native SCR receipt is a destination-side credit. Exercise the
// actual transaction classifier, result processor, account trie, fee owner
// and transaction log writer with wholly local, synthetic ordinary inputs.
func TestQualF4SP218OrdinaryNativeResultPersistence(t *testing.T) {
	for _, tc := range []struct {
		name        string
		sourceShard byte
		value       int64
		payload     string
		completed   bool
	}{
		{"local-value-only", 0, 17, "", true},
		{"remote-return", 1, 23, "@6f6b@72656365697074", true},
		{"remote-ordinary-data", 1, 7, "@72656365697074", false},
		{"local-no-value", 0, 0, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			receiver := bytes.Repeat([]byte{0x42}, 32)
			receiver[31] = 0
			source := make([]byte, 32)
			source[8], source[10], source[31] = 5, 1, tc.sourceShard
			require.True(t, core.IsSmartContractAddress(source))
			require.False(t, core.IsSmartContractAddress(receiver))

			db := qualPartialsR01Accounts(t)
			initialize := func(address []byte, balance int64) {
				a, err := db.LoadAccount(address)
				require.NoError(t, err)
				user := a.(state.UserAccountHandler)
				require.NoError(t, user.AddToBalance(big.NewInt(balance)))
				user.IncreaseNonce(4)
				user.AddToDeveloperReward(big.NewInt(3))
				require.NoError(t, db.SaveAccount(user))
			}
			initialize(receiver, 100)
			if tc.sourceShard == 0 {
				initialize(source, 500)
			}
			initialRoot, err := db.Commit()
			require.NoError(t, err)

			codec, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
			shards := mock.NewMultiShardsCoordinatorMock(2)
			shards.ComputeIdCalled = func(address []byte) uint32 { return uint32(address[31]) }
			args := createMockSmartContractProcessorArguments()
			args.AccountsDB, args.Marshalizer, args.Hasher, args.ShardCoordinator = db, codec, hasher, shards
			args.ArgsParser = smartContract.NewArgumentParser()
			args.EnableEpochsHandler = enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.ESDTMetadataContinuousCleanupFlag, common.SCDeployFlag)
			transferParser, err := parsers.NewESDTTransferParser(codec)
			require.NoError(t, err)
			args.TxTypeHandler, err = coordinator.NewTxTypeHandler(coordinator.ArgNewTxTypeHandler{
				PubkeyConverter: args.PubkeyConv, ShardCoordinator: shards, BuiltInFunctions: args.BuiltInFunctions,
				ArgumentParser: parsers.NewCallArgsParser(), ESDTTransferParser: transferParser, EnableEpochsHandler: args.EnableEpochsHandler,
			})
			require.NoError(t, err)
			fees := postprocess.NewFeeAccumulator()
			fees.ProcessTransactionFee(big.NewInt(11), big.NewInt(2), hasher.Compute("earlier ordinary fee"))
			args.TxFeeHandler = fees
			logStore := genericMocks.NewStorerMock()
			logs, err := transactionLog.NewTxLogProcessor(transactionLog.ArgTxLogProcessor{
				Storer: logStore, Marshalizer: codec, SaveInStorageEnabled: true,
			})
			require.NoError(t, err)
			args.TxLogsProcessor = logs
			sc, err := NewSmartContractProcessorV2(args)
			require.NoError(t, err)

			scr := &smartContractResult.SmartContractResult{
				SndAddr: source, RcvAddr: receiver, Value: big.NewInt(tc.value), Nonce: 9,
				Data: []byte(tc.payload), GasPrice: 2, CallType: vmData.DirectCall,
				OriginalTxHash: hasher.Compute("ordinary originating transaction"),
				PrevTxHash:     hasher.Compute("ordinary previous result"),
			}
			kind, _, relayed := args.TxTypeHandler.ComputeTransactionType(scr)
			require.Equal(t, process.MoveBalance, kind)
			require.False(t, relayed)
			hash, err := core.CalculateHash(codec, hasher, scr)
			require.NoError(t, err)
			code, err := sc.ProcessSmartContractResult(scr)
			require.NoError(t, err)
			require.Equal(t, vmcommon.Ok, code)
			require.Equal(t, big.NewInt(11), fees.GetAccumulatedFees())
			require.Equal(t, big.NewInt(2), fees.GetDeveloperFees())

			root, err := db.Commit()
			require.NoError(t, err)
			if tc.value == 0 {
				require.Equal(t, initialRoot, root)
			} else {
				require.NotEqual(t, initialRoot, root)
			}
			require.NoError(t, db.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
			check := func(address []byte, balance int64) {
				a, err := db.GetExistingAccount(address)
				require.NoError(t, err)
				user := a.(state.UserAccountHandler)
				require.Equal(t, big.NewInt(balance), user.GetBalance())
				require.Equal(t, uint64(4), user.GetNonce())
				require.Equal(t, big.NewInt(3), user.GetDeveloperReward())
			}
			check(receiver, 100+tc.value)
			if tc.sourceShard == 0 {
				check(source, 500)
			} else {
				_, err = db.GetExistingAccount(source)
				require.ErrorIs(t, err, state.ErrAccNotFound)
			}

			logs.Clean()
			readback, err := transactionLog.NewTxLogProcessor(transactionLog.ArgTxLogProcessor{
				Storer: logStore, Marshalizer: codec, SaveInStorageEnabled: true,
			})
			require.NoError(t, err)
			logEntry, err := readback.GetLog(hash)
			if !tc.completed {
				require.ErrorIs(t, err, process.ErrLogNotFound)
				return
			}
			require.NoError(t, err)
			nativeLog, ok := logEntry.(*transaction.Log)
			require.True(t, ok)
			require.Equal(t, receiver, nativeLog.Address)
			require.Len(t, nativeLog.Events, 1)
			require.Equal(t, []byte("completedTxEvent"), nativeLog.Events[0].Identifier)
			require.Equal(t, receiver, nativeLog.Events[0].Address)
			require.Equal(t, [][]byte{scr.PrevTxHash}, nativeLog.Events[0].Topics)
		})
	}
}
