package processorV2

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/state"
	stateDisabled "github.com/multiversx/mx-chain-go/state/disabled"
	"github.com/multiversx/mx-chain-go/state/factory"
	pruningDisabled "github.com/multiversx/mx-chain-go/state/storagePruningManager/disabled"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/storageManager"
	"github.com/multiversx/mx-chain-go/trie"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Ordinary VM output presentation: the callback status and its computation
// budget must agree with the native result when no outbound transfer is
// associated. This is a read of ordinary inputs, not callback execution,
// settlement, authority, replay or native evidence of a transaction.
func TestQualFresh19OrdinaryCallbackStatusReadback(t *testing.T) {
	mem := testscommon.NewMemDbMock()
	codec, hash := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	storage := &storageManager.StorageManagerStub{GetCalled: mem.Get, PutCalled: mem.Put,
		GetFromCurrentEpochCalled: mem.Get, GetIdentifierCalled: mem.GetIdentifier, GetStateStatsHandlerCalled: mem.GetStateStatsHandler}
	tr, err := trie.NewTrie(storage, codec, hash, flags, 5)
	require.NoError(t, err)
	collector := stateDisabled.NewDisabledStateAccessesCollector()
	creator, err := factory.NewAccountCreator(factory.ArgsAccountCreator{Hasher: hash, Marshaller: codec,
		EnableEpochsHandler: flags, StateAccessesCollector: collector})
	require.NoError(t, err)
	db, err := state.NewAccountsDB(state.ArgsAccountsDB{Trie: tr, Hasher: hash, Marshaller: codec,
		AccountFactory: creator, StateAccessesCollector: collector, StoragePruningManager: pruningDisabled.NewDisabledStoragePruningManager(),
		SnapshotsManager: stateDisabled.NewDisabledSnapshotsManager(), AddressConverter: testscommon.NewPubkeyConverterMock(32)})
	require.NoError(t, err)
	defer func() { require.NoError(t, db.Close()) }()
	contract := func(tag byte) []byte {
		address := make([]byte, 32)
		address[8], address[10] = 5, tag
		require.True(t, core.IsSmartContractAddress(address))
		return address
	}
	caller, recipient := contract(9), contract(10)
	account, err := db.LoadAccount(recipient)
	require.NoError(t, err)
	user := account.(state.UserAccountHandler)
	require.NoError(t, user.AddToBalance(big.NewInt(100)))
	require.NoError(t, db.SaveAccount(user))
	root, err := db.Commit()
	require.NoError(t, err)
	root = bytes.Clone(root)
	journal := db.JournalLen()

	args := createMockSmartContractProcessorArguments()
	args.AccountsDB, args.ArgsParser = db, smartContract.NewArgumentParser()
	shards := mock.NewMultiShardsCoordinatorMock(2)
	shards.ComputeIdCalled = func(a []byte) uint32 { return uint32(a[31]) }
	args.ShardCoordinator = shards
	sc, err := NewSmartContractProcessorV2(args)
	require.NoError(t, err)
	input := &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{
		CallerAddr: caller, OriginalCallerAddr: caller, OriginalTxHash: hash.Compute("ordinary-origin"),
		CurrentTxHash: hash.Compute("ordinary-current"), PrevTxHash: hash.Compute("ordinary-previous"),
		GasPrice: 4, GasProvided: 10000, GasLocked: 30, CallType: vmData.AsynchronousCallBack,
	}, RecipientAddr: recipient}
	parsed := &vmcommon.ParsedESDTTransfers{RcvAddr: recipient}
	for _, tc := range []struct {
		name string
		code vmcommon.ReturnCode
		want []byte
		gas  uint64
	}{
		{"successful-status", vmcommon.Ok, []byte{0}, 3000},
		{"ordinary-user-error-status", vmcommon.UserError, []byte{4}, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := &vmcommon.VMOutput{ReturnCode: tc.code, GasRemaining: tc.gas}
			got, loaded, err := sc.prepareExecutionAfterBuiltInFunc(&inputDataAfterBuiltInCall{
				vmInput: input, vmOutput: out, parsedTransfer: parsed, callType: vmData.AsynchronousCallBack,
			})
			require.NoError(t, err)
			require.NotNil(t, loaded)
			require.Equal(t, recipient, loaded.AddressBytes())
			require.Equal(t, big.NewInt(100), loaded.GetBalance())
			require.Equal(t, caller, got.CallerAddr)
			require.Equal(t, recipient, got.RecipientAddr)
			require.Equal(t, input.OriginalTxHash, got.OriginalTxHash)
			require.Equal(t, input.CurrentTxHash, got.CurrentTxHash)
			require.Equal(t, input.PrevTxHash, got.PrevTxHash)
			require.Equal(t, [][]byte{tc.want}, got.Arguments)
			require.Equal(t, tc.gas, got.GasProvided)
			require.Equal(t, uint64(4), got.GasPrice)
			require.Equal(t, uint64(30), got.GasLocked)
			require.Equal(t, "callBack", got.Function)
			require.Equal(t, vmData.AsynchronousCallBack, got.CallType)
			require.Equal(t, big.NewInt(0), got.CallValue)
			require.False(t, got.AllowInitFunction)
			require.Empty(t, got.ESDTTransfers)
			after, err := db.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after)
			require.Equal(t, journal, db.JournalLen())
			t.Logf("ordinary callback status %x %d %d %d %x %x %x %x %d", got.Arguments[0], got.GasProvided,
				got.GasPrice, got.GasLocked, got.OriginalTxHash, got.CurrentTxHash, got.PrevTxHash, after, journal)
		})
	}
}
