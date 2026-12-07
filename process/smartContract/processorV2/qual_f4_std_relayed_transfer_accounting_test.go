package processorV2

import (
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/pubkeyConverter"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/hashing/keccak"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-crypto-go/signing"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519/singlesig"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/block/postprocess"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	txOrderMock "github.com/multiversx/mx-chain-go/testscommon/common"
	dataMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/epochNotifier"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// Ordinary V2 component execution uses the real native ESDT builtin, blockchain
// hook, fee accumulator and account journal. Signature admission is upstream
// of this component; the fixture nevertheless uses signed ordinary originals.
func TestQualF4StdRelayedV2NativeTransferAccounting(t *testing.T) {
	qualF4StdRelayedV2NativeAccounting(t, false, false)
}

func TestQualF4StdRelayedV2NativeMixedBatchAccounting(t *testing.T) {
	t.Run("token-then-native", func(t *testing.T) {
		qualF4StdRelayedV2NativeAccounting(t, true, false)
	})
	t.Run("native-then-token", func(t *testing.T) {
		qualF4StdRelayedV2NativeAccounting(t, true, true)
	})
}

func qualF4StdRelayedV2NativeAccounting(t *testing.T, mixedBatch, nativeFirst bool) {
	const moveGas, transferGas, gasPrice = 100, 200, 2
	gasLimit, chargedGas, nativeValue := uint64(500), uint64(moveGas+transferGas), int64(0)
	if mixedBatch {
		gasLimit, chargedGas, nativeValue = 700, moveGas+2*transferGas, 11
	}
	db := qualPartialsR01Accounts(t)
	codec, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	keyGen := signing.NewKeyGenerator(ed25519.NewEd25519())
	senderKey, senderPub := keyGen.GeneratePair()
	relayerKey, relayerPub := keyGen.GeneratePair()
	_, receiverPub := keyGen.GeneratePair()
	sender, err := senderPub.ToByteArray()
	require.NoError(t, err)
	receiver, err := receiverPub.ToByteArray()
	require.NoError(t, err)
	relayer, err := relayerPub.ToByteArray()
	require.NoError(t, err)
	token := []byte("SAMPLE-abcdef")
	tokenKey := append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), token...)
	load := func(addr []byte) state.UserAccountHandler {
		account, loadErr := db.LoadAccount(addr)
		require.NoError(t, loadErr)
		return account.(state.UserAccountHandler)
	}
	for _, addr := range [][]byte{sender, receiver, relayer} {
		account := load(addr)
		require.NoError(t, account.AddToBalance(big.NewInt(5000)))
		require.NoError(t, db.SaveAccount(account))
	}
	for i, addr := range [][]byte{sender, receiver} {
		account := load(addr)
		value, marshalErr := codec.Marshal(&esdt.ESDigitalToken{Type: uint32(core.Fungible), Value: big.NewInt([]int64{20, 3}[i])})
		require.NoError(t, marshalErr)
		require.NoError(t, account.SaveKeyValue(tokenKey, value))
		require.NoError(t, db.SaveAccount(account))
	}
	_, err = db.Commit()
	require.NoError(t, err)

	tx := &transaction.Transaction{SndAddr: sender, RcvAddr: receiver, RelayerAddr: relayer,
		Value: big.NewInt(0), GasPrice: gasPrice, GasLimit: gasLimit,
		ChainID: []byte("ordinary-test"), Version: 2, Data: []byte("ESDTTransfer@53414d504c452d616263646566@07")}
	if mixedBatch {
		tx.RcvAddr = sender
		tokenLeg := hex.EncodeToString(token) + "@00@07"
		nativeLeg := hex.EncodeToString([]byte(vmcommon.EGLDIdentifier)) + "@00@0b"
		if nativeFirst {
			tokenLeg, nativeLeg = nativeLeg, tokenLeg
		}
		tx.Data = []byte(core.BuiltInFunctionMultiESDTNFTTransfer + "@" + hex.EncodeToString(receiver) +
			"@02@" + tokenLeg + "@" + nativeLeg)
	}
	converter, err := pubkeyConverter.NewBech32PubkeyConverter(32, "erd")
	require.NoError(t, err)
	message, err := tx.GetDataForSigning(converter, &marshal.JsonMarshalizer{}, keccak.NewKeccak())
	require.NoError(t, err)
	signer := &singlesig.Ed25519Signer{}
	tx.Signature, err = signer.Sign(senderKey, message)
	require.NoError(t, err)
	tx.RelayerSignature, err = signer.Sign(relayerKey, message)
	require.NoError(t, err)
	require.NoError(t, signer.Verify(senderPub, message, tx.Signature))
	require.NoError(t, signer.Verify(relayerPub, message, tx.RelayerSignature))
	txHash, err := core.CalculateHash(codec, hasher, tx)
	require.NoError(t, err)

	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.SCDeployFlag, common.BuiltInFunctionsFlag,
		common.RelayedTransactionsV3Flag, common.RelayedTransactionsV3FixESDTTransferFlag, common.EGLDInESDTMultiTransferFlag)
	coordinator := mock.NewOneShardCoordinatorMock()
	settings, err := builtInFunctions.NewESDTGlobalSettingsFunc(db, codec, true, core.BuiltInFunctionESDTPause, func() bool { return true })
	require.NoError(t, err)
	roles, err := builtInFunctions.NewESDTRolesFunc(codec, true)
	require.NoError(t, err)
	transfer, err := builtInFunctions.NewESDTTransferFunc(transferGas, codec, settings, coordinator, roles, flags)
	require.NoError(t, err)
	storage, err := builtInFunctions.NewESDTDataStorage(builtInFunctions.ArgsNewESDTDataStorage{
		Accounts: db, Marshalizer: codec, GlobalSettingsHandler: settings, EnableEpochsHandler: flags, ShardCoordinator: coordinator,
	})
	require.NoError(t, err)
	multi, err := builtInFunctions.NewESDTNFTMultiTransferFunc(transferGas, codec, settings, db,
		coordinator, vmcommon.BaseOperationCost{}, flags, roles, storage)
	require.NoError(t, err)
	container := builtInFunctions.NewBuiltInFunctionContainer()
	require.NoError(t, container.Add(core.BuiltInFunctionMultiESDTNFTTransfer, multi))
	require.NoError(t, container.Add(core.BuiltInFunctionESDTTransfer, transfer))
	pool := dataMock.NewPoolsHolderMock()
	t.Cleanup(func() { require.NoError(t, pool.Close()) })
	hook, err := hooks.NewBlockChainHookImpl(hooks.ArgBlockChainHook{
		Accounts: db, PubkeyConv: converter, StorageService: &storageMock.ChainStorerStub{},
		BlockChain: &testscommon.ChainHandlerStub{}, ShardCoordinator: coordinator, Marshalizer: codec,
		Uint64Converter: &mock.Uint64ByteSliceConverterMock{}, BuiltInFunctions: container,
		NFTStorageHandler: storage, GlobalSettingsHandler: settings,
		DataPool: pool, CompiledSCPool: pool.SmartContracts(), EpochNotifier: &epochNotifier.EpochNotifierStub{},
		EnableEpochsHandler: flags, NilCompiledSCStore: true,
		GasSchedule: testscommon.NewGasScheduleNotifierMock(make(map[string]map[string]uint64)),
		Counter:     &testscommon.BlockChainHookCounterStub{}, MissingTrieNodesNotifier: &testscommon.MissingTrieNodesNotifierStub{},
		EpochStartTrigger: &testscommon.EpochStartTriggerStub{}, RoundHandler: &testscommon.RoundHandlerMock{},
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, hook.Close()) })
	payable, err := builtInFunctions.NewPayableCheckFunc(hook, flags)
	require.NoError(t, err)
	require.NoError(t, transfer.SetPayableChecker(payable))
	require.NoError(t, multi.SetPayableChecker(payable))

	args := createMockSmartContractProcessorArguments()
	args.AccountsDB, args.Marshalizer, args.Hasher = db, codec, hasher
	args.BlockChainHook, args.BuiltInFunctions, args.ShardCoordinator = hook, container, coordinator
	args.EnableEpochsHandler, args.ArgsParser = flags, smartContract.NewArgumentParser()
	args.TxTypeHandler = &testscommon.TxTypeHandlerMock{ComputeTransactionTypeCalled: func(data.TransactionHandler) (process.TransactionType, process.TransactionType, bool) {
		return process.BuiltInFunctionCall, process.MoveBalance, false
	}}
	economics := args.EconomicsFee.(*economicsmocks.EconomicsHandlerMock)
	economics.ComputeGasLimitCalled = func(data.TransactionWithFeeHandler) uint64 { return moveGas }
	economics.ComputeMoveBalanceFeeCalled = func(data.TransactionWithFeeHandler) *big.Int { return big.NewInt(moveGas * gasPrice) }
	fees := postprocess.NewFeeAccumulator()
	args.TxFeeHandler = fees
	forwarder, err := postprocess.NewIntermediateResultsProcessor(postprocess.ArgsNewIntermediateResultsProcessor{
		Hasher: hasher, Marshalizer: codec, Coordinator: coordinator, PubkeyConv: converter,
		Store: &storageMock.ChainStorerStub{}, BlockType: block.SmartContractResultBlock,
		CurrTxs: &mock.TxForCurrentBlockStub{}, EconomicsFee: economics, EnableEpochsHandler: flags,
		TxExecutionOrderHandler: &txOrderMock.TxExecutionOrderHandlerStub{},
	})
	require.NoError(t, err)
	args.ScrForwarder = forwarder
	var logs []*vmcommon.LogEntry
	args.TxLogsProcessor = &mock.TxLogsProcessorStub{SaveLogCalled: func(hash []byte, original data.TransactionHandler, entries []*vmcommon.LogEntry) error {
		require.Equal(t, txHash, hash)
		require.Same(t, tx, original)
		logs = entries
		return nil
	}}
	var refunded uint64
	args.GasHandler = &testscommon.GasHandlerStub{SetGasRefundedCalled: func(gas uint64, hash []byte) {
		require.Equal(t, txHash, hash)
		refunded = gas
	}}
	sc, err := NewSmartContractProcessorV2(args)
	require.NoError(t, err)
	sourceAccount := load(sender)
	destinationAccount := sourceAccount
	if !mixedBatch {
		destinationAccount = load(receiver)
	}
	// The shard processor uses the same account instance for a self-addressed
	// multi-transfer original (baseTxProcessor.getAccounts).
	code, err := sc.ExecuteBuiltInFunction(tx, sourceAccount, destinationAccount)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.Equal(t, gasLimit-chargedGas, refunded)
	require.Equal(t, big.NewInt(int64(chargedGas)*gasPrice), fees.GetAccumulatedFees())
	require.Zero(t, fees.GetDeveloperFees().Sign())
	function := core.BuiltInFunctionESDTTransfer
	expectedTopics := [][][]byte{{token, {}, {7}, receiver}}
	if mixedBatch {
		function = core.BuiltInFunctionMultiESDTNFTTransfer
		expectedTopics = append(expectedTopics, [][]byte{[]byte(vmcommon.EGLDIdentifier), {}, {11}, receiver})
		if nativeFirst {
			expectedTopics[0], expectedTopics[1] = expectedTopics[1], expectedTopics[0]
		}
	}
	var actualTopics [][][]byte
	for _, entry := range logs {
		if string(entry.Identifier) == function {
			require.Equal(t, sender, entry.Address)
			actualTopics = append(actualTopics, entry.Topics)
		}
	}
	require.Equal(t, expectedTopics, actualTopics)
	// Count the distinct canonical SCRs in the native result store rather
	// than the calls made to a mock accumulating handler.
	results := forwarder.GetAllCurrentFinishedTxs()
	require.Len(t, results, 1)
	for resultHash, result := range results {
		scr := result.(*smartContractResult.SmartContractResult)
		hash, hashErr := core.CalculateHash(codec, hasher, scr)
		require.NoError(t, hashErr)
		require.Equal(t, string(hash), resultHash)
		require.Equal(t, relayer, scr.RcvAddr)
		require.Equal(t, sender, scr.OriginalSender)
		require.Equal(t, txHash, scr.OriginalTxHash)
		require.Equal(t, txHash, scr.PrevTxHash)
		require.Equal(t, big.NewInt(int64(gasLimit-chargedGas)*gasPrice), scr.Value)
	}

	root, err := db.Commit()
	require.NoError(t, err)
	require.NoError(t, db.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
	for i, addr := range [][]byte{sender, receiver, relayer} {
		account, getErr := db.GetExistingAccount(addr)
		require.NoError(t, getErr)
		user := account.(state.UserAccountHandler)
		require.Equal(t, []uint64{1, 0, 0}[i], user.GetNonce())
		require.Equal(t, big.NewInt([]int64{5000 - nativeValue, 5000 + nativeValue, 5000 - int64(chargedGas)*gasPrice}[i]), user.GetBalance())
		if i < 2 {
			raw, _, readErr := user.RetrieveValue(tokenKey)
			require.NoError(t, readErr)
			var holding esdt.ESDigitalToken
			require.NoError(t, codec.Unmarshal(&holding, raw))
			require.Equal(t, big.NewInt([]int64{13, 10}[i]), holding.Value)
		}
	}
}
