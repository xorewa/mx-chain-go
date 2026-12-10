package block_test

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/pubkeyConverter"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/receipt"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/ordering"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dataRetriever/dataPool"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/block/postprocess"
	"github.com/multiversx/mx-chain-go/process/coordinator"
	"github.com/multiversx/mx-chain-go/process/factory/containers"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	txproc "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/process/transactionLog"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage"
	storageCache "github.com/multiversx/mx-chain-go/storage/cache"
	"github.com/multiversx/mx-chain-go/testscommon"
	poolsMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/guardianMocks"
	vmfactory "github.com/multiversx/mx-chain-go/vm/factory"
	vmmock "github.com/multiversx/mx-chain-go/vm/mock"
	vmprocess "github.com/multiversx/mx-chain-go/vm/process"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

// The output owners run unchanged; only the execution supplier is a fixture.
// A labelled VM observation is supplied to the real log and intermediate
// processors. No VM invocation or actual protected-route credit is asserted.
type qualR24SP221Publication struct {
	executeVM func() (*vmcommon.VMOutput, error)
	vmOutputs []*vmcommon.VMOutput
	self      uint32
	*testscommon.TransactionCoordinatorMock
	pool              *poolsMock.PoolsHolderStub
	cache, miniblocks storage.Cacher
	owner             process.TransactionCoordinator
	logs              process.TransactionLogProcessor
	receipt, scr      process.IntermediateTransactionHandler
	order             common.TxExecutionOrderHandler
	tx                *transaction.Transaction
	txHash            []byte
	result            *smartContractResult.SmartContractResult
	refund            *receipt.Receipt
}

func (p *qualR24SP221Publication) GetAllCurrentLogs() []data.LogDataHandler {
	return p.logs.GetAllCurrentLogs()
}

func qualR24SP221NewPublication(t *testing.T, store, peer state.AccountsAdapter, chainName string) *qualR24SP221Publication {
	t.Helper()
	codec, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	self := uint32(0)
	if chainName == "meta" {
		self = core.MetachainShardId
	}
	coord, err := sharding.NewMultiShardCoordinator(2, self)
	require.NoError(t, err)
	converter, err := pubkeyConverter.NewBech32PubkeyConverter(32, "erd")
	require.NoError(t, err)
	p := &qualR24SP221Publication{self: self, pool: initDataPool(), order: ordering.NewOrderedCollection()}
	p.cache, err = storageCache.NewLRUCache(64)
	require.NoError(t, err)
	p.miniblocks, err = storageCache.NewLRUCache(64)
	require.NoError(t, err)
	p.pool.PostProcessTransactionsCalled = func() storage.Cacher { return p.cache }
	p.pool.ExecutedMiniBlocksCalled = func() storage.Cacher { return p.miniblocks }
	p.logs, err = transactionLog.NewTxLogProcessor(transactionLog.ArgTxLogProcessor{Marshalizer: codec})
	require.NoError(t, err)
	db := dataRetriever.NewChainStorer()
	db.AddStorer(dataRetriever.UnsignedTransactionUnit, testscommon.CreateMemUnit())
	t.Cleanup(func() { require.NoError(t, db.CloseAll()) })
	p.receipt, err = postprocess.NewOneMiniBlockPostProcessor(hasher, codec, coord, db, block.ReceiptBlock, dataRetriever.UnsignedTransactionUnit, &economicsmocks.EconomicsHandlerMock{})
	require.NoError(t, err)
	p.scr, err = postprocess.NewIntermediateResultsProcessor(postprocess.ArgsNewIntermediateResultsProcessor{
		Hasher: hasher, Marshalizer: codec, Coordinator: coord, PubkeyConv: converter, Store: db,
		BlockType: block.SmartContractResultBlock, CurrTxs: dataPool.NewCurrentBlockTransactionsPool(), EconomicsFee: &economicsmocks.EconomicsHandlerMock{},
		EnableEpochsHandler:     enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.KeepExecOrderOnCreatedSCRsFlag),
		TxExecutionOrderHandler: p.order,
	})
	require.NoError(t, err)
	container := containers.NewIntermediateTransactionHandlersContainer()
	require.NoError(t, container.Add(block.ReceiptBlock, p.receipt))
	require.NoError(t, container.Add(block.SmartContractResultBlock, p.scr))
	args := createMockTransactionCoordinatorArguments(store, p.pool, containers.NewPreProcessorsContainer(), containers.NewPreProcessorsContainer())
	args.InterProcessors, args.Hasher, args.Marshalizer, args.ShardCoordinator, args.TransactionsLogProcessor, args.TxExecutionOrderHandler = container, hasher, codec, coord, p.logs, p.order
	p.owner, err = coordinator.NewTransactionCoordinator(args)
	require.NoError(t, err)
	p.tx = &transaction.Transaction{Value: big.NewInt(0), SndAddr: []byte("ordinary fixture sender"), RcvAddr: []byte("ordinary fixture receiver")}
	// As actual postprocessors require complete account addresses, use
	// deterministic synthetic addresses in the indicated shard.
	p.tx.SndAddr = make([]byte, 32)
	p.tx.RcvAddr = make([]byte, 32)
	for i := range p.tx.SndAddr {
		p.tx.SndAddr[i] = 0x22
		p.tx.RcvAddr[i] = 0x44
	}
	if chainName == "meta" {
		// The supplied observations are not executions in the meta VM.
		// Use the actual native metachain-address convention for the workset.
		clear(p.tx.SndAddr)
		clear(p.tx.RcvAddr)
		p.tx.SndAddr[25], p.tx.SndAddr[31] = 1, 0xff
		p.tx.RcvAddr[25], p.tx.RcvAddr[31] = 2, 0xff
	}
	require.Equal(t, self, coord.ComputeId(p.tx.SndAddr))
	require.Equal(t, self, coord.ComputeId(p.tx.RcvAddr))
	p.txHash, err = core.CalculateHash(codec, hasher, p.tx)
	require.NoError(t, err)
	p.result = &smartContractResult.SmartContractResult{Value: big.NewInt(3), SndAddr: p.tx.SndAddr, RcvAddr: p.tx.RcvAddr, OriginalTxHash: p.txHash, PrevTxHash: p.txHash, Data: []byte("ordinary result")}
	p.refund = &receipt.Receipt{Value: big.NewInt(4), SndAddr: p.tx.SndAddr, TxHash: p.txHash, Data: []byte("ordinary refund")}
	if chainName == "meta" {
		p.executeVM = qualR24SP221OrdinarySystemVM(t, store, peer, p.tx)
	}
	return p
}

func (p *qualR24SP221Publication) populate() error {
	p.order.Add(p.txHash)
	p.receipt.InitProcessedResults(p.txHash, nil)
	p.scr.InitProcessedResults(p.txHash, nil)
	if err := p.receipt.AddIntermediateTransactions([]data.TransactionHandler{p.refund}, p.txHash); err != nil {
		return err
	}
	if err := p.scr.AddIntermediateTransactions([]data.TransactionHandler{p.result}, p.txHash); err != nil {
		return err
	}
	logs := []*vmcommon.LogEntry{{Address: p.tx.RcvAddr, Identifier: []byte("ordinary completed"), Topics: [][]byte{[]byte("selected")}, Data: [][]byte{[]byte("result")}}}
	if p.executeVM != nil {
		logs = p.vmOutputs[len(p.vmOutputs)-1].Logs
	}
	return p.logs.SaveLog(p.txHash, p.tx, logs)
}
func (p *qualR24SP221Publication) verify(t *testing.T, headerHash []byte, result data.BaseExecutionResultHandler) {
	t.Helper()
	if p.executeVM != nil {
		require.Len(t, p.vmOutputs, 2)
		require.Equal(t, p.vmOutputs[0], p.vmOutputs[1])
		for _, output := range p.vmOutputs {
			require.Equal(t, vmcommon.Ok, output.ReturnCode)
			require.Equal(t, uint64(6), output.GasRemaining)
			require.Equal(t, big.NewInt(0), output.GasRefund)
			require.Equal(t, [][]byte{[]byte("result")}, output.ReturnData)
			require.Len(t, output.Logs, 1)
			require.Len(t, output.OutputAccounts, 1)
		}
	}
	records, err := common.GetCachedIntermediateTxs(p.cache, headerHash)
	require.NoError(t, err)
	codec, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	for kind, want := range map[block.Type]data.TransactionHandler{block.SmartContractResultBlock: p.result, block.ReceiptBlock: p.refund} {
		hash, e := core.CalculateHash(codec, hasher, want)
		require.NoError(t, e)
		require.Len(t, records[kind], 1)
		require.Equal(t, want, records[kind][string(hash)])
	}
	logs, err := common.GetCachedLogs(p.cache, headerHash)
	require.NoError(t, err)
	require.Len(t, logs, 1)
	require.Equal(t, string(p.txHash), logs[0].GetTxHash())
	require.Equal(t, &transaction.Log{Address: p.tx.RcvAddr, Events: []*transaction.Event{{Address: p.tx.RcvAddr, Identifier: []byte("ordinary completed"), Topics: [][]byte{[]byte("selected")}, Data: []byte("result"), AdditionalData: [][]byte{[]byte("result")}}}}, logs[0].GetLogHandler())
	gas, err := common.GetCacheHeaderGasData(p.cache, headerHash)
	require.NoError(t, err)
	require.Equal(t, uint64(21), gas.GasProvided)
	require.Equal(t, uint64(4), gas.GasRefunded)
	require.Equal(t, uint64(2), gas.GasPenalized)
	order, err := common.GetCachedOrderedTxHashes(p.cache, headerHash)
	require.NoError(t, err)
	scrHash, err := core.CalculateHash(codec, hasher, p.result)
	require.NoError(t, err)
	require.Equal(t, [][]byte{p.txHash, scrHash}, order)
	miniBlocks, err := common.GetCachedMbs(p.miniblocks, codec, headerHash)
	require.NoError(t, err)
	refundHash, err := core.CalculateHash(codec, hasher, p.refund)
	require.NoError(t, err)
	expectedMbs := []*block.MiniBlock{
		{Type: block.SmartContractResultBlock, SenderShardID: p.self, ReceiverShardID: p.self, TxHashes: [][]byte{scrHash}},
		{Type: block.ReceiptBlock, SenderShardID: p.self, ReceiverShardID: p.self, TxHashes: [][]byte{refundHash}},
	}
	require.Equal(t, expectedMbs, miniBlocks)
	var hashes [][]byte
	for _, mb := range expectedMbs {
		hash, e := core.CalculateHash(codec, hasher, mb)
		require.NoError(t, e)
		hashes = append(hashes, hash)
	}
	receiptHash, err := core.CalculateHash(codec, hasher, &batch.Batch{Data: hashes})
	require.NoError(t, err)
	switch r := result.(type) {
	case *block.ExecutionResult:
		require.Equal(t, receiptHash, r.ReceiptsHash)
	case *block.MetaExecutionResult:
		require.Equal(t, receiptHash, r.ReceiptsHash)
	default:
		t.Fatalf("unexpected native result %T", result)
	}
}

// This ordinary transfer uses the same actual user store as the native
// processor. It is replayed after ordinary candidate restoration.
func qualR24SP221Transfer(t *testing.T, store state.AccountsAdapter, fees process.TransactionFeeHandler) (func() error, func(bool)) {
	t.Helper()
	from, to := make([]byte, 32), make([]byte, 32)
	for i := range from {
		from[i] = 0x62
		to[i] = 0x64
	}
	for _, x := range []struct {
		address []byte
		balance int64
	}{{from, 30}, {to, 3}} {
		a, e := store.LoadAccount(x.address)
		require.NoError(t, e)
		require.NoError(t, a.(state.UserAccountHandler).AddToBalance(big.NewInt(x.balance)))
		require.NoError(t, store.SaveAccount(a))
	}
	codec := &marshal.GogoProtoMarshalizer{}
	pub, err := pubkeyConverter.NewBech32PubkeyConverter(32, "erd")
	require.NoError(t, err)
	tx, err := txproc.NewTxProcessor(txproc.ArgsNewTxProcessor{
		Accounts: store, Hasher: blake2b.NewBlake2b(), PubkeyConv: pub, Marshalizer: codec, SignMarshalizer: codec,
		ShardCoordinator: mock.NewOneShardCoordinatorMock(), ScProcessor: &testscommon.SCProcessorMock{}, TxFeeHandler: fees,
		TxTypeHandler: &testscommon.TxTypeHandlerMock{}, EconomicsFee: &economicsmocks.EconomicsHandlerMock{},
		ReceiptForwarder: &mock.IntermediateTransactionHandlerMock{}, BadTxForwarder: &mock.IntermediateTransactionHandlerMock{},
		ArgsParser: &testscommon.ArgumentParserMock{}, ScrForwarder: &mock.IntermediateTransactionHandlerMock{},
		EnableEpochsHandler: enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.PenalizedTooMuchGasFlag, common.FixRelayedBaseCostFlag),
		GuardianChecker:     &guardianMocks.GuardedAccountHandlerStub{}, TxVersionChecker: &testscommon.TxVersionCheckerStub{},
		TxLogsProcessor: &mock.TxLogsProcessorStub{}, EnableRoundsHandler: &testscommon.EnableRoundsHandlerStub{},
	})
	require.NoError(t, err)
	return func() error {
			code, e := tx.ProcessTransaction(&transaction.Transaction{Nonce: 0, SndAddr: from, RcvAddr: to, Value: big.NewInt(7)})
			if e != nil {
				return e
			}
			if code != vmcommon.Ok {
				return process.ErrFailedTransaction
			}
			return nil
		}, func(done bool) {
			t.Helper()
			left, right, nonce := int64(30), int64(3), uint64(0)
			if done {
				left, right, nonce = 23, 10, 1
			}
			a, e := store.GetExistingAccount(from)
			require.NoError(t, e)
			require.Equal(t, big.NewInt(left), a.(state.UserAccountHandler).GetBalance())
			require.Equal(t, nonce, a.GetNonce())
			b, e := store.GetExistingAccount(to)
			require.NoError(t, e)
			require.Equal(t, big.NewInt(right), b.(state.UserAccountHandler).GetBalance())
		}
}

// The actual System VM and EEI reconstruct the ordinary fixture contract's
// return data, gas and log output. The contract does not mutate state or use
// any real system-contract address. Its execution is repeated after rollback.
func qualR24SP221OrdinarySystemVM(t *testing.T, user, peer state.AccountsAdapter, tx *transaction.Transaction) func() (*vmcommon.VMOutput, error) {
	t.Helper()
	host, err := systemSmartContracts.NewVMContext(systemSmartContracts.VMContextArgs{
		BlockChainHook: &vmmock.BlockChainHookStub{},
		CryptoHook:     hooks.NewVMCryptoHook(), InputParser: parsers.NewCallArgsParser(),
		ValidatorAccountsDB: peer, UserAccountsDB: user, ChanceComputer: &vmmock.RaterMock{},
		EnableEpochsHandler: enableEpochsHandlerMock.NewEnableEpochsHandlerStub(),
	})
	require.NoError(t, err)
	contracts := vmfactory.NewSystemSCContainer()
	require.NoError(t, contracts.Add(tx.RcvAddr, &vmmock.SystemSCStub{ExecuteCalled: func(input *vmcommon.ContractCallInput) vmcommon.ReturnCode {
		if err := host.UseGas(15); err != nil {
			return vmcommon.OutOfGas
		}
		host.Finish([]byte("result"))
		host.AddLogEntry(&vmcommon.LogEntry{Address: input.RecipientAddr, Identifier: []byte("ordinary completed"), Topics: [][]byte{[]byte("selected")}, Data: [][]byte{[]byte("result")}})
		return vmcommon.Ok
	}}))
	require.NoError(t, host.SetSystemSCContainer(contracts))
	runtime, err := vmprocess.NewSystemVM(vmprocess.ArgsNewSystemVM{
		SystemEI: host, SystemContracts: contracts, VmType: []byte("ordinary fixture"),
		GasSchedule: testscommon.NewGasScheduleNotifierMock(map[string]map[string]uint64{
			common.BaseOpsAPICost: {common.AsyncCallStepField: 1, common.AsyncCallbackGasLockField: 1},
		}),
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, runtime.Close()) })
	return func() (*vmcommon.VMOutput, error) {
		return runtime.RunSmartContractCall(&vmcommon.ContractCallInput{
			VMInput:       vmcommon.VMInput{CallerAddr: tx.SndAddr, CallValue: big.NewInt(0), GasProvided: 21},
			RecipientAddr: tx.RcvAddr, Function: "ordinaryFixture",
		})
	}
}
