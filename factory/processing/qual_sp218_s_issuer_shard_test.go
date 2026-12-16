package processing

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/errChan"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/block/postprocess"
	"github.com/multiversx/mx-chain-go/process/block/preprocess"
	"github.com/multiversx/mx-chain-go/process/coordinator"
	"github.com/multiversx/mx-chain-go/process/drwa"
	processFactory "github.com/multiversx/mx-chain-go/process/factory"
	"github.com/multiversx/mx-chain-go/process/factory/containers"
	processMock "github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/process/smartContract/processorV2"
	"github.com/multiversx/mx-chain-go/process/smartContract/scrCommon"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	commonMocks "github.com/multiversx/mx-chain-go/testscommon/common"
	dataMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/epochNotifier"
	"github.com/multiversx/mx-chain-go/testscommon/guardianMocks"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/txcache"
)

// SP2-18 I1 (CASE_LIST.md dca0d106..., L6183): "The EOA issues A, registers B
// by DRWARegisterToken, issues C. The EOA's own account (balance, nonce, code,
// data-trie keys) after B's registration differs from a world without B's
// registration only by what the native issue of B writes to it" - expected
// "no DRWA-written key or field in the issuer's account".
//
// The world, Lane S's own (DEFECTS 66: the factory-built lease world's
// processing layer gives processor V2 an empty built-in container, so every
// result becomes a writeLog and none is forwarded):
//   - the metachain: Lane E's registering world over Lane H's factory-built
//     lease node, its owners and validation source unchanged; this file gives
//     the test's instance its own processing layer, built as the lease world
//     builds it but with the factory-built metachain built-ins (qualSP225
//     BuiltIns, the round-3 shard tests' creator, plus installDRWAMetachain
//     CarrierNames), so the results are forwarded and kept;
//   - the issuer's shard: a factory-built shard node (qualSP225Factory, the
//     round-3 shard registry installation installDRWAShardRegistry, the
//     factory's shard VM factory and hook) with the shard's own transaction
//     processor and processor V2 over its built-ins: it processes the
//     issuer's transaction on the sender side and every result the metachain
//     produced for that shard.

// qualSP218SFees is the lease world's fee rule.
func qualSP218SFees() *economicsmocks.EconomicsHandlerMock {
	return &economicsmocks.EconomicsHandlerMock{
		ComputeTxFeeCalled: func(tx data.TransactionWithFeeHandler) *big.Int {
			return core.SafeMul(tx.GetGasLimit(), tx.GetGasPrice())
		},
		ComputeFeeForProcessingCalled: func(tx data.TransactionWithFeeHandler, gas uint64) *big.Int {
			return core.SafeMul(tx.GetGasPrice(), gas)
		},
		ComputeGasLimitCalled:     func(data.TransactionWithFeeHandler) uint64 { return 1 },
		MaxGasLimitPerBlockCalled: func(uint32) uint64 { return 1 << 40 },
		MaxGasLimitPerTxCalled:    func() uint64 { return 1 << 40 },
	}
}

// qualSP218SMetaResults gives r's metachain the processing layer with the
// factory-built metachain built-ins; the results it forwards are kept in
// *results (and in the world's own list, which its outcome reads).
func qualSP218SMetaResults(t *testing.T, r *qualSP238Registering) *[]data.TransactionHandler {
	t.Helper()
	w := r.w
	builtIns := qualSP225BuiltIns(t, w.node.pcf, w.node.user).BuiltInFunctionContainer()
	require.NoError(t, drwa.InstallMetachainCarrierNames(builtIns))
	fees := qualSP218SFees()
	converter := testscommon.NewPubkeyConverterMock(32)
	flags := qualSP225Flags()
	vms := containers.NewVirtualMachinesContainer()
	require.NoError(t, vms.Add(processFactory.SystemVirtualMachine, w.node.system))
	esdtParser, err := parsers.NewESDTTransferParser(&marshal.GogoProtoMarshalizer{})
	require.NoError(t, err)
	kinds, err := coordinator.NewTxTypeHandler(coordinator.ArgNewTxTypeHandler{
		PubkeyConverter: converter, ShardCoordinator: w.shards, BuiltInFunctions: builtIns,
		ArgumentParser: parsers.NewCallArgsParser(), ESDTTransferParser: esdtParser, EnableEpochsHandler: flags,
	})
	require.NoError(t, err)
	kept := &[]data.TransactionHandler{}
	forwarder := &processMock.IntermediateTransactionHandlerMock{AddIntermediateTransactionsCalled: func(txs []data.TransactionHandler, _ []byte) error {
		w.results = append(w.results, txs...)
		*kept = append(*kept, txs...)
		return nil
	}}
	logs := &processMock.TxLogsProcessorStub{SaveLogCalled: func(_ []byte, _ data.TransactionHandler, entries []*vmcommon.LogEntry) error {
		for _, entry := range entries {
			w.logs = append(w.logs, string(entry.Identifier)+"|"+string(bytes.Join(entry.Topics, []byte{'|'})))
		}
		return nil
	}}
	contracts, err := processorV2.NewSmartContractProcessorV2(scrCommon.ArgsNewSmartContractProcessor{
		VmContainer: vms, ArgsParser: smartContract.NewArgumentParser(), Hasher: integrationtests.TestHasher, Marshalizer: &marshal.GogoProtoMarshalizer{},
		AccountsDB: w.node.user, BlockChainHook: w.node.hook, BuiltInFunctions: builtIns,
		PubkeyConv: converter, ShardCoordinator: w.shards, ScrForwarder: forwarder, BadTxForwarder: forwarder,
		TxFeeHandler: &processMock.FeeAccumulatorStub{}, TxLogsProcessor: logs, EconomicsFee: fees,
		TxTypeHandler: kinds, GasHandler: &testscommon.GasHandlerStub{}, EnableEpochsHandler: flags,
		EnableRoundsHandler: &testscommon.EnableRoundsHandlerStub{},
		GasSchedule:         w.node.pcf.gasSchedule, WasmVMChangeLocker: &sync.RWMutex{}, VMOutputCacher: txcache.NewDisabledCache(),
	})
	require.NoError(t, err)
	w.contracts = contracts
	transactions, err := nativeValidation.NewMetaTxProcessor(nativeValidation.ArgsNewMetaTxProcessor{
		Hasher: integrationtests.TestHasher, Marshalizer: &marshal.GogoProtoMarshalizer{}, Accounts: w.node.user, PubkeyConv: converter, ShardCoordinator: w.shards,
		ScProcessor: contracts, TxTypeHandler: kinds, EconomicsFee: fees, EnableEpochsHandler: flags,
		GuardianChecker: &guardianMocks.GuardedAccountHandlerStub{}, TxVersionChecker: &testscommon.TxVersionCheckerStub{},
	})
	require.NoError(t, err)
	pool := dataMock.NewPoolsHolderMock().Transactions()
	require.NoError(t, pool.(interface {
		ConfigureNativeValidationSource(*nativeValidation.NativeValidationSource) error
	}).ConfigureNativeValidationSource(w.source))
	w.pool = pool.(interface {
		AddData([]byte, interface{}, int, string)
		AddDataWithNativeValidationReceipt([]byte, interface{}, int, string, *nativeValidation.NativeValidationReceipt)
	})
	w.pre, err = preprocess.NewTransactionPreprocessor(preprocess.ArgsTransactionPreProcessor{
		BasePreProcessorArgs: preprocess.BasePreProcessorArgs{
			DataPool: pool, Store: &storageMock.ChainStorerStub{}, Hasher: integrationtests.TestHasher, Marshalizer: &marshal.GogoProtoMarshalizer{},
			ShardCoordinator: w.shards, Accounts: w.node.user, AccountsProposal: w.node.user,
			OnRequestTransaction: func(uint32, [][]byte) {}, GasHandler: &processMock.GasHandlerMock{}, PubkeyConverter: converter,
			BlockSizeComputation: &testscommon.BlockSizeComputationStub{}, BalanceComputation: &testscommon.BalanceComputationStub{},
			ProcessedMiniBlocksTracker: &testscommon.ProcessedMiniBlocksTrackerStub{},
			TxExecutionOrderHandler:    &commonMocks.TxExecutionOrderHandlerStub{}, EconomicsFee: fees,
			EnableEpochsHandler: flags, EnableRoundsHandler: &testscommon.EnableRoundsHandlerStub{},
			EpochNotifier: &epochNotifier.EpochNotifierStub{}, RoundNotifier: &epochNotifier.RoundNotifierStub{},
		},
		TxProcessor: transactions, BlockTracker: &processMock.BlockTrackerMock{}, BlockType: block.TxBlock, TxTypeHandler: kinds,
		ScheduledTxsExecutionHandler: &testscommon.ScheduledTxsExecutionStub{},
		TxCacheSelectionConfig: config.TxCacheSelectionConfig{SelectionGasBandwidthIncreasePercent: 400,
			SelectionGasBandwidthIncreaseScheduledPercent: 260, SelectionGasRequested: 10_000_000_000, SelectionMaxNumTxs: 30000,
			SelectionLoopDurationCheckInterval: 10},
		TxVersionCheckerHandler: &testscommon.TxVersionCheckerStub{},
	})
	require.NoError(t, err)
	return kept
}

// qualSP218SIssuerShard is the factory-built node of the issuer's shard.
type qualSP218SIssuerShard struct {
	t       *testing.T
	id      uint32
	store   *state.AccountsDB
	txs     process.TransactionProcessor
	scrs    process.SmartContractResultProcessor
	handler process.DRWAClassificationHandler
	results []data.TransactionHandler
	logs    []string
	// Set only by the explicit X70 in-process economic mirror.
	feeAccumulator process.TransactionFeeHandler
}

func qualSP218SIssuerShardNew(t *testing.T, r *qualSP238Registering, economicMirror ...bool) *qualSP218SIssuerShard {
	t.Helper()
	full := len(economicMirror) != 0 && economicMirror[0]
	s := &qualSP218SIssuerShard{t: t, id: r.shard, store: integrationtests.CreateInMemoryShardAccountsDB()}
	account, err := s.store.LoadAccount(r.issuer)
	require.NoError(t, err)
	opening := int64(1_000_000_000_000_000)
	if full {
		opening = 1_000_000_000_000_000_000
	}
	require.NoError(t, account.(state.UserAccountHandler).AddToBalance(big.NewInt(opening)))
	require.NoError(t, s.store.SaveAccount(account))
	_, err = s.store.Commit()
	require.NoError(t, err)
	pcf := qualSP225Factory(t, s.id, true, s.store, integrationtests.CreateInMemoryShardAccountsDB())
	if full {
		raw, readErr := os.ReadFile("testdata/x70_op01_gas_schedule.json")
		require.NoError(t, readErr)
		var schedule map[string]map[string]uint64
		require.NoError(t, json.Unmarshal(raw, &schedule))
		pcf.gasSchedule = testscommon.NewGasScheduleNotifierMock(schedule)
	}
	shards := pcf.bootstrapComponents.ShardCoordinator().(*testscommon.ShardsCoordinatorMock)
	// The network's rule, the metachain world's own coordinator.
	shards.ComputeIdCalled = r.w.shards.ComputeId
	builtIns := qualSP225BuiltIns(t, pcf, s.store)
	s.handler, err = pcf.installDRWAShardRegistry(s.store, builtIns.BuiltInFunctionContainer())
	require.NoError(t, err)
	factory, err := pcf.createVMFactoryShard(s.store, &testscommon.MissingTrieNodesNotifierStub{}, builtIns.BuiltInFunctionContainer(),
		&testscommon.ESDTTransferParserStub{}, &sync.RWMutex{}, pcf.config.SmartContractsStorage, builtIns.NFTStorageHandler(),
		builtIns.ESDTGlobalSettingsHandler(), &testscommon.EpochStartTriggerStub{})
	require.NoError(t, err)
	hook := factory.BlockChainHookImpl().(*hooks.BlockChainHookImpl)
	t.Cleanup(func() { _ = hook.Close() })
	require.NoError(t, builtIns.SetPayableHandler(hook))
	require.NoError(t, hook.SetCurrentHeader(&block.Header{Epoch: 12, Round: 440, Nonce: 5}))

	fees := qualSP218SFees()
	var feeOwner process.TransactionFeeHandler = &processMock.FeeAccumulatorStub{}
	if full {
		fees.ComputeGasLimitCalled = func(tx data.TransactionWithFeeHandler) uint64 { return 50_000 + uint64(len(tx.GetData()))*1_500 }
		s.feeAccumulator = postprocess.NewFeeAccumulator()
		feeOwner = s.feeAccumulator
	}
	converter := testscommon.NewPubkeyConverterMock(32)
	flags := qualSP225Flags()
	esdtParser, err := parsers.NewESDTTransferParser(&marshal.GogoProtoMarshalizer{})
	require.NoError(t, err)
	kinds, err := coordinator.NewTxTypeHandler(coordinator.ArgNewTxTypeHandler{
		PubkeyConverter: converter, ShardCoordinator: shards, BuiltInFunctions: builtIns.BuiltInFunctionContainer(),
		ArgumentParser: parsers.NewCallArgsParser(), ESDTTransferParser: esdtParser, EnableEpochsHandler: flags,
	})
	require.NoError(t, err)
	forwarder := &processMock.IntermediateTransactionHandlerMock{AddIntermediateTransactionsCalled: func(txs []data.TransactionHandler, _ []byte) error {
		s.results = append(s.results, txs...)
		return nil
	}}
	logs := &processMock.TxLogsProcessorStub{SaveLogCalled: func(_ []byte, _ data.TransactionHandler, entries []*vmcommon.LogEntry) error {
		for _, entry := range entries {
			s.logs = append(s.logs, string(entry.Identifier)+"|"+string(bytes.Join(entry.Topics, []byte{'|'})))
		}
		return nil
	}}
	contracts, err := processorV2.NewSmartContractProcessorV2(scrCommon.ArgsNewSmartContractProcessor{
		VmContainer: containers.NewVirtualMachinesContainer(), ArgsParser: smartContract.NewArgumentParser(), Hasher: integrationtests.TestHasher,
		Marshalizer: &marshal.GogoProtoMarshalizer{}, AccountsDB: s.store, BlockChainHook: hook, BuiltInFunctions: builtIns.BuiltInFunctionContainer(),
		PubkeyConv: converter, ShardCoordinator: shards, ScrForwarder: forwarder, BadTxForwarder: forwarder,
		TxFeeHandler: feeOwner, TxLogsProcessor: logs, EconomicsFee: fees,
		TxTypeHandler: kinds, GasHandler: &testscommon.GasHandlerStub{}, EnableEpochsHandler: flags,
		EnableRoundsHandler: &testscommon.EnableRoundsHandlerStub{},
		GasSchedule:         pcf.gasSchedule, WasmVMChangeLocker: &sync.RWMutex{}, VMOutputCacher: txcache.NewDisabledCache(),
	})
	require.NoError(t, err)
	s.scrs = contracts
	s.txs, err = nativeValidation.NewTxProcessor(nativeValidation.ArgsNewTxProcessor{
		Accounts: s.store, Hasher: integrationtests.TestHasher, PubkeyConv: converter, Marshalizer: &marshal.GogoProtoMarshalizer{},
		SignMarshalizer: &marshal.JsonMarshalizer{}, ShardCoordinator: shards, ScProcessor: contracts, TxFeeHandler: feeOwner,
		TxTypeHandler: kinds, EconomicsFee: fees, ReceiptForwarder: forwarder, BadTxForwarder: forwarder,
		ArgsParser: smartContract.NewArgumentParser(), ScrForwarder: forwarder, EnableRoundsHandler: &testscommon.EnableRoundsHandlerStub{},
		EnableEpochsHandler: flags, TxVersionChecker: versioning.NewTxVersionChecker(1), GuardianChecker: &guardianMocks.GuardedAccountHandlerStub{},
		TxLogsProcessor: logs,
	})
	require.NoError(t, err)
	return s
}

// qualSP218SI1Step is one transaction through both nodes.
type qualSP218SI1Step struct {
	metaLast  int
	metaErr   error
	seen      []string
	shardCode vmcommon.ReturnCode
	shardErr  error
	applied   []string // the metachain's results for the issuer's shard, as applied there
	toIssuer  int      // how many of them the issuer receives
	cost      *big.Int // what the transaction can take from its sender: gas limit x gas price + value
}

// send signs the issuer's next call as r.send does, processes it on the
// issuer's shard (sender side) and on the metachain, then applies every result
// the metachain produced for the issuer's shard on that shard.
func (s *qualSP218SIssuerShard) send(r *qualSP238Registering, kept *[]data.TransactionHandler, value int64, call string) qualSP218SI1Step {
	t := s.t
	t.Helper()
	w := r.w
	tx, txHash, receipt := w.originalWithValue(r.key, r.issuer, r.nonce, big.NewInt(value), call)
	r.nonce++
	step := qualSP218SI1Step{cost: new(big.Int).Add(core.SafeMul(tx.GetGasLimit(), tx.GetGasPrice()), tx.GetValue())}
	// The shard's block with the issuer's transaction (sender side), executed
	// and committed as the block processor runs a block: the classification
	// handler opened before, told after the commit.
	require.NoError(t, s.handler.BeginExecution())
	local := *tx
	step.shardCode, step.shardErr = s.txs.ProcessTransaction(&local)
	_, err := s.store.Commit()
	require.NoError(t, err)
	require.NoError(t, s.handler.Committed())
	encoded, err := w.source.ProtoMarshalizer.Marshal(tx)
	require.NoError(t, err)
	w.pool.AddDataWithNativeValidationReceipt(txHash, tx, len(encoded), process.ShardCacherIdentifier(r.shard, core.MetachainShardId), receipt)
	*kept = (*kept)[:0]
	step.metaLast, step.metaErr = w.process(&block.MiniBlock{SenderShardID: r.shard, ReceiverShardID: core.MetachainShardId, Type: block.TxBlock, TxHashes: [][]byte{txHash}})
	step.seen = w.outcome()
	// The shard's next block: every result the metachain produced for it.
	require.NoError(t, s.handler.BeginExecution())
	for _, result := range *kept {
		scr, ok := result.(*smartContractResult.SmartContractResult)
		if !ok || w.shards.ComputeId(scr.RcvAddr) != s.id {
			continue
		}
		if bytes.Equal(scr.RcvAddr, r.issuer) {
			step.toIssuer++
		}
		code, err := s.scrs.ProcessSmartContractResult(scr)
		step.applied = append(step.applied, hex.EncodeToString(scr.RcvAddr)+"|"+scr.Value.String()+"|"+string(scr.Data)+"|"+code.String()+"|"+errText(err))
	}
	_, err = s.store.Commit()
	require.NoError(t, err)
	require.NoError(t, s.handler.Committed())
	return step
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// qualSP218SIssuerAccount is the issuer's account on its shard: balance,
// nonce, code, code metadata, owner, username, root hash and every data-trie
// key with its value.
type qualSP218SIssuerAccount struct {
	balance, nonce string
	fields         string
	keys           map[string][]byte
}

func (s *qualSP218SIssuerShard) account(address []byte) qualSP218SIssuerAccount {
	t := s.t
	t.Helper()
	handler, err := s.store.GetExistingAccount(address)
	require.NoError(t, err)
	user := handler.(state.UserAccountHandler)
	a := qualSP218SIssuerAccount{balance: user.GetBalance().String(), nonce: big.NewInt(int64(user.GetNonce())).String(),
		fields: hex.EncodeToString(user.GetCodeHash()) + "|" + hex.EncodeToString(user.GetCodeMetadata()) + "|" +
			hex.EncodeToString(user.GetOwnerAddress()) + "|" + string(user.GetUserName()) + "|" + user.GetDeveloperReward().String(),
		keys: map[string][]byte{}}
	if len(user.GetRootHash()) == 0 {
		return a
	}
	channels := &common.TrieIteratorChannels{LeavesChan: make(chan core.KeyValueHolder, 64), ErrChan: errChan.NewErrChanWrapper()}
	require.NoError(t, user.GetAllLeaves(channels, context.Background()))
	for leaf := range channels.LeavesChan {
		a.keys[string(leaf.Key())] = bytes.Clone(leaf.Value())
	}
	require.NoError(t, channels.ErrChan.ReadFromChanNonBlocking())
	return a
}

func qualSP218SKeys(keys map[string][]byte) []string {
	out := make([]string, 0, len(keys))
	for k := range keys {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// I1: the issuer's account after A, B's registration and C, against the same
// issuer's account in a world without B's registration (its intent and its
// registration), each on the issuer's factory-built shard receiving the
// metachain's results.
func TestQualSP218SIssuerAccountCarriesNoDRWAWrite(t *testing.T) {
	run := func(withB bool) (qualSP218SIssuerAccount, []qualSP218SI1Step) {
		r := qualSP238RegisteringNew(t, core.FungibleESDT)
		kept := qualSP218SMetaResults(t, r)
		s := qualSP218SIssuerShardNew(t, r)
		steps := []qualSP218SI1Step{s.send(r, kept, 1000, qualSP218SIssue("OrdinaryA", "ORDA"))}
		if withB {
			steps = append(steps, s.send(r, kept, 0, r.intentCall()), s.send(r, kept, 1000, r.registrationCall()))
		}
		steps = append(steps, s.send(r, kept, 1000, qualSP218SIssue("OrdinaryC", "ORDC")))
		for i, step := range steps {
			require.Equal(t, vmcommon.Ok, step.shardCode, "step %d on the issuer's shard", i)
			require.NoError(t, step.shardErr, "step %d on the issuer's shard", i)
			require.NoError(t, step.metaErr, "step %d on the metachain", i)
			require.False(t, qualSP218SRefused(step.seen), "step %d accepted: %q", i, step.seen)
			for _, applied := range step.applied {
				require.True(t, strings.HasSuffix(applied, "|ok|"), "step %d: every result applied on the issuer's shard: %q", i, applied)
			}
			t.Logf("SP2-18_I1 withB=%v step %d: cost=%s to the issuer=%d applied=%q", withB, i, step.cost, step.toIssuer, step.applied)
		}
		account := s.account(r.issuer)
		t.Logf("SP2-18_I1 withB=%v issuer: balance=%s nonce=%s fields=%q keys=%q", withB, account.balance, account.nonce, account.fields, qualSP218SKeys(account.keys))
		return account, steps
	}
	without, _ := run(false)
	with, steps := run(true)

	// B's intent and registration send the issuer nothing: the registration's
	// only result for the issuer's shard is the registry delta to the shard's
	// system account (the rest is withheld until every shard acknowledges).
	require.Zero(t, steps[1].toIssuer, "the intent")
	require.Zero(t, steps[2].toIssuer, "the registration")
	require.Len(t, steps[2].applied, 1)
	require.Contains(t, steps[2].applied[0], drwa.RegistryDeltaFunctionName+"@")

	// The account: the same fields (code, code metadata, owner, username,
	// developer reward); the same data-trie keys and values - A's and C's
	// balances, each world's identifiers taken by ticker - and no other key,
	// none naming DRWA or B.
	require.Equal(t, without.fields, with.fields, "no DRWA-written field")
	byTicker := func(a qualSP218SIssuerAccount) map[string]string {
		out := map[string]string{}
		for key, value := range a.keys {
			require.False(t, strings.Contains(strings.ToUpper(key), "DRWA"), "no DRWA key: %q", key)
			require.False(t, strings.Contains(key, "TOKEN-"), "no key of B: %q", key)
			ticker := key
			if dash := strings.LastIndex(key, "-"); dash > 0 {
				ticker = key[:dash]
			}
			out[ticker] = hex.EncodeToString(value)
		}
		return out
	}
	require.Equal(t, byTicker(without), byTicker(with), "the same keys and values, no other")
	require.Len(t, with.keys, 2, "A's and C's balances only")

	// The nonce and balance differ by B's two transactions alone: two nonces,
	// and exactly what they could take from their sender (no refund and no
	// transfer back to the issuer).
	nonceWith, _ := new(big.Int).SetString(with.nonce, 10)
	nonceWithout, _ := new(big.Int).SetString(without.nonce, 10)
	require.EqualValues(t, 2, new(big.Int).Sub(nonceWith, nonceWithout).Int64())
	balanceWith, _ := new(big.Int).SetString(with.balance, 10)
	balanceWithout, _ := new(big.Int).SetString(without.balance, 10)
	require.Zero(t, new(big.Int).Sub(balanceWithout, balanceWith).Cmp(new(big.Int).Add(steps[1].cost, steps[2].cost)),
		"the balance differs by the intent's and the registration's cost only")
}
