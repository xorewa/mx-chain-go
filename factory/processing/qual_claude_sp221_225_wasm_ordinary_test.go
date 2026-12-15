package processing

import (
	"bytes"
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
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	wasmConfig "github.com/multiversx/mx-chain-vm-go/config"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common/enablers"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/factory"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/coordinator"
	processFactory "github.com/multiversx/mx-chain-go/process/factory"
	processMock "github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	builtInFunctionsFactory "github.com/multiversx/mx-chain-go/process/smartContract/builtInFunctions"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/process/smartContract/processorV2"
	"github.com/multiversx/mx-chain-go/process/smartContract/scrCommon"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/multiversx/mx-chain-go/testscommon"
	dataMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/genesisMocks"
	"github.com/multiversx/mx-chain-go/testscommon/guardianMocks"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/testscommon/shardingMocks"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/txcache"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts/defaults"
)

// SP2-21 / SP2-25 obligations R01.04-R07.04 ("Installed regulated WASM
// composition"), ordinary half. This file uses only identifiers that exist at
// upstream 5123176d1f, so the identical source runs on an upstream worktree.
// An execution shard is built through the processing factory's own
// createVMFactoryShard (the production VM factory and blockchain hook), its
// container's real WASM VM runs the existing test contract forwarder-raw
// (integrationTests/vm/esdt/testdata), the native processor V2 and the native
// shard transaction processor apply the transactions. Fee and gas economics
// are a synthetic mock, the same on every node. The scenarios are the
// contract-originated surfaces of the seven B3c families on an execution
// shard: the output transfers turned into results (R01), the global-setting
// built-ins carried by SendGlobalSettingToAll (R02), the token-type fan-out
// of issue / registerMetaESDT / registerAndSetRoles / changeSFTToMetaESDT /
// updateTokenID (R03-R07), the role fan-out of registerAndSetRoles (R05) and
// the initial supply of issue (R03), the last two as the ESDT system
// contract's results received by a contract.

const (
	qualCWOrdinaryA = "ORDA-abcdef"
	qualCWOrdinaryB = "ORDB-abcdef"
	// qualCWRegulated is seeded on every node so all pre-states are equal; only
	// a DRWA node registers it.
	qualCWRegulated = "FRESH-abcdef"
	qualCWGasLimit  = uint64(60_000_000)
	qualCWGasPrice  = uint64(1)
	qualCWCodePath  = "../../integrationTests/vm/esdt/testdata/forwarder-raw.wasm"
)

var (
	qualCWUser1 = bytes.Repeat([]byte{0x11}, 32)
	qualCWUser2 = bytes.Repeat([]byte{0x22}, 32)
)

// qualCWHooks are the optional additions of a node: nil on the ordinary node.
type qualCWHooks struct {
	// install runs after the built-in container is created and before the VM
	// factory, as newShardBlockProcessor installs its own additions there.
	install func(t *testing.T, pcf *processComponentsFactory, store *state.AccountsDB, builtIns vmcommon.BuiltInFunctionContainer)
	// afterVM runs after the VM container exists and the payable handler is set.
	afterVM func(t *testing.T, pcf *processComponentsFactory, hook *hooks.BlockChainHookImpl, store *state.AccountsDB)
	// begin runs before every execution, committed after every commit.
	begin     func(t *testing.T)
	committed func(t *testing.T)
	// store, when set, creates the node's (empty, in-memory) account store.
	store func(t *testing.T) *state.AccountsDB
	// processors, when set, completes the arguments of the smart-contract
	// processor and returns it, and completes the transaction processor's
	// arguments, as the processing factory builds them on that node.
	scProcessor func(t *testing.T, n *qualCWShard, args scrCommon.ArgsNewSmartContractProcessor) process.SmartContractProcessorFacade
	txArgs      func(t *testing.T, n *qualCWShard, args *nativeValidation.ArgsNewTxProcessor)
}

type qualCWBootstrap struct {
	factory.BootstrapComponentsHolder
	coordinator sharding.Coordinator
}

func (b *qualCWBootstrap) ShardCoordinator() sharding.Coordinator { return b.coordinator }

func (b *qualCWBootstrap) GuardedAccountHandler() process.GuardedAccountHandler {
	return &guardianMocks.GuardedAccountHandlerStub{}
}

type qualCWShard struct {
	t         *testing.T
	pcf       *processComponentsFactory
	store     *state.AccountsDB
	hook      *hooks.BlockChainHookImpl
	vmFactory process.VirtualMachinesContainerFactory
	epochs    process.EpochNotifier
	vms       process.VirtualMachinesContainer
	builtIns  vmcommon.BuiltInFunctionContainer
	txs       process.TransactionProcessor
	scrs      process.SmartContractProcessorFacade
	hk        qualCWHooks
	results   []data.TransactionHandler
	logs      []*vmcommon.LogEntry
	c1, c2    []byte
}

func qualCWFees() *economicsmocks.EconomicsHandlerMock {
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

func qualCWTokenKey(token string) []byte {
	return []byte(core.ProtectedKeyPrefix + core.ESDTKeyIdentifier + token)
}

func qualCWSaveTokens(t *testing.T, store *state.AccountsDB, address []byte, amount int64, tokens ...string) {
	t.Helper()
	account, err := store.LoadAccount(address)
	require.NoError(t, err)
	user := account.(state.UserAccountHandler)
	for _, token := range tokens {
		value, marshalErr := (&marshal.GogoProtoMarshalizer{}).Marshal(&esdt.ESDigitalToken{Type: uint32(core.Fungible), Value: big.NewInt(amount)})
		require.NoError(t, marshalErr)
		require.NoError(t, user.SaveKeyValue(qualCWTokenKey(token), value))
	}
	require.NoError(t, store.SaveAccount(user))
}

// qualCWNode builds one execution-shard node; hk adds to it (nil members: the
// node of the upstream construction).
func qualCWNode(t *testing.T, hk qualCWHooks) *qualCWShard {
	t.Helper()
	store := integrationtests.CreateInMemoryShardAccountsDB()
	if hk.store != nil {
		store = hk.store(t)
	}
	for _, address := range [][]byte{qualCWUser1, qualCWUser2} {
		account, err := store.LoadAccount(address)
		require.NoError(t, err)
		require.NoError(t, account.(state.UserAccountHandler).AddToBalance(new(big.Int).Exp(big.NewInt(10), big.NewInt(20), nil)))
		require.NoError(t, store.SaveAccount(account))
	}
	_, err := store.Commit()
	require.NoError(t, err)

	gas := wasmConfig.MakeGasMapForTests()
	defaults.FillGasMapInternal(gas, 1)
	epochs := forking.NewGenericEpochNotifier()
	flags, err := enablers.NewEnableEpochsHandler(config.EnableEpochs{}, epochs)
	require.NoError(t, err)
	shards := &testscommon.ShardsCoordinatorMock{CurrentShard: 0, NoShards: 3}
	// As on a network, the ESDT system contract is a metachain address.
	shards.ComputeIdCalled = func(address []byte) uint32 {
		if bytes.Equal(address, core.ESDTSCAddress) {
			return core.MetachainShardId
		}
		return 0
	}
	pcf := &processComponentsFactory{
		coreData: &factoryMock.CoreComponentsMock{
			Hash: blake2b.NewBlake2b(), IntMarsh: &marshal.GogoProtoMarshalizer{},
			AddrPubKeyConv:      testscommon.NewPubkeyConverterMock(32),
			UInt64ByteSliceConv: &processMock.Uint64ByteSliceConverterMock{},
			EpochChangeNotifier: epochs, EnableEpochsHandlerField: flags,
			EnableRoundsHandlerField: &testscommon.EnableRoundsHandlerStub{},
			RoundHandlerField:        &testscommon.RoundHandlerMock{},
			EconomicsHandler:         qualCWFees(),
			NodesConfig:              &genesisMocks.NodesSetupStub{}, RatingHandler: &testscommon.RaterMock{},
		},
		data: &factoryMock.DataComponentsMock{
			Storage: &storageMock.ChainStorerStub{}, Blkc: &testscommon.ChainHandlerStub{}, DataPool: &dataMock.PoolsHolderStub{},
		},
		bootstrapComponents: &qualCWBootstrap{coordinator: shards},
		crypto:              &factoryMock.CryptoComponentsMock{MsgSigVerifier: &processMock.MessageSignVerifierMock{}},
		nodesCoordinator:    &shardingMocks.NodesCoordinatorMock{GetNumTotalEligibleCalled: func() uint64 { return 1000 }},
		gasSchedule:         testscommon.NewGasScheduleNotifierMock(gas),
		config:              testscommon.GetGeneralConfig(),
		flagsConfig:         config.ContextFlagsConfig{WorkingDir: t.TempDir()},
		state: &factoryMock.StateComponentsHolderStub{
			AccountsAdapterCalled: func() state.AccountsAdapter { return store },
			PeerAccountsCalled:    func() state.AccountsAdapter { return integrationtests.CreateInMemoryShardAccountsDB() },
		},
	}
	pcf.config.SmartContractsStorage = config.StorageConfig{
		Cache: config.CacheConfig{Capacity: 10, Type: string(storageunit.LRUCache)},
		DB:    config.DBConfig{FilePath: "compiled", Type: string(storageunit.MemoryDB), MaxBatchSize: 1, MaxOpenFiles: 10},
	}
	pcf.config.VirtualMachine.Execution.TransferAndExecuteByUserAddresses = []string{hex.EncodeToString(bytes.Repeat([]byte{1}, 32))}
	// The shared Wasm fixture deploys and calls contracts under coverage; give the
	// factory VM an explicit deadline instead of the inherited test default.
	pcf.config.VirtualMachine.Execution.TimeOutForSCExecutionInMilliseconds = 60_000

	codec := &marshal.GogoProtoMarshalizer{}
	builtInFactory, err := builtInFunctionsFactory.CreateBuiltInFunctionsFactory(builtInFunctionsFactory.ArgsCreateBuiltInFunctionContainer{
		GasSchedule: pcf.gasSchedule, MapDNSAddresses: map[string]struct{}{}, MapDNSV2Addresses: map[string]struct{}{},
		Marshalizer: codec, Accounts: store, ShardCoordinator: shards, EpochNotifier: epochs, EnableEpochsHandler: flags,
		GuardedAccountHandler: &guardianMocks.GuardedAccountHandlerStub{}, MaxNumNodesInTransferRole: 100,
		AutomaticCrawlerAddresses: [][]byte{bytes.Repeat([]byte{9}, 32)},
	})
	require.NoError(t, err)
	builtIns := builtInFactory.BuiltInFunctionContainer()
	if hk.install != nil {
		hk.install(t, pcf, store, builtIns)
	}
	transferParser, err := parsers.NewESDTTransferParser(codec)
	require.NoError(t, err)
	locker := &sync.RWMutex{}
	vmFactory, err := pcf.createVMFactoryShard(store, &testscommon.MissingTrieNodesNotifierStub{}, builtIns, transferParser, locker,
		pcf.config.SmartContractsStorage, builtInFactory.NFTStorageHandler(), builtInFactory.ESDTGlobalSettingsHandler(), &testscommon.EpochStartTriggerStub{})
	require.NoError(t, err)
	vms, err := vmFactory.Create()
	require.NoError(t, err)
	hook := vmFactory.BlockChainHookImpl().(*hooks.BlockChainHookImpl)
	t.Cleanup(func() {
		_ = vms.Close()
		_ = hook.Close()
	})
	require.NoError(t, builtInFactory.SetPayableHandler(hook))
	if hk.afterVM != nil {
		hk.afterVM(t, pcf, hook, store)
	}
	require.NoError(t, builtInFactory.SetBlockchainHook(hook))
	epochs.CheckEpoch(&block.Header{Epoch: 12, Round: 440, Nonce: 5})
	require.NoError(t, hook.SetCurrentHeader(&block.Header{Epoch: 12, Round: 440, Nonce: 5}))

	n := &qualCWShard{t: t, pcf: pcf, store: store, hook: hook, vmFactory: vmFactory, epochs: epochs, vms: vms, builtIns: builtIns, hk: hk}
	kinds, err := coordinator.NewTxTypeHandler(coordinator.ArgNewTxTypeHandler{
		PubkeyConverter: testscommon.NewPubkeyConverterMock(32), ShardCoordinator: shards, BuiltInFunctions: builtIns,
		ArgumentParser: parsers.NewCallArgsParser(), ESDTTransferParser: transferParser, EnableEpochsHandler: flags,
	})
	require.NoError(t, err)
	forwarder := &processMock.IntermediateTransactionHandlerMock{AddIntermediateTransactionsCalled: func(txs []data.TransactionHandler, _ []byte) error {
		n.results = append(n.results, txs...)
		return nil
	}}
	logs := &processMock.TxLogsProcessorStub{SaveLogCalled: func(_ []byte, _ data.TransactionHandler, entries []*vmcommon.LogEntry) error {
		n.logs = append(n.logs, entries...)
		return nil
	}}
	fees := qualCWFees()
	scArgs := scrCommon.ArgsNewSmartContractProcessor{
		VmContainer: vms, ArgsParser: smartContract.NewArgumentParser(), Hasher: blake2b.NewBlake2b(), Marshalizer: codec,
		AccountsDB: store, BlockChainHook: hook, BuiltInFunctions: builtIns,
		PubkeyConv: testscommon.NewPubkeyConverterMock(32), ShardCoordinator: shards, ScrForwarder: forwarder, BadTxForwarder: forwarder,
		TxFeeHandler: &processMock.FeeAccumulatorStub{}, TxLogsProcessor: logs, EconomicsFee: fees,
		TxTypeHandler: kinds, GasHandler: &testscommon.GasHandlerStub{}, EnableEpochsHandler: flags,
		EnableRoundsHandler: &testscommon.EnableRoundsHandlerStub{},
		GasSchedule:         pcf.gasSchedule, WasmVMChangeLocker: locker, VMOutputCacher: txcache.NewDisabledCache(),
	}
	var contracts process.SmartContractProcessorFacade
	if hk.scProcessor != nil {
		contracts = hk.scProcessor(t, n, scArgs)
	} else {
		contracts, err = processorV2.NewSmartContractProcessorV2(scArgs)
		require.NoError(t, err)
	}
	n.scrs = contracts
	txArgs := nativeValidation.ArgsNewTxProcessor{
		Accounts: store, Hasher: blake2b.NewBlake2b(), PubkeyConv: testscommon.NewPubkeyConverterMock(32), Marshalizer: codec,
		SignMarshalizer: &marshal.JsonMarshalizer{}, ShardCoordinator: shards, ScProcessor: contracts, TxFeeHandler: &processMock.FeeAccumulatorStub{},
		TxTypeHandler: kinds, EconomicsFee: fees, ReceiptForwarder: forwarder, BadTxForwarder: forwarder,
		ArgsParser: smartContract.NewArgumentParser(), ScrForwarder: forwarder, EnableRoundsHandler: &testscommon.EnableRoundsHandlerStub{},
		EnableEpochsHandler: flags, TxVersionChecker: versioning.NewTxVersionChecker(1), GuardianChecker: &guardianMocks.GuardedAccountHandlerStub{},
		TxLogsProcessor: logs,
	}
	if hk.txArgs != nil {
		hk.txArgs(t, n, &txArgs)
	}
	n.txs, err = nativeValidation.NewTxProcessor(txArgs)
	require.NoError(t, err)

	code, err := os.ReadFile(qualCWCodePath)
	require.NoError(t, err)
	for i, address := range []*[]byte{&n.c1, &n.c2} {
		*address, err = hook.NewAddress(qualCWUser1, uint64(i), processFactory.WasmVirtualMachine)
		require.NoError(t, err)
		step := n.execute("deploy", &transaction.Transaction{Nonce: uint64(i), Value: big.NewInt(0), SndAddr: qualCWUser1,
			RcvAddr: make([]byte, 32), GasPrice: qualCWGasPrice, GasLimit: qualCWGasLimit, Version: 1,
			Data: []byte(hex.EncodeToString(code) + "@" + hex.EncodeToString(processFactory.WasmVirtualMachine) + "@0506")})
		require.Equal(t, vmcommon.Ok.String(), step.Code, "deploy %d: %s", i, step.Err)
	}
	// Both contracts hold every token: the synthetic pre-state of the
	// contract-originated scenarios (a contract cannot hold a v1 regulated
	// position; the state exists only to show that it cannot move).
	for _, contract := range [][]byte{n.c1, n.c2} {
		qualCWSaveTokens(t, store, contract, 100, qualCWOrdinaryA, qualCWOrdinaryB, qualCWRegulated)
	}
	n.commit()
	return n
}

func (n *qualCWShard) commit() {
	n.t.Helper()
	_, err := n.store.Commit()
	require.NoError(n.t, err)
	if n.hk.committed != nil {
		n.hk.committed(n.t)
	}
}

func (n *qualCWShard) nonce(address []byte) uint64 {
	n.t.Helper()
	account, err := n.store.LoadAccount(address)
	require.NoError(n.t, err)
	return account.GetNonce()
}

func (n *qualCWShard) token(address []byte, token string) int64 {
	n.t.Helper()
	account, err := n.store.LoadAccount(address)
	require.NoError(n.t, err)
	user := account.(state.UserAccountHandler)
	if len(user.GetRootHash()) == 0 {
		return 0
	}
	raw, _, err := user.RetrieveValue(qualCWTokenKey(token))
	require.NoError(n.t, err)
	if len(raw) == 0 {
		return 0
	}
	value := &esdt.ESDigitalToken{}
	require.NoError(n.t, (&marshal.GogoProtoMarshalizer{}).Unmarshal(value, raw))
	return value.Value.Int64()
}

// qualCWAccount is what a step leaves on one account.
type qualCWAccount struct {
	Address  string
	Nonce    uint64
	Balance  string
	DataRoot string
	Tokens   map[string]int64
}

// qualCWStep is the observation of one transaction or result.
type qualCWStep struct {
	Name     string
	Code     string
	Err      string
	Results  []string
	Logs     []string
	Accounts []qualCWAccount
	Root     string
}

func (n *qualCWShard) observe(name string, code vmcommon.ReturnCode, processErr error) qualCWStep {
	n.t.Helper()
	step := qualCWStep{Name: name, Code: code.String()}
	if processErr != nil {
		step.Err = processErr.Error()
	}
	codec := &marshal.GogoProtoMarshalizer{}
	for _, result := range n.results {
		raw, err := codec.Marshal(result)
		require.NoError(n.t, err)
		step.Results = append(step.Results, hex.EncodeToString(raw))
	}
	for _, entry := range n.logs {
		topics := make([]string, 0, len(entry.Topics))
		for _, topic := range entry.Topics {
			topics = append(topics, hex.EncodeToString(topic))
		}
		step.Logs = append(step.Logs, string(entry.Identifier)+"|"+hex.EncodeToString(entry.Address)+"|"+strings.Join(topics, ",")+"|"+
			hex.EncodeToString(bytes.Join(entry.Data, []byte{0})))
	}
	addresses := [][]byte{qualCWUser1, qualCWUser2, n.c1, n.c2}
	for _, address := range addresses {
		if len(address) == 0 {
			continue
		}
		account, err := n.store.LoadAccount(address)
		require.NoError(n.t, err)
		user := account.(state.UserAccountHandler)
		view := qualCWAccount{Address: hex.EncodeToString(address), Nonce: user.GetNonce(), Balance: user.GetBalance().String(),
			DataRoot: hex.EncodeToString(user.GetRootHash()), Tokens: map[string]int64{}}
		for _, token := range []string{qualCWOrdinaryA, qualCWOrdinaryB, qualCWRegulated} {
			view.Tokens[token] = n.token(address, token)
		}
		step.Accounts = append(step.Accounts, view)
	}
	root, err := n.store.RootHash()
	require.NoError(n.t, err)
	step.Root = hex.EncodeToString(root)
	return step
}

// execute applies one transaction and returns what it left, before commit.
func (n *qualCWShard) execute(name string, tx *transaction.Transaction) qualCWStep {
	n.t.Helper()
	n.results, n.logs = nil, nil
	if n.hk.begin != nil {
		n.hk.begin(n.t)
	}
	code, err := n.txs.ProcessTransaction(tx)
	step := n.observe(name, code, err)
	n.commit()
	return step
}

// executeResult applies one smart-contract result (the metachain's output
// received on this shard) and returns what it left.
func (n *qualCWShard) executeResult(name string, scr *smartContractResult.SmartContractResult) qualCWStep {
	n.t.Helper()
	n.results, n.logs = nil, nil
	if n.hk.begin != nil {
		n.hk.begin(n.t)
	}
	code, err := n.scrs.ProcessSmartContractResult(scr)
	step := n.observe(name, code, err)
	n.commit()
	return step
}

func qualCWArgs(arguments ...[]byte) string {
	parts := make([]string, 0, len(arguments))
	for _, argument := range arguments {
		parts = append(parts, hex.EncodeToString(argument))
	}
	return strings.Join(parts, "@")
}

// qualCWScenario is one composition: a user transaction to the first contract
// or a metachain result received by it.
type qualCWScenario struct {
	Name     string
	Families []string
	// Function is the built-in the composition reaches on this shard.
	Function string
	tx       func(n *qualCWShard, token string) *transaction.Transaction
	result   func(n *qualCWShard, token string) *smartContractResult.SmartContractResult
}

// qualCWSystemAccount is the shard's own system account, the destination of
// SendGlobalSettingToAll on shard 0 (eei.go SendGlobalSettingToAll).
func qualCWSystemAccount() []byte {
	address := bytes.Clone(core.SystemAccountAddress)
	address[len(address)-1] = 0
	return address
}

func qualCWCall(n *qualCWShard, data string) *transaction.Transaction {
	return &transaction.Transaction{Nonce: n.nonce(qualCWUser1), Value: big.NewInt(0), SndAddr: qualCWUser1, RcvAddr: bytes.Clone(n.c1),
		GasPrice: qualCWGasPrice, GasLimit: qualCWGasLimit, Version: 1, Data: []byte(data)}
}

// qualCWSyncCall: the contract executes the named built-in on dest in its own
// execution (executeOnDestContext), as the caller of that built-in.
func qualCWSyncCall(dest func(n *qualCWShard) []byte, function string, arguments func(token string) [][]byte) func(n *qualCWShard, token string) *transaction.Transaction {
	return func(n *qualCWShard, token string) *transaction.Transaction {
		all := append([][]byte{dest(n), []byte(function)}, arguments(token)...)
		return qualCWCall(n, "call_execute_on_dest_context@"+qualCWArgs(all...))
	}
}

func qualCWFromESDTSC(n *qualCWShard, data string) *smartContractResult.SmartContractResult {
	return &smartContractResult.SmartContractResult{Nonce: 0, Value: big.NewInt(0), SndAddr: bytes.Clone(core.ESDTSCAddress),
		RcvAddr: bytes.Clone(n.c1), Data: []byte(data), PrevTxHash: bytes.Repeat([]byte{7}, 32), OriginalTxHash: bytes.Repeat([]byte{8}, 32),
		GasLimit: 0, GasPrice: qualCWGasPrice, CallType: 0, OriginalSender: bytes.Clone(qualCWUser1)}
}

func qualCWScenarios() []qualCWScenario {
	user2 := func(*qualCWShard) []byte { return bytes.Clone(qualCWUser2) }
	c1 := func(n *qualCWShard) []byte { return bytes.Clone(n.c1) }
	c2 := func(n *qualCWShard) []byte { return bytes.Clone(n.c2) }
	system := func(*qualCWShard) []byte { return qualCWSystemAccount() }
	five := big.NewInt(5).Bytes()
	tokenOnly := func(token string) [][]byte { return [][]byte{[]byte(token)} }
	scenarios := []qualCWScenario{
		{Name: "S01_contract_transfer_to_user", Families: []string{"R01"}, Function: core.BuiltInFunctionESDTTransfer,
			tx: qualCWSyncCall(user2, core.BuiltInFunctionESDTTransfer, func(token string) [][]byte { return [][]byte{[]byte(token), five} })},
		{Name: "S02_contract_transfer_to_contract", Families: []string{"R01"}, Function: core.BuiltInFunctionESDTTransfer,
			tx: qualCWSyncCall(c2, core.BuiltInFunctionESDTTransfer, func(token string) [][]byte { return [][]byte{[]byte(token), five} })},
		{Name: "S03_contract_multi_transfer_ordinary_first", Families: []string{"R01"}, Function: core.BuiltInFunctionMultiESDTNFTTransfer,
			tx: func(n *qualCWShard, token string) *transaction.Transaction {
				return qualCWSyncCall(c1, core.BuiltInFunctionMultiESDTNFTTransfer, func(token string) [][]byte {
					return [][]byte{bytes.Clone(qualCWUser2), {2}, []byte(qualCWOrdinaryB), {}, five, []byte(token), {}, five}
				})(n, token)
			}},
		{Name: "S04_contract_async_transfer_callback", Families: []string{"R01"}, Function: core.BuiltInFunctionESDTTransfer,
			tx: func(n *qualCWShard, token string) *transaction.Transaction {
				return qualCWCall(n, "forward_async_call@"+qualCWArgs(bytes.Clone(qualCWUser2), []byte(core.BuiltInFunctionESDTTransfer), []byte(token), five))
			}},
	}
	for _, function := range []string{core.BuiltInFunctionESDTPause, core.BuiltInFunctionESDTUnPause,
		core.BuiltInFunctionESDTSetLimitedTransfer, core.BuiltInFunctionESDTUnSetLimitedTransfer,
		vmcommon.BuiltInFunctionESDTSetBurnRoleForAll, vmcommon.BuiltInFunctionESDTUnSetBurnRoleForAll} {
		scenarios = append(scenarios, qualCWScenario{Name: "S05_contract_global_setting_" + function, Families: []string{"R02"},
			Function: function, tx: qualCWSyncCall(system, function, tokenOnly)})
	}
	scenarios = append(scenarios,
		qualCWScenario{Name: "S06_contract_token_type", Families: []string{"R02", "R03", "R04", "R05", "R06", "R07"}, Function: core.ESDTSetTokenType,
			tx: qualCWSyncCall(system, core.ESDTSetTokenType, func(token string) [][]byte { return [][]byte{[]byte(token), []byte(core.FungibleESDT)} })},
		qualCWScenario{Name: "S07_contract_set_role", Families: []string{"R05"}, Function: core.BuiltInFunctionSetESDTRole,
			tx: qualCWSyncCall(c1, core.BuiltInFunctionSetESDTRole, func(token string) [][]byte { return [][]byte{[]byte(token), []byte(core.ESDTRoleLocalMint)} })},
		qualCWScenario{Name: "S08_initial_supply_to_contract", Families: []string{"R03"}, Function: core.BuiltInFunctionESDTTransfer,
			result: func(n *qualCWShard, token string) *smartContractResult.SmartContractResult {
				return qualCWFromESDTSC(n, core.BuiltInFunctionESDTTransfer+"@"+qualCWArgs([]byte(token), big.NewInt(1000).Bytes()))
			}},
		qualCWScenario{Name: "S09_role_fan_out_to_contract", Families: []string{"R05"}, Function: core.BuiltInFunctionSetESDTRole,
			result: func(n *qualCWShard, token string) *smartContractResult.SmartContractResult {
				return qualCWFromESDTSC(n, core.BuiltInFunctionSetESDTRole+"@"+qualCWArgs([]byte(token), []byte(core.ESDTRoleLocalMint)))
			}},
	)
	return scenarios
}

// run applies one scenario on the node for the given token.
func (s qualCWScenario) run(n *qualCWShard, token string) qualCWStep {
	if s.result != nil {
		return n.executeResult(s.Name, s.result(n, token))
	}
	return n.execute(s.Name, s.tx(n, token))
}

// qualCWOrdinaryTranscript runs every scenario in order with the ordinary
// token on one node and returns the steps, deployment included.
func qualCWOrdinaryTranscript(t *testing.T, n *qualCWShard) []qualCWStep {
	t.Helper()
	steps := []qualCWStep{n.observe("pre_state", vmcommon.Ok, nil)}
	for _, scenario := range qualCWScenarios() {
		steps = append(steps, scenario.run(n, qualCWOrdinaryA))
	}
	return steps
}

func qualCWJSON(t *testing.T, value interface{}) string {
	t.Helper()
	raw, err := json.Marshal(value)
	require.NoError(t, err)
	return string(raw)
}

// TestQualClaudeSP221225WasmOrdinaryPortable is the identical ordinary source
// executed on the candidate and on upstream 5123176d1f. Its transcript (every
// return code, error, emitted result, log, account and committed root) is
// logged for the byte comparison of the two runs; the assertions pin the
// native outcomes that make the comparison meaningful.
func TestQualClaudeSP221225WasmOrdinaryPortable(t *testing.T) {
	n := qualCWNode(t, qualCWHooks{})
	steps := qualCWOrdinaryTranscript(t, n)
	byName := map[string]qualCWStep{}
	for _, step := range steps {
		byName[step.Name] = step
	}
	ok := vmcommon.Ok.String()
	// The ordinary effects really happen (R01 transfers, R03 initial supply,
	// R05 role fan-out received by the contract).
	for _, name := range []string{"S01_contract_transfer_to_user", "S02_contract_transfer_to_contract",
		"S03_contract_multi_transfer_ordinary_first", "S04_contract_async_transfer_callback",
		"S08_initial_supply_to_contract", "S09_role_fan_out_to_contract"} {
		require.Equal(t, ok, byName[name].Code, "%s: %s", name, byName[name].Err)
	}
	require.EqualValues(t, 100-5-5-5-5+1000, n.token(n.c1, qualCWOrdinaryA))
	require.EqualValues(t, 105, n.token(n.c2, qualCWOrdinaryA))
	require.EqualValues(t, 15, n.token(qualCWUser2, qualCWOrdinaryA))
	require.EqualValues(t, 5, n.token(qualCWUser2, qualCWOrdinaryB))
	// The global-setting, type and role built-ins are the ESDT system
	// contract's; a contract caller is refused natively.
	for _, step := range steps {
		if strings.HasPrefix(step.Name, "S05_") || step.Name == "S06_contract_token_type" || step.Name == "S07_contract_set_role" {
			require.NotEqual(t, ok, step.Code, step.Name)
		}
	}
	names := make([]string, 0, len(byName))
	for name := range byName {
		names = append(names, name)
	}
	sort.Strings(names)
	require.Len(t, names, len(qualCWScenarios())+1)
	t.Logf("QUAL_CW_ORDINARY_TRANSCRIPT=%s", qualCWJSON(t, steps))
}

// qualCWCustodyScenarios are the user-signed transactions that carry a token
// into the first contract (C01-C03) or have the contract pay it back to the
// signer (C04): the user-signed half of contract custody in both directions
// (Architecture L2083-2085). The contract-originated outward transfers are
// S01-S04 of qualCWScenarios.
func qualCWCustodyScenarios() []qualCWScenario {
	five := big.NewInt(5).Bytes()
	user := func(n *qualCWShard, data string, receiver []byte) *transaction.Transaction {
		tx := qualCWCall(n, data)
		tx.RcvAddr = bytes.Clone(receiver)
		return tx
	}
	return []qualCWScenario{
		{Name: "C01_user_transfer_into_contract", Families: []string{"R01"}, Function: core.BuiltInFunctionESDTTransfer,
			tx: func(n *qualCWShard, token string) *transaction.Transaction {
				return user(n, core.BuiltInFunctionESDTTransfer+"@"+qualCWArgs([]byte(token), five), n.c1)
			}},
		{Name: "C02_user_transfer_and_execute_into_contract", Families: []string{"R01"}, Function: core.BuiltInFunctionESDTTransfer,
			tx: func(n *qualCWShard, token string) *transaction.Transaction {
				return user(n, core.BuiltInFunctionESDTTransfer+"@"+qualCWArgs([]byte(token), five, []byte("forward_payment"), bytes.Clone(qualCWUser2)), n.c1)
			}},
		{Name: "C03_user_multi_transfer_into_contract_ordinary_first", Families: []string{"R01"}, Function: core.BuiltInFunctionMultiESDTNFTTransfer,
			tx: func(n *qualCWShard, token string) *transaction.Transaction {
				return user(n, core.BuiltInFunctionMultiESDTNFTTransfer+"@"+qualCWArgs(bytes.Clone(n.c1), []byte{2}, []byte(qualCWOrdinaryB), []byte{}, five,
					[]byte(token), []byte{}, five), qualCWUser1)
			}},
		{Name: "C04_contract_pays_back_signer", Families: []string{"R01"}, Function: core.BuiltInFunctionESDTTransfer,
			tx: qualCWSyncCall(func(*qualCWShard) []byte { return bytes.Clone(qualCWUser1) }, core.BuiltInFunctionESDTTransfer,
				func(token string) [][]byte { return [][]byte{[]byte(token), five} })},
	}
}

// qualCWSeedSigner gives the transaction signer every token (synthetic
// pre-state of the custody scenarios, as qualCWNode gives the contracts).
func qualCWSeedSigner(t *testing.T, n *qualCWShard) {
	t.Helper()
	qualCWSaveTokens(t, n.store, qualCWUser1, 100, qualCWOrdinaryA, qualCWOrdinaryB, qualCWRegulated)
	n.commit()
}

// qualCWCustodyOrdinaryTranscript runs every custody scenario in order with
// the ordinary token on one node whose signer was seeded.
func qualCWCustodyOrdinaryTranscript(t *testing.T, n *qualCWShard) []qualCWStep {
	t.Helper()
	steps := []qualCWStep{n.observe("custody_pre_state", vmcommon.Ok, nil)}
	for _, scenario := range qualCWCustodyScenarios() {
		steps = append(steps, scenario.run(n, qualCWOrdinaryA))
	}
	return steps
}

// TestQualClaudeSP221225WasmCustodyOrdinaryPortable is the identical ordinary
// source of the user-signed custody scenarios, executed on the candidate and
// on upstream 5123176d1f; its transcript is logged for the byte comparison.
func TestQualClaudeSP221225WasmCustodyOrdinaryPortable(t *testing.T) {
	n := qualCWNode(t, qualCWHooks{})
	qualCWSeedSigner(t, n)
	steps := qualCWCustodyOrdinaryTranscript(t, n)
	for _, step := range steps {
		require.Equal(t, vmcommon.Ok.String(), step.Code, "%s: %s", step.Name, step.Err)
	}
	// C01 +5 and C03 +5 stay with the contract, C02's 5 are forwarded to the
	// second user, C04 pays 5 back to the signer.
	require.EqualValues(t, 100+5+5-5, n.token(n.c1, qualCWOrdinaryA))
	require.EqualValues(t, 100-5-5-5+5, n.token(qualCWUser1, qualCWOrdinaryA))
	require.EqualValues(t, 5, n.token(qualCWUser2, qualCWOrdinaryA))
	require.EqualValues(t, 105, n.token(n.c1, qualCWOrdinaryB))
	t.Logf("QUAL_CW_CUSTODY_ORDINARY_TRANSCRIPT=%s", qualCWJSON(t, steps))
}
