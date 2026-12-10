package processing

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	wasmConfig "github.com/multiversx/mx-chain-vm-go/config"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common/enablers"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/config"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/coordinator"
	processMock "github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/process/smartContract/processorV2"
	"github.com/multiversx/mx-chain-go/process/smartContract/scrCommon"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/multiversx/mx-chain-go/testscommon"
	dataMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/genesisMocks"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/testscommon/shardingMocks"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/txcache"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts/defaults"
)

// SP2-21 / SP2-25 R01.04-R07.04, metachain half of the contract's
// asynchronous call to the ESDT system contract, ordinary half. Like
// qual_claude_sp221_225_wasm_ordinary_test.go this file uses only identifiers
// that exist at upstream 5123176d1f. The execution shard is qualCWNode; the
// metachain node is built through the processing factory's own
// createBuiltInFunctionContainer and createVMFactoryMeta (the production
// system VM with its real ESDT system contract and hook); the native
// processor V2 applies the shard's asynchronous-call result on the metachain
// and the metachain's results back on the shard. The contract calls, through
// forwarder-raw's forward_async_call, the ESDT system contract endpoints of
// the seven B3c families that a token owner (here the contract) can call:
// pause / unPause / setBurnRoleGlobally / unsetBurnRoleGlobally (R02,
// SendGlobalSettingToAll), setSpecialRole (R05), changeSFTToMetaESDT (R06),
// updateTokenID (R07), issue (R03), registerMetaESDT (R04) and
// registerAndSetAllRoles (R05).

const (
	// qualCWOrdinarySFT is the ordinary semi-fungible token of the type change.
	qualCWOrdinarySFT = "ORDS-abcdef"
	// qualCWOrdinaryNFT is the ordinary non-fungible token of the type update
	// (updateTokenID updates only a NonFungibleESDT, esdt.go L2261-L2267 at upstream).
	qualCWOrdinaryNFT = "ORDN-abcdef"
	qualCWIssueCost   = int64(1000)
)

// qualCWMetaHooks are the optional additions of a metachain node.
type qualCWMetaHooks struct {
	// prepare runs on the processing factory before the built-in container.
	prepare func(t *testing.T, pcf *processComponentsFactory)
	// install runs on the built-in container before the VM factory.
	install func(t *testing.T, pcf *processComponentsFactory, builtIns vmcommon.BuiltInFunctionContainer)
	// vm, when set, replaces createVMFactoryMeta.
	vm func(t *testing.T, pcf *processComponentsFactory, builtIns vmcommon.BuiltInFunctionFactory) (process.VirtualMachinesContainerFactory, process.VirtualMachinesContainer)
	// scArgs completes the smart-contract processor's arguments.
	scArgs func(t *testing.T, vmFactory process.VirtualMachinesContainerFactory, args *scrCommon.ArgsNewSmartContractProcessor)
	// begin runs before every execution, committed after every commit.
	begin     func(t *testing.T)
	committed func(t *testing.T)
}

type qualCWMeta struct {
	t       *testing.T
	pcf     *processComponentsFactory
	store   *state.AccountsDB
	hook    *hooks.BlockChainHookImpl
	scrs    process.SmartContractProcessorFacade
	hk      qualCWMetaHooks
	results []data.TransactionHandler
	logs    []*vmcommon.LogEntry
}

func qualCWSystemSCConfig() *config.SystemSmartContractsConfig {
	owner := "3132333435363738393031323334353637383930313233343536373839303234"
	return &config.SystemSmartContractsConfig{
		ESDTSystemSCConfig: config.ESDTSystemSCConfig{BaseIssuingCost: "1000", OwnerAddress: "aaaaaa"},
		GovernanceSystemSCConfig: config.GovernanceSystemSCConfig{
			V1:           config.GovernanceSystemSCConfigV1{ProposalCost: "500"},
			Active:       config.GovernanceSystemSCConfigActive{ProposalCost: "500", MinQuorum: 0.5, MinPassThreshold: 0.5, MinVetoThreshold: 0.5, LostProposalFee: "1"},
			OwnerAddress: owner, MaxVotingDelayPeriodInEpochs: 30,
		},
		StakingSystemSCConfig: config.StakingSystemSCConfig{GenesisNodePrice: "1000", UnJailValue: "100", MinStepValue: "100", MinStakeValue: "1",
			UnBondPeriod: 1, UnBondPeriodSupernova: 2, NumRoundsWithoutBleed: 1, MaximumPercentageToBleed: 1, BleedPercentagePerRound: 1,
			MaxNumberOfNodesForStake: 100, MinUnstakeTokensValue: "1", StakeLimitPercentage: 100.0, NodeLimitPercentage: 100.0},
		DelegationManagerSystemSCConfig: config.DelegationManagerSystemSCConfig{MinCreationDeposit: "100", MinStakeAmount: "100", ConfigChangeAddress: owner},
		DelegationSystemSCConfig:        config.DelegationSystemSCConfig{MinServiceFee: 0, MaxServiceFee: 100},
		SoftAuctionConfig:               config.SoftAuctionConfig{TopUpStep: "10", MinTopUp: "1", MaxTopUp: "32000000", MaxNumberOfIterations: 100000},
	}
}

// qualCWSeedMetaTokens writes, on a metachain store, the ESDT system
// contract's records of the four existing tokens the contract owns: the
// regulated one and the ordinary fungible, semi-fungible and non-fungible ones
// (synthetic pre-state, as an earlier issue by the contract would leave it).
func qualCWSeedMetaTokens(t *testing.T, store *state.AccountsDB, owner []byte) {
	t.Helper()
	account, err := store.LoadAccount(core.ESDTSCAddress)
	require.NoError(t, err)
	contract := account.(state.UserAccountHandler)
	for _, token := range []struct{ id, kind string }{
		{qualCWRegulated, core.FungibleESDT}, {qualCWOrdinaryA, core.FungibleESDT}, {qualCWOrdinarySFT, core.SemiFungibleESDT},
		{qualCWOrdinaryNFT, core.NonFungibleESDT},
	} {
		record, marshalErr := (&marshal.GogoProtoMarshalizer{}).Marshal(&systemSmartContracts.ESDTDataV2{OwnerAddress: bytes.Clone(owner),
			TokenName: []byte("Token" + token.id[:4]), TickerName: []byte(token.id[:len(token.id)-7]), TokenType: []byte(token.kind),
			Mintable: true, Burnable: true, CanPause: true, CanFreeze: true, CanWipe: true, Upgradable: true, CanChangeOwner: true,
			CanAddSpecialRoles: true, CanTransferNFTCreateRole: true, MintedValue: big.NewInt(0), BurntValue: big.NewInt(0)})
		require.NoError(t, marshalErr)
		require.NoError(t, contract.SaveKeyValue([]byte(token.id), record))
	}
	require.NoError(t, store.SaveAccount(contract))
	_, err = store.Commit()
	require.NoError(t, err)
}

// qualCWCreateVMFactoryMeta calls the processing factory's own metachain VM
// factory method. Its signature at upstream 5123176d1f has seven parameters;
// the candidate adds the DRWA header-time predicate, which
// drwaHeaderTimeEnabledAt gives as nil on a node without a DRWA candidate
// (blockProcessorCreator.go L1595-1599), so nil is what that node passes.
func qualCWCreateVMFactoryMeta(t *testing.T, pcf *processComponentsFactory, user, peer state.AccountsAdapter,
	builtIns vmcommon.BuiltInFunctionFactory) process.VirtualMachinesContainerFactory {
	t.Helper()
	var factory process.VirtualMachinesContainerFactory
	var err error
	var create interface{} = pcf.createVMFactoryMeta
	switch method := create.(type) {
	case func(state.AccountsAdapter, state.AccountsAdapter, vmcommon.BuiltInFunctionContainer, config.StorageConfig,
		vmcommon.SimpleESDTNFTStorageHandler, vmcommon.ESDTGlobalSettingsHandler, process.EpochStartTriggerHandler) (process.VirtualMachinesContainerFactory, error):
		factory, err = method(user, peer, builtIns.BuiltInFunctionContainer(), pcf.config.SmartContractsStorage, builtIns.NFTStorageHandler(),
			builtIns.ESDTGlobalSettingsHandler(), &testscommon.EpochStartTriggerStub{})
	case func(state.AccountsAdapter, state.AccountsAdapter, vmcommon.BuiltInFunctionContainer, config.StorageConfig,
		vmcommon.SimpleESDTNFTStorageHandler, vmcommon.ESDTGlobalSettingsHandler, process.EpochStartTriggerHandler,
		func(uint32, uint64) bool) (process.VirtualMachinesContainerFactory, error):
		factory, err = method(user, peer, builtIns.BuiltInFunctionContainer(), pcf.config.SmartContractsStorage, builtIns.NFTStorageHandler(),
			builtIns.ESDTGlobalSettingsHandler(), &testscommon.EpochStartTriggerStub{}, nil)
	default:
		require.Failf(t, "createVMFactoryMeta", "unexpected signature %T", create)
	}
	require.NoError(t, err)
	return factory
}

// qualCWMetaNode builds one metachain node over the given store.
func qualCWMetaNode(t *testing.T, store *state.AccountsDB, hk qualCWMetaHooks) *qualCWMeta {
	t.Helper()
	gas := wasmConfig.MakeGasMapForTests()
	defaults.FillGasMapInternal(gas, 1)
	epochs := forking.NewGenericEpochNotifier()
	flags, err := enablers.NewEnableEpochsHandler(config.EnableEpochs{}, epochs)
	require.NoError(t, err)
	shards, err := sharding.NewMultiShardCoordinator(3, core.MetachainShardId)
	require.NoError(t, err)
	peer := integrationtests.CreateInMemoryShardAccountsDB()
	fees := qualCWFees()
	fees.GenesisTotalSupplyCalled = func() *big.Int { return big.NewInt(2000000000000) }
	pcf := &processComponentsFactory{
		coreData: &factoryMock.CoreComponentsMock{
			Hash: blake2b.NewBlake2b(), IntMarsh: &marshal.GogoProtoMarshalizer{},
			AddrPubKeyConv:      testscommon.NewPubkeyConverterMock(32),
			UInt64ByteSliceConv: &processMock.Uint64ByteSliceConverterMock{},
			EpochChangeNotifier: epochs, EnableEpochsHandlerField: flags,
			EnableRoundsHandlerField: &testscommon.EnableRoundsHandlerStub{},
			RoundHandlerField:        &testscommon.RoundHandlerMock{},
			EconomicsHandler:         fees,
			NodesConfig:              &genesisMocks.NodesSetupStub{}, RatingHandler: &testscommon.RaterMock{},
		},
		data: &factoryMock.DataComponentsMock{
			Storage: &storageMock.ChainStorerStub{}, Blkc: &testscommon.ChainHandlerStub{}, DataPool: &dataMock.PoolsHolderStub{},
		},
		bootstrapComponents: &qualCWBootstrap{coordinator: shards},
		crypto:              &factoryMock.CryptoComponentsMock{MsgSigVerifier: &processMock.MessageSignVerifierMock{}},
		nodesCoordinator:    &shardingMocks.NodesCoordinatorMock{GetNumTotalEligibleCalled: func() uint64 { return 1000 }},
		systemSCConfig:      qualCWSystemSCConfig(),
		gasSchedule:         testscommon.NewGasScheduleNotifierMock(gas),
		config:              testscommon.GetGeneralConfig(),
		flagsConfig:         config.ContextFlagsConfig{WorkingDir: t.TempDir()},
		state: &factoryMock.StateComponentsHolderStub{
			AccountsAdapterCalled: func() state.AccountsAdapter { return store },
			PeerAccountsCalled:    func() state.AccountsAdapter { return peer },
		},
	}
	pcf.config.SmartContractsStorage = config.StorageConfig{
		Cache: config.CacheConfig{Capacity: 10, Type: string(storageunit.LRUCache)},
		DB:    config.DBConfig{FilePath: "compiled", Type: string(storageunit.MemoryDB), MaxBatchSize: 1, MaxOpenFiles: 10},
	}
	crawler := hex.EncodeToString(bytes.Repeat([]byte{9}, 32))
	pcf.config.BuiltInFunctions.AutomaticCrawlerAddresses = []string{crawler}
	pcf.config.BuiltInFunctions.DNSV2Addresses = []string{crawler}
	if hk.prepare != nil {
		hk.prepare(t, pcf)
	}
	builtInFactory, err := pcf.createBuiltInFunctionContainer(store, make(map[string]struct{}))
	require.NoError(t, err)
	builtIns := builtInFactory.BuiltInFunctionContainer()
	if hk.install != nil {
		hk.install(t, pcf, builtIns)
	}
	var vmFactory process.VirtualMachinesContainerFactory
	var vms process.VirtualMachinesContainer
	if hk.vm != nil {
		vmFactory, vms = hk.vm(t, pcf, builtInFactory)
	} else {
		vmFactory = qualCWCreateVMFactoryMeta(t, pcf, store, peer, builtInFactory)
		vms, err = vmFactory.Create()
		require.NoError(t, err)
	}
	hook := vmFactory.BlockChainHookImpl().(*hooks.BlockChainHookImpl)
	t.Cleanup(func() {
		_ = vms.Close()
		_ = hook.Close()
	})
	epochs.CheckEpoch(&block.MetaBlock{Epoch: 12, Round: 440, Nonce: 5})
	require.NoError(t, hook.SetCurrentHeader(&block.MetaBlock{Epoch: 12, Round: 440, Nonce: 5}))

	n := &qualCWMeta{t: t, pcf: pcf, store: store, hook: hook, hk: hk}
	codec := &marshal.GogoProtoMarshalizer{}
	transferParser, err := parsers.NewESDTTransferParser(codec)
	require.NoError(t, err)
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
	args := scrCommon.ArgsNewSmartContractProcessor{
		VmContainer: vms, ArgsParser: smartContract.NewArgumentParser(), Hasher: blake2b.NewBlake2b(), Marshalizer: codec,
		AccountsDB: store, BlockChainHook: hook, BuiltInFunctions: builtIns,
		PubkeyConv: testscommon.NewPubkeyConverterMock(32), ShardCoordinator: shards, ScrForwarder: forwarder, BadTxForwarder: forwarder,
		TxFeeHandler: &processMock.FeeAccumulatorStub{}, TxLogsProcessor: logs, EconomicsFee: qualCWFees(),
		TxTypeHandler: kinds, GasHandler: &testscommon.GasHandlerStub{}, EnableEpochsHandler: flags,
		EnableRoundsHandler: &testscommon.EnableRoundsHandlerStub{},
		GasSchedule:         pcf.gasSchedule, WasmVMChangeLocker: &sync.RWMutex{}, VMOutputCacher: txcache.NewDisabledCache(),
	}
	if hk.scArgs != nil {
		hk.scArgs(t, vmFactory, &args)
	}
	n.scrs, err = processorV2.NewSmartContractProcessorV2(args)
	require.NoError(t, err)
	return n
}

// qualCWMetaObserved is what one metachain step leaves.
type qualCWMetaObserved struct {
	Name    string
	Code    string
	Err     string
	Results []string
	Logs    []string
	Records map[string]string
	Balance string
	Root    string
}

// processResult applies one result received from a shard and returns what it
// left, before commit; tokens are the ESDT system contract records observed.
func (n *qualCWMeta) processResult(name string, scr *smartContractResult.SmartContractResult, tokens []string) qualCWMetaObserved {
	n.t.Helper()
	n.results, n.logs = nil, nil
	if n.hk.begin != nil {
		n.hk.begin(n.t)
	}
	code, processErr := n.scrs.ProcessSmartContractResult(scr)
	step := qualCWMetaObserved{Name: name, Code: code.String(), Records: map[string]string{}}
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
	account, err := n.store.LoadAccount(core.ESDTSCAddress)
	require.NoError(n.t, err)
	contract := account.(state.UserAccountHandler)
	step.Balance = contract.GetBalance().String()
	for _, token := range tokens {
		raw, _, retrieveErr := contract.RetrieveValue([]byte(token))
		require.NoError(n.t, retrieveErr)
		step.Records[token] = hex.EncodeToString(raw)
	}
	root, err := n.store.RootHash()
	require.NoError(n.t, err)
	step.Root = hex.EncodeToString(root)
	return step
}

func (n *qualCWMeta) commit() {
	n.t.Helper()
	_, err := n.store.Commit()
	require.NoError(n.t, err)
	if n.hk.committed != nil {
		n.hk.committed(n.t)
	}
}

// qualCWMetaScenario is one asynchronous call of the contract to the ESDT
// system contract.
type qualCWMetaScenario struct {
	Name     string
	Families []string
	Function string
	// Value is the EGLD the user sends to the contract, which forwards it.
	Value int64
	// Arguments of the ESDT system contract call for the token.
	Arguments func(n *qualCWShard, token string) [][]byte
	// Ordinary is the ordinary token of this endpoint; Regulated whether the
	// regulated variant names the regulated token (false: the endpoint
	// creates a token and names none).
	Ordinary  string
	Regulated bool
}

func qualCWMetaScenarios() []qualCWMetaScenario {
	tokenOnly := func(_ *qualCWShard, token string) [][]byte { return [][]byte{[]byte(token)} }
	var scenarios []qualCWMetaScenario
	for _, function := range []string{"pause", "unPause", "setBurnRoleGlobally", "unsetBurnRoleGlobally"} {
		scenarios = append(scenarios, qualCWMetaScenario{Name: "M_" + function, Families: []string{"R02"}, Function: function,
			Arguments: tokenOnly, Ordinary: qualCWOrdinaryA, Regulated: true})
	}
	scenarios = append(scenarios,
		qualCWMetaScenario{Name: "M_setSpecialRole", Families: []string{"R05"}, Function: "setSpecialRole", Ordinary: qualCWOrdinaryA, Regulated: true,
			Arguments: func(n *qualCWShard, token string) [][]byte {
				return [][]byte{[]byte(token), bytes.Clone(n.c1), []byte(core.ESDTRoleLocalMint)}
			}},
		qualCWMetaScenario{Name: "M_changeSFTToMetaESDT", Families: []string{"R06"}, Function: "changeSFTToMetaESDT", Ordinary: qualCWOrdinarySFT, Regulated: true,
			Arguments: func(_ *qualCWShard, token string) [][]byte { return [][]byte{[]byte(token), {4}} }},
		qualCWMetaScenario{Name: "M_updateTokenID", Families: []string{"R07"}, Function: "updateTokenID", Ordinary: qualCWOrdinaryNFT, Regulated: true,
			Arguments: tokenOnly},
		qualCWMetaScenario{Name: "M_issue", Families: []string{"R03"}, Function: "issue", Value: qualCWIssueCost,
			Arguments: func(_ *qualCWShard, _ string) [][]byte {
				return [][]byte{[]byte("ContractToken"), []byte("CTK"), big.NewInt(1000).Bytes(), {2}, []byte("canPause"), []byte("true")}
			}},
		qualCWMetaScenario{Name: "M_registerMetaESDT", Families: []string{"R04"}, Function: "registerMetaESDT", Value: qualCWIssueCost,
			Arguments: func(_ *qualCWShard, _ string) [][]byte {
				return [][]byte{[]byte("ContractMeta"), []byte("CMT"), {3}, []byte("canPause"), []byte("true")}
			}},
		qualCWMetaScenario{Name: "M_registerAndSetAllRoles", Families: []string{"R05"}, Function: "registerAndSetAllRoles", Value: qualCWIssueCost,
			Arguments: func(_ *qualCWShard, _ string) [][]byte {
				return [][]byte{[]byte("ContractRoles"), []byte("CRL"), []byte("FNG"), {2}}
			}},
	)
	return scenarios
}

// qualCWMetaHop is one asynchronous call taken through both nodes.
type qualCWMetaHop struct {
	Shard  qualCWStep
	Meta   qualCWMetaObserved
	Return []qualCWStep
	// Outgoing is the shard's result to the ESDT system contract; Incoming
	// are the metachain's results applied back on the shard.
	Outgoing *smartContractResult.SmartContractResult
	Incoming []*smartContractResult.SmartContractResult
}

// qualCWRunMetaHop: the user's transaction on the shard (the contract's
// asynchronous call), its one result to the ESDT system contract applied on
// the metachain, and the metachain's results for this shard (the callback to
// the contract and the global setting to this shard's system account)
// applied back on the shard, in the order the metachain emitted them.
func qualCWRunMetaHop(t *testing.T, shard *qualCWShard, meta *qualCWMeta, scenario qualCWMetaScenario, token string, tokens []string) qualCWMetaHop {
	t.Helper()
	hop := qualCWMetaHop{}
	all := append([][]byte{bytes.Clone(core.ESDTSCAddress), []byte(scenario.Function)}, scenario.Arguments(shard, token)...)
	tx := qualCWCall(shard, "forward_async_call@"+qualCWArgs(all...))
	tx.Value = big.NewInt(scenario.Value)
	hop.Shard = shard.execute(scenario.Name+"/shard", tx)
	require.Equal(t, vmcommon.Ok.String(), hop.Shard.Code, "%s: %s", scenario.Name, hop.Shard.Err)
	for _, result := range shard.results {
		scr, isSCR := result.(*smartContractResult.SmartContractResult)
		require.True(t, isSCR)
		if bytes.Equal(scr.RcvAddr, core.ESDTSCAddress) {
			require.Nil(t, hop.Outgoing, "%s: one asynchronous call result", scenario.Name)
			hop.Outgoing = scr
		}
	}
	require.NotNil(t, hop.Outgoing, "%s: the contract's asynchronous call leaves the shard", scenario.Name)
	require.True(t, strings.HasPrefix(string(hop.Outgoing.Data), scenario.Function+"@"), "%s: %q", scenario.Name, hop.Outgoing.Data)
	require.Equal(t, shard.c1, hop.Outgoing.SndAddr)

	hop.Meta = meta.processResult(scenario.Name+"/meta", hop.Outgoing, tokens)
	for _, result := range meta.results {
		scr, isSCR := result.(*smartContractResult.SmartContractResult)
		require.True(t, isSCR)
		if bytes.Equal(scr.RcvAddr, shard.c1) || bytes.Equal(scr.RcvAddr, qualCWSystemAccount()) {
			hop.Incoming = append(hop.Incoming, scr)
		}
	}
	meta.commit()
	for i, scr := range hop.Incoming {
		hop.Return = append(hop.Return, shard.executeResult(scenario.Name+"/return/"+string(rune('0'+i)), scr))
	}
	return hop
}

// qualCWMetaTokens are the ESDT system contract records every step observes.
var qualCWMetaTokens = []string{qualCWRegulated, qualCWOrdinaryA, qualCWOrdinarySFT, qualCWOrdinaryNFT}

// qualCWMetaOrdinaryTranscript runs every metachain scenario with its
// ordinary token (or none) through one shard and one metachain node.
func qualCWMetaOrdinaryTranscript(t *testing.T, shard *qualCWShard, meta *qualCWMeta) []qualCWMetaHop {
	t.Helper()
	var hops []qualCWMetaHop
	for _, scenario := range qualCWMetaScenarios() {
		hops = append(hops, qualCWRunMetaHop(t, shard, meta, scenario, scenario.Ordinary, qualCWMetaTokens))
	}
	return hops
}

// qualCWMetaTranscriptView is the comparable form of the hops.
func qualCWMetaTranscriptView(hops []qualCWMetaHop, rootless bool) []interface{} {
	out := make([]interface{}, 0, 3*len(hops))
	for _, hop := range hops {
		shard, meta := hop.Shard, hop.Meta
		returns := append([]qualCWStep(nil), hop.Return...)
		if rootless {
			shard.Root, meta.Root = "", ""
			for i := range returns {
				returns[i].Root = ""
			}
		}
		out = append(out, shard, meta, returns)
	}
	return out
}

// TestQualClaudeSP221225WasmMetaOrdinaryPortable is the identical ordinary
// source executed on the candidate and on upstream 5123176d1f: the
// contract's asynchronous call of each listed ESDT system contract endpoint
// with an ordinary token (or creating one), its metachain half and its
// return to the shard. Its transcript is logged for the byte comparison of
// the two runs; the assertions pin the native outcomes.
func TestQualClaudeSP221225WasmMetaOrdinaryPortable(t *testing.T) {
	shard := qualCWNode(t, qualCWHooks{})
	store := integrationtests.CreateInMemoryShardAccountsDB()
	qualCWSeedMetaTokens(t, store, shard.c1)
	meta := qualCWMetaNode(t, store, qualCWMetaHooks{})
	hops := qualCWMetaOrdinaryTranscript(t, shard, meta)
	names := make([]string, 0, len(hops))
	for i, hop := range hops {
		scenario := qualCWMetaScenarios()[i]
		names = append(names, scenario.Name)
		t.Logf("META_HOP %s meta=%s err=%q results=%d incoming=%d", scenario.Name, hop.Meta.Code, hop.Meta.Err, len(hop.Meta.Results), len(hop.Incoming))
		require.Empty(t, hop.Meta.Err, scenario.Name)
		require.Equal(t, vmcommon.Ok.String(), hop.Meta.Code, "%s: the ordinary call is executed on the metachain", scenario.Name)
		require.NotEmpty(t, hop.Incoming, "%s: the metachain answers the contract", scenario.Name)
		for _, step := range hop.Return {
			require.Empty(t, step.Err, step.Name)
			require.Equal(t, vmcommon.Ok.String(), step.Code, "%s: the shard applies the metachain's answer", step.Name)
		}
	}
	sort.Strings(names)
	require.Len(t, names, len(qualCWMetaScenarios()))
	t.Logf("QUAL_CW_META_ORDINARY_TRANSCRIPT=%s", qualCWJSON(t, qualCWMetaTranscriptView(hops, false)))
}
