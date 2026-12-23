package processing

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"math/big"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/alteredAccount"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/outport"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/data/typeConverters/uint64ByteSlice"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/factory"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/genesis"
	genesisMock "github.com/multiversx/mx-chain-go/genesis/mock"
	integrationMock "github.com/multiversx/mx-chain-go/integrationTests/mock"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/bootstrapMocks"
	"github.com/multiversx/mx-chain-go/testscommon/dblookupext"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/genericMocks"
	"github.com/multiversx/mx-chain-go/testscommon/genesisMocks"
	"github.com/multiversx/mx-chain-go/testscommon/mainFactoryMocks"
	outportStub "github.com/multiversx/mx-chain-go/testscommon/outport"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	logger "github.com/multiversx/mx-chain-logger-go"
	"github.com/stretchr/testify/require"
)

// Entry 335 (option A) tests: complete and pruned genesis state on a
// persisted genesis-epoch restart, fresh startup and ordinary-node controls.
// Synthetic data only.

// sp259IndexerRecorder records every indexer message the factory sends.
type sp259IndexerRecorder struct {
	*outportStub.OutportStub
	accounts []*outport.Accounts
	blocks   []*outport.OutportBlockWithHeaderAndBody
}

func newSP259IndexerRecorder(drivers bool) *sp259IndexerRecorder {
	r := &sp259IndexerRecorder{}
	r.OutportStub = &outportStub.OutportStub{
		HasDriversCalled: func() bool { return drivers },
		SaveBlockCalled: func(args *outport.OutportBlockWithHeaderAndBody) error {
			r.blocks = append(r.blocks, args)
			return nil
		},
	}
	return r
}

func (r *sp259IndexerRecorder) SaveAccounts(accounts *outport.Accounts) {
	r.accounts = append(r.accounts, accounts)
}

type sp259EpochBootstrap struct {
	*qualSP222Bootstrap
	epoch uint32
}

func (b *sp259EpochBootstrap) IsInterfaceNil() bool { return b == nil }

func (b *sp259EpochBootstrap) EpochBootstrapParams() factory.BootstrapParamsHolder {
	return &bootstrapMocks.BootstrapParamsHandlerMock{EpochCalled: func() uint32 { return b.epoch }}
}

// sp259IndexerFactory is a factory over the given accounts with an outport
// recorder, in persisted (restart) or original mode at the genesis epoch.
func sp259IndexerFactory(t *testing.T, accountsDB *state.AccountsDB, persisted, drivers bool) (*processComponentsFactory, *sp259IndexerRecorder) {
	t.Helper()
	pcf, _, _ := qualR31C1NativeHistoryFactoryOnAccounts(t, 1, accountsDB)
	pcf.state = &factoryMock.StateComponentsHolderStub{AccountsAdapterCalled: func() state.AccountsAdapter { return accountsDB }}
	coreMock := pcf.coreData.(*factoryMock.CoreComponentsMock)
	coreMock.AddrPubKeyConv = testscommon.NewPubkeyConverterMock(32)
	if coreMock.NodesConfig == nil {
		coreMock.NodesConfig = &genesisMocks.NodesSetupStub{}
	}
	pcf.bootstrapComponents = &sp259EpochBootstrap{qualSP222Bootstrap: pcf.bootstrapComponents.(*qualSP222Bootstrap),
		epoch: pcf.config.EpochStartConfig.GenesisEpoch}
	recorder := newSP259IndexerRecorder(drivers)
	pcf.statusComponents = &mainFactoryMocks.StatusComponentsStub{Outport: recorder}
	pcf.drwaInitialProgrammeStartup.Persisted = persisted
	return pcf, recorder
}

func sp259CaptureLog(t *testing.T, run func()) string {
	t.Helper()
	lines := &bytes.Buffer{}
	previous := log.GetLevel()
	log.SetLevel(logger.LogInfo)
	require.NoError(t, logger.AddLogObserver(lines, &logger.PlainFormatter{}))
	run()
	require.NoError(t, logger.RemoveLogObserver(lines))
	log.SetLevel(previous)
	return lines.String()
}

func TestQualSP259GenesisEpochIndexerCompleteState(t *testing.T) {
	m := &marshal.GogoProtoMarshalizer{}
	retained := testscommon.CreateMemUnit()
	original := sp259RetainedAccounts(t, retained, true)
	genesisRoot := sp259OriginalGenesis(t, original)
	originalStart, originalRecorder := sp259IndexerFactory(t, original, false, true)
	_, err := originalStart.indexAndReturnGenesisAccounts()
	require.NoError(t, err)
	require.Len(t, originalRecorder.accounts, 1)
	originalRaw, err := m.Marshal(originalRecorder.accounts[0])
	require.NoError(t, err)

	restart := sp259RetainedAccounts(t, retained, true)
	restored, err := prepareDRWAGenesisEpochUserState(restart, genesisRoot, true, m)
	require.NoError(t, err)
	require.True(t, restored)
	pcf, recorder := sp259IndexerFactory(t, restart, true, true)
	var sentAccounts int
	var suppressed []drwaGenesisIndexerSuppression
	logged := sp259CaptureLog(t, func() {
		accounts, records, indexErr := pcf.indexGenesisEpochRestart(true)
		require.NoError(t, indexErr)
		sentAccounts = len(accounts)
		suppressed = records
	})
	require.Len(t, recorder.accounts, 1, "complete genesis state: SaveAccounts is sent")
	restartRaw, err := m.Marshal(recorder.accounts[0])
	require.NoError(t, err)
	require.Equal(t, originalRaw, restartRaw, "byte-identical to the original start's message")
	require.Equal(t, len(recorder.accounts[0].AlteredAccounts), sentAccounts)
	require.Empty(t, recorder.blocks, "the genesis SaveBlock cannot be rebuilt in full: suppressed")
	require.Equal(t, []drwaGenesisIndexerSuppression{{message: drwaGenesisSaveBlock, reason: drwaGenesisReasonSCRPoolNotRetained,
		epoch: pcf.config.EpochStartConfig.GenesisEpoch, shard: 1}}, suppressed)
	require.Contains(t, logged, "genesis indexer message suppressed")
	require.Contains(t, logged, drwaGenesisSaveBlock)
	require.NotContains(t, logged, drwaGenesisSaveAccounts)
}

func TestQualSP259GenesisEpochIndexerPrunedState(t *testing.T) {
	m := &marshal.GogoProtoMarshalizer{}
	retained := testscommon.CreateMemUnit()
	original := sp259RetainedAccounts(t, retained, true)
	genesisRoot := sp259OriginalGenesis(t, original)
	sp259CommitBlocks(t, original, genesisRoot, 12, 12)

	restart := sp259RetainedAccounts(t, retained, true)
	restored, err := prepareDRWAGenesisEpochUserState(restart, genesisRoot, true, m)
	require.NoError(t, err)
	require.False(t, restored, "production pruning removed a genesis-only node")
	pcf, recorder := sp259IndexerFactory(t, restart, true, true)
	var suppressed []drwaGenesisIndexerSuppression
	logged := sp259CaptureLog(t, func() {
		accounts, records, indexErr := pcf.indexGenesisEpochRestart(false)
		require.NoError(t, indexErr)
		require.Empty(t, accounts)
		suppressed = records
	})
	require.Empty(t, recorder.accounts, "no partial or empty SaveAccounts is sent")
	require.Empty(t, recorder.blocks)
	epoch := pcf.config.EpochStartConfig.GenesisEpoch
	require.Equal(t, []drwaGenesisIndexerSuppression{
		{message: drwaGenesisSaveAccounts, reason: drwaGenesisReasonStateIncomplete, epoch: epoch, shard: 1},
		{message: drwaGenesisSaveBlock, reason: drwaGenesisReasonSCRPoolNotRetained, epoch: epoch, shard: 1},
	}, suppressed)
	for _, record := range suppressed {
		require.Contains(t, logged, record.message)
		require.Contains(t, logged, record.reason)
	}
	require.Equal(t, 2, strings.Count(logged, "genesis indexer message suppressed"))
	require.Contains(t, logged, fmt.Sprintf("epoch = %d", epoch))
	require.Contains(t, logged, "shard = 1")
}

func TestQualSP259GenesisEpochIndexerNoDriversSendsAndLogsNothing(t *testing.T) {
	retained := testscommon.CreateMemUnit()
	original := sp259RetainedAccounts(t, retained, false)
	sp259OriginalGenesis(t, original)
	pcf, recorder := sp259IndexerFactory(t, original, true, false)
	logged := sp259CaptureLog(t, func() {
		accounts, records, err := pcf.indexGenesisEpochRestart(false)
		require.NoError(t, err)
		require.Empty(t, accounts)
		require.Empty(t, records)
	})
	require.Empty(t, recorder.accounts)
	require.Empty(t, recorder.blocks)
	require.NotContains(t, logged, "suppressed")
}

func TestQualSP259GenesisEpochIndexerAccountsErrorStillSuppressesBlock(t *testing.T) {
	retained := testscommon.CreateMemUnit()
	accountsDB := sp259RetainedAccounts(t, retained, false)
	sp259OriginalGenesis(t, accountsDB)
	pcf, recorder := sp259IndexerFactory(t, accountsDB, true, true)
	cause := errors.New("synthetic genesis account root read failure")
	pcf.state = &factoryMock.StateComponentsHolderStub{AccountsAdapterCalled: func() state.AccountsAdapter {
		return &stateMock.AccountsStub{RootHashCalled: func() ([]byte, error) { return nil, cause }}
	}}
	logged := sp259CaptureLog(t, func() {
		accounts, suppressed, err := pcf.indexGenesisEpochRestart(true)
		require.NoError(t, err, "upstream warns and continues on account indexing failure")
		require.Empty(t, accounts)
		require.Equal(t, []drwaGenesisIndexerSuppression{{message: drwaGenesisSaveBlock,
			reason: drwaGenesisReasonSCRPoolNotRetained, epoch: pcf.config.EpochStartConfig.GenesisEpoch, shard: 1}}, suppressed)
	})
	require.Empty(t, recorder.accounts)
	require.Empty(t, recorder.blocks)
	require.Contains(t, logged, "cannot index genesis accounts")
	require.Contains(t, logged, cause.Error())
	require.Contains(t, logged, drwaGenesisSaveBlock)
}

// Fresh (original) startup and an ordinary node: the rule refuses, so the
// upstream calls stay in place and send both messages in full.
func TestQualSP259GenesisEpochIndexerFreshAndOrdinaryUnchanged(t *testing.T) {
	for _, mode := range []string{"fresh original start", "ordinary node", "persisted, later epoch"} {
		retained := testscommon.CreateMemUnit()
		accountsDB := sp259RetainedAccounts(t, retained, false)
		sp259OriginalGenesis(t, accountsDB)
		pcf, recorder := sp259IndexerFactory(t, accountsDB, mode == "persisted, later epoch", true)
		switch mode {
		case "ordinary node":
			pcf.drwaInitialProgrammeStartup = nil
		case "persisted, later epoch":
			pcf.bootstrapComponents.(*sp259EpochBootstrap).epoch = pcf.config.EpochStartConfig.GenesisEpoch + 1
		}
		_, _, err := pcf.indexGenesisEpochRestart(true)
		require.ErrorIs(t, err, errDRWAGenesisIndexerNotApplicable, mode)
		require.Empty(t, recorder.accounts, mode)
		require.Empty(t, recorder.blocks, mode)

		// Upstream SaveAccounts: the full genesis accounts.
		accounts, err := pcf.indexAndReturnGenesisAccounts()
		require.NoError(t, err)
		require.Len(t, recorder.accounts, 1, mode)
		require.NotEmpty(t, recorder.accounts[0].AlteredAccounts, mode)

		// Upstream SaveBlock: the full block, genesis SCR pool included.
		if mode == "persisted, later epoch" {
			continue
		}
		sp259UpstreamGenesisBlock(t, pcf, accounts)
		require.Len(t, recorder.blocks, 1, mode)
		require.Len(t, recorder.blocks[0].TransactionPool.SmartContractResults, 1, mode)
		require.Len(t, recorder.blocks[0].TransactionPool.Transactions, 1, mode)
	}
}

// sp259UpstreamGenesisBlock runs the upstream indexGenesisBlocks with a
// synthetic genesis parser output that contains one SCR.
func sp259UpstreamGenesisBlock(t *testing.T, pcf *processComponentsFactory, accounts map[string]*alteredAccount.AlteredAccount) {
	t.Helper()
	m, h := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	self := pcf.bootstrapComponents.ShardCoordinator().SelfId()
	tx := &transaction.Transaction{Nonce: 1, Value: big.NewInt(1), SndAddr: []byte("minter"), RcvAddr: []byte("a")}
	txRaw, err := m.Marshal(tx)
	require.NoError(t, err)
	txHash := h.Compute(string(txRaw))
	miniBlocks := []*block.MiniBlock{{TxHashes: [][]byte{txHash}, SenderShardID: self, ReceiverShardID: self, Type: block.TxBlock}}
	pool := map[uint32]*outport.TransactionPool{self: {
		Transactions:         map[string]*outport.TxInfo{string(txHash): {Transaction: tx}},
		SmartContractResults: map[string]*outport.SCRInfo{"scr": {SmartContractResult: &smartContractResult.SmartContractResult{Nonce: 1}}},
	}}
	pcf.accountsParser = &genesisMock.AccountsParserStub{
		GenerateInitialTransactionsCalled: func(sharding.Coordinator, map[uint32]*genesis.IndexingData) ([]*block.MiniBlock, map[uint32]*outport.TransactionPool, error) {
			return miniBlocks, pool, nil
		},
		GenesisMintingAddressCalled: func() string { return "minter" },
	}
	pcf.historyRepo = &dblookupext.HistoryRepositoryStub{}
	coreMock := pcf.coreData.(*factoryMock.CoreComponentsMock)
	coreMock.EconomicsHandler = &economicsmocks.EconomicsHandlerMock{MaxGasLimitPerBlockCalled: func(uint32) uint64 { return 1 }}
	if coreMock.UInt64ByteSliceConv == nil {
		coreMock.UInt64ByteSliceConv = uint64ByteSlice.NewBigEndianConverter()
	}
	pcf.data = &integrationMock.DataComponentsStub{Store: genericMocks.NewChainStorerMock(0)}
	genesisHeader := &block.Header{ShardID: self, RootHash: []byte("genesis root")}
	require.NoError(t, pcf.indexGenesisBlocks(map[uint32]data.HeaderHandler{self: genesisHeader}, nil, accounts))
}

// The three upstream genesis indexer functions are byte-identical to
// upstream v2.1.9 (5123176d1fa9); digests recorded on 18 Dec 2026.
func TestQualSP259GenesisIndexerUpstreamFunctionsUnchanged(t *testing.T) {
	upstream := map[string]string{
		"indexAndReturnGenesisAccounts":     "8ec9bd333e165a0c17c42bd80bae96ffa7c83c4e572478b3c32b758630ec079e",
		"indexGenesisBlocks":                "6ee8d956571ae8c09515269a2440b8f3af640666217567b445f244188667a259",
		"saveAlteredGenesisHeaderToStorage": "d7cdd36935e17008c4083fe237043e5393d8fbf2b716b8811fce4e76da906aa8",
	}
	raw, err := os.ReadFile("processComponents.go")
	require.NoError(t, err)
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "processComponents.go", raw, 0)
	require.NoError(t, err)
	seen := 0
	for _, declaration := range file.Decls {
		function, ok := declaration.(*ast.FuncDecl)
		if !ok {
			continue
		}
		expected, pinned := upstream[function.Name.Name]
		if !pinned {
			continue
		}
		span := raw[fset.PositionFor(function.Pos(), false).Offset:fset.PositionFor(function.End(), false).Offset]
		require.Equal(t, expected, fmt.Sprintf("%x", sha256.Sum256(span)), function.Name.Name)
		seen++
	}
	require.Equal(t, len(upstream), seen)
}

// Inactive: no production code calls the entry-335 rule until D9.
func TestQualSP259GenesisEpochIndexerHasNoProductionCaller(t *testing.T) {
	cmd := exec.Command("git", "grep", "-n", "-E", `indexGenesisEpochRestart\(`, "--", "*.go", ":!*_test.go")
	cmd.Dir = "../.."
	out, err := cmd.Output()
	require.NoError(t, err, "the census must find the committed declaration")
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	require.Len(t, lines, 1)
	require.True(t, strings.HasPrefix(lines[0], "factory/processing/drwaGenesisEpochIndexer.go:"), lines[0])
	require.Contains(t, lines[0], ":func (pcf *processComponentsFactory) indexGenesisEpochRestart(")
}
