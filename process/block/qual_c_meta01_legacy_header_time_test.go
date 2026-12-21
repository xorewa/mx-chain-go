package block_test

import (
	"bytes"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	"github.com/multiversx/mx-chain-go/process"
	blproc "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/process/block/processedMb"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	statusHandlerMock "github.com/multiversx/mx-chain-go/testscommon/statusHandler"
)

// R8 (17 Dec 2026): the metachain proposer of round 9 executed a DRWA lease
// call from a pre-Supernova (legacy) block. The legacy CreateBlock installed
// its header with the raw setter, so the evaluated-header view had no
// "before enforcement" marker; the call got the plain inactive answer, was
// classified as an execution fault (vm.ErrDRWAExecution) and aborted every
// CreateBlock while the miniblock stayed pending: the metachain halted.
// Every legacy block evaluation must bind the same native header-time owner
// as the proposal paths: begin with the candidate, install through the
// returned installer, keep the evaluation live while the body is created or
// processed, and end it when the evaluation returns.

type cMeta01TimeOwner struct {
	*testscommon.BlockChainHookStub
	events    *[]string
	candidate data.HeaderHandler
	beginErr  error
}

func (owner *cMeta01TimeOwner) BeginDRWAHeaderEvaluationForHeader(candidate data.HeaderHandler) (func(data.HeaderHandler) error, func(), error) {
	owner.candidate = candidate
	*owner.events = append(*owner.events, "begin")
	if owner.beginErr != nil {
		return nil, nil, owner.beginErr
	}
	return func(header data.HeaderHandler) error {
			*owner.events = append(*owner.events, "install")
			return owner.SetCurrentHeader(header)
		}, func() {
			*owner.events = append(*owner.events, "end")
		}, nil
}

func cMeta01Hook(events *[]string, installErr error) (*cMeta01TimeOwner, *testscommon.BlockChainHookStub) {
	stub := &testscommon.BlockChainHookStub{SetCurrentHeaderCalled: func(data.HeaderHandler) error { return installErr }}
	return &cMeta01TimeOwner{BlockChainHookStub: stub, events: events}, stub
}

func cMeta01MetaProcessor(t *testing.T, events *[]string, hook process.BlockChainHookWithAccountsAdapter) process.BlockProcessor {
	hash := []byte("hash1")
	hdrHash1Bytes := []byte("hdr_hash1")
	hdrHash2Bytes := []byte("hdr_hash2")
	hasher := &mock.HasherStub{ComputeCalled: func(string) []byte { return hash }}
	miniBlock := &block.MiniBlock{TxHashes: [][]byte{hash}}
	dPool := initDataPool()
	dPool.TransactionsCalled = func() dataRetriever.ShardedDataCacherNotifier { return testscommon.NewShardedDataStub() }
	dPool.HeadersCalled = func() dataRetriever.HeadersPool {
		return &mock.HeadersCacherStub{
			RegisterHandlerCalled: func(func(header data.HeaderHandler, key []byte)) {},
			GetHeaderByHashCalled: func(key []byte) (data.HeaderHandler, error) {
				if bytes.Equal(hdrHash1Bytes, key) {
					return &block.MetaBlock{PrevHash: hash, Nonce: 1, Round: 1, PrevRandSeed: []byte("roothash"),
						MiniBlockHeaders: []block.MiniBlockHeader{{Hash: hash, SenderShardID: 1}}}, nil
				}
				if bytes.Equal(hdrHash2Bytes, key) {
					return &block.Header{Nonce: 2, Round: 2}, nil
				}
				return nil, errors.New("err")
			},
			LenCalled:    func() int { return 0 },
			NoncesCalled: func(uint32) []uint64 { return []uint64{1, 2} },
			MaxSizeCalled: func() int {
				return 1000
			},
		}
	}
	coordinator := &testscommon.TransactionCoordinatorMock{
		CreateMbsAndProcessCrossShardTransactionsDstMeCalled: func(data.HeaderHandler, map[string]*processedMb.ProcessedMiniBlockInfo,
			func() bool, func() bool, bool, bool, process.GasProcessingPolicy) (block.MiniBlockSlice, uint32, bool, error) {
			return block.MiniBlockSlice{miniBlock}, 0, true, nil
		},
		CreateMbsAndProcessTransactionsFromMeCalled: func(func() bool) block.MiniBlockSlice {
			*events = append(*events, "body")
			return nil
		},
		ProcessBlockTransactionCalled: func(data.HeaderHandler, *block.Body, func() time.Duration) error {
			*events = append(*events, "process")
			return nil
		},
	}
	chain := &testscommon.ChainHandlerStub{
		GetCurrentBlockHeaderCalled: func() data.HeaderHandler {
			return &block.MetaBlock{Nonce: 0, AccumulatedFeesInEpoch: big.NewInt(0), DevFeesInEpoch: big.NewInt(0)}
		},
		GetCurrentBlockHeaderHashCalled: func() []byte { return hash },
		GetGenesisHeaderCalled:          func() data.HeaderHandler { return &block.Header{Nonce: 0} },
	}
	coreComponents, dataComponents, bootstrapComponents, statusComponents := createMockComponentHolders()
	coreComponents.Hash = hasher
	dataComponents.DataPool = dPool
	dataComponents.BlockChain = chain
	bootstrapComponents.VersionedHdrFactory = &testscommon.VersionedHeaderFactoryStub{
		CreateCalled: func(uint32, uint64) data.HeaderHandler { return &block.MetaBlock{} },
	}
	arguments := createMockMetaArguments(coreComponents, dataComponents, bootstrapComponents, statusComponents)
	arguments.TxCoordinator = coordinator
	arguments.BlockChainHook = hook
	processor, err := blproc.NewMetaProcessor(arguments)
	require.NoError(t, err)
	return processor
}

func TestQualCMeta01LegacyMetaCreateBlockKeepsTheBeforeEnforcementEvaluationLive(t *testing.T) {
	var events []string
	owner, _ := cMeta01Hook(&events, nil)
	mp := cMeta01MetaProcessor(t, &events, owner)
	header, err := mp.CreateNewHeader(10, 5)
	require.NoError(t, err)
	events = nil
	created, body, err := mp.CreateBlock(header, func() bool { return true })
	require.NoError(t, err)
	require.NotNil(t, created)
	require.NotNil(t, body)
	require.Same(t, header, owner.candidate)
	require.Equal(t, []string{"begin", "install", "body", "end"}, events)
}

func TestQualCMeta01LegacyMetaProcessBlockKeepsTheBeforeEnforcementEvaluationLive(t *testing.T) {
	var events []string
	owner, _ := cMeta01Hook(&events, nil)
	mp := cMeta01MetaProcessor(t, &events, owner)
	body, err := mp.(interface {
		CreateBlockBody(data.HeaderHandler, func() bool) (data.BodyHandler, error)
	}).CreateBlockBody(&block.MetaBlock{Round: 10}, func() bool { return true })
	require.NoError(t, err)
	header, err := mp.CreateNewHeader(10, 5)
	require.NoError(t, err)
	require.NoError(t, header.SetRound(1))
	require.NoError(t, header.SetNonce(1))
	require.NoError(t, header.SetPrevHash([]byte("hash1")))
	require.NoError(t, header.SetAccumulatedFees(big.NewInt(0)))
	events = nil
	require.NoError(t, mp.ProcessBlock(header, body, func() time.Duration { return time.Second }))
	require.Same(t, header, owner.candidate)
	require.Equal(t, []string{"begin", "install", "process", "end"}, events)
}

func TestQualCMeta01LegacyMetaRefusalsKeepTheirNativeErrors(t *testing.T) {
	beginErr := errors.New("header-time owner refused")
	installErr := errors.New("native installation error")
	for _, tc := range []struct {
		name                string
		beginErr, install   error
		want                error
		createEv, processEv []string
	}{
		{"begin", beginErr, nil, beginErr, []string{"begin"}, []string{"begin"}},
		{"install", nil, installErr, installErr, []string{"begin", "install", "end"}, []string{"begin", "install", "end"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var events []string
			owner, _ := cMeta01Hook(&events, tc.install)
			owner.beginErr = tc.beginErr
			mp := cMeta01MetaProcessor(t, &events, owner)
			header, err := mp.CreateNewHeader(10, 5)
			require.NoError(t, err)
			events = nil
			_, _, err = mp.CreateBlock(header, func() bool { return true })
			require.ErrorIs(t, err, tc.want)
			require.Equal(t, tc.createEv, events)

			body, err := mp.(interface {
				CreateBlockBody(data.HeaderHandler, func() bool) (data.BodyHandler, error)
			}).CreateBlockBody(&block.MetaBlock{Round: 10}, func() bool { return true })
			require.NoError(t, err)
			require.NoError(t, header.SetRound(1))
			require.NoError(t, header.SetNonce(1))
			require.NoError(t, header.SetPrevHash([]byte("hash1")))
			require.NoError(t, header.SetAccumulatedFees(big.NewInt(0)))
			events = nil
			err = mp.ProcessBlock(header, body, func() time.Duration { return time.Second })
			require.ErrorIs(t, err, tc.want)
			require.Equal(t, tc.processEv, events)
		})
	}
}

func cMeta01ShardArguments(events *[]string, hook process.BlockChainHookWithAccountsAdapter) (blproc.ArgShardProcessor, *block.Header, *block.Body) {
	tdp := initDataPool()
	randSeed := []byte("rand seed")
	txHash := []byte("tx_hash1")
	chain, _ := blockchain.NewBlockChain(&statusHandlerMock.AppStatusHandlerStub{})
	_ = chain.SetCurrentBlockHeaderAndRootHash(&block.Header{Nonce: 0, RandSeed: randSeed}, []byte("root hash"))
	_ = chain.SetGenesisHeader(&block.Header{Nonce: 0})
	rootHash := []byte("rootHash")
	miniblock := block.MiniBlock{ReceiverShardID: 0, SenderShardID: 0, TxHashes: [][]byte{txHash}}
	body := &block.Body{MiniBlocks: []*block.MiniBlock{&miniblock}}
	hasher := &mock.HasherStub{}
	marshalizer := &mock.MarshalizerMock{}
	mbBytes, _ := marshalizer.Marshal(&miniblock)
	header := &block.Header{Round: 1, Nonce: 1, PrevHash: []byte(""), PrevRandSeed: randSeed, Signature: []byte("signature"),
		PubKeysBitmap: []byte("00110"), ShardID: 0, RootHash: rootHash,
		MiniBlockHeaders: []block.MiniBlockHeader{{SenderShardID: 0, ReceiverShardID: 0, TxCount: 1, Hash: hasher.Compute(string(mbBytes))}},
		AccumulatedFees:  big.NewInt(0), DeveloperFees: big.NewInt(0)}
	coreComponents, dataComponents, bootstrapComponents, statusComponents := createComponentHolderMocks()
	dataComponents.DataPool = tdp
	dataComponents.BlockChain = chain
	arguments := CreateMockArguments(coreComponents, dataComponents, bootstrapComponents, statusComponents)
	arguments.AccountsDB[state.UserAccountsState] = &stateMock.AccountsStub{
		JournalLenCalled:       func() int { return 0 },
		RevertToSnapshotCalled: func(int) error { return nil },
		RootHashCalled:         func() ([]byte, error) { return rootHash, nil },
	}
	arguments.BlockChainHook = hook
	arguments.TxCoordinator = &testscommon.TransactionCoordinatorMock{
		CreateMbsAndProcessTransactionsFromMeCalled: func(func() bool) block.MiniBlockSlice {
			*events = append(*events, "body")
			return nil
		},
		ProcessBlockTransactionCalled: func(data.HeaderHandler, *block.Body, func() time.Duration) error {
			*events = append(*events, "process")
			return nil
		},
	}
	return arguments, header, body
}

func TestQualCMeta01LegacyShardBlocksKeepTheBeforeEnforcementEvaluationLive(t *testing.T) {
	var events []string
	owner, _ := cMeta01Hook(&events, nil)
	arguments, header, body := cMeta01ShardArguments(&events, owner)
	sp, err := blproc.NewShardProcessor(arguments)
	require.NoError(t, err)
	require.NoError(t, sp.ProcessBlock(header, body, haveTime))
	require.Same(t, header, owner.candidate)
	require.Equal(t, []string{"begin", "install", "process", "end"}, events)

	events = nil
	candidate := &block.Header{Nonce: 37, Round: 38, Epoch: 0}
	_, created, err := sp.CreateBlock(candidate, func() bool { return true })
	require.NoError(t, err)
	require.NotNil(t, created)
	require.Same(t, candidate, owner.candidate)
	require.Equal(t, []string{"begin", "install", "body", "end"}, events)
}

func TestQualCMeta01LegacyShardRefusalsKeepTheirNativeErrors(t *testing.T) {
	beginErr := errors.New("header-time owner refused")
	installErr := errors.New("native installation error")
	for _, tc := range []struct {
		name              string
		beginErr, install error
		want              error
		ev                []string
	}{
		{"begin", beginErr, nil, beginErr, []string{"begin"}},
		{"install", nil, installErr, installErr, []string{"begin", "install", "end"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var events []string
			owner, _ := cMeta01Hook(&events, tc.install)
			owner.beginErr = tc.beginErr
			arguments, header, body := cMeta01ShardArguments(&events, owner)
			sp, err := blproc.NewShardProcessor(arguments)
			require.NoError(t, err)
			require.ErrorIs(t, sp.ProcessBlock(header, body, haveTime), tc.want)
			require.Equal(t, tc.ev, events)
			events = nil
			_, _, err = sp.CreateBlock(&block.Header{Nonce: 37, Round: 38}, func() bool { return true })
			require.ErrorIs(t, err, tc.want)
			require.Equal(t, tc.ev, events)
		})
	}
}

// An ordinary hook without the DRWA owner keeps the exact upstream install.
func TestQualCMeta01LegacyBlocksWithoutTheOwnerUseTheNativeSetter(t *testing.T) {
	var events []string
	_, stub := cMeta01Hook(&events, nil)
	installs := 0
	stub.SetCurrentHeaderCalled = func(data.HeaderHandler) error { installs++; return nil }
	mp := cMeta01MetaProcessor(t, &events, stub)
	header, err := mp.CreateNewHeader(10, 5)
	require.NoError(t, err)
	events = nil
	_, _, err = mp.CreateBlock(header, func() bool { return true })
	require.NoError(t, err)
	require.Equal(t, 1, installs)
	require.Equal(t, []string{"body"}, events)

	arguments, shardHeader, body := cMeta01ShardArguments(&events, stub)
	sp, err := blproc.NewShardProcessor(arguments)
	require.NoError(t, err)
	events, installs = nil, 0
	require.NoError(t, sp.ProcessBlock(shardHeader, body, haveTime))
	require.Equal(t, 1, installs)
	require.Equal(t, []string{"process"}, events)
}
