package block_test

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/sha256"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	"github.com/multiversx/mx-chain-go/dataRetriever/dataPool/headersCache"
	"github.com/multiversx/mx-chain-go/process"
	headerBodyCache "github.com/multiversx/mx-chain-go/process/asyncExecution/cache"
	"github.com/multiversx/mx-chain-go/process/asyncExecution/executionManager"
	"github.com/multiversx/mx-chain-go/process/asyncExecution/executionTrack"
	blproc "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/state/disabled"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	statusHandlerMock "github.com/multiversx/mx-chain-go/testscommon/statusHandler"
)

// v3CommitFailureChain holds three consecutive V3 headers n-2, n-1 and n of one shard. Header n-1
// carries the execution result of n-2 and header n carries the one of n-1, like blocks 383, 384
// and 385 of the live epoch-3 stall.
type v3CommitFailureChain struct {
	headers      []data.HeaderHandler
	hashes       [][]byte
	results      []data.BaseExecutionResultHandler
	blockChain   data.ChainHandler
	tracker      process.ExecutionResultsTracker
	execManager  process.ExecutionManager
	verifier     blproc.ExecutionResultsVerifier
	headersCache process.BlocksCache
	headersPool  dataRetriever.HeadersPool
}

func newExecutionResultFor(shardID uint32, header data.HeaderHandler, hash []byte) data.BaseExecutionResultHandler {
	base := &block.BaseExecutionResult{
		HeaderHash:  hash,
		HeaderNonce: header.GetNonce(),
		HeaderRound: header.GetRound(),
		HeaderEpoch: header.GetEpoch(),
		RootHash:    append([]byte("root-hash-"), hash[:8]...),
		GasUsed:     header.GetNonce() * 10,
	}
	if shardID == core.MetachainShardId {
		return &block.MetaExecutionResult{
			ExecutionResult: &block.BaseMetaExecutionResult{
				BaseExecutionResult:    base,
				ValidatorStatsRootHash: append([]byte("validator-root-"), hash[:8]...),
			},
		}
	}

	return &block.ExecutionResult{
		BaseExecutionResult: base,
		ReceiptsHash:        append([]byte("receipts-"), hash[:8]...),
	}
}

func setV3ExecutionResults(t *testing.T, shardID uint32, header data.HeaderHandler, results []data.BaseExecutionResultHandler, lastResult data.BaseExecutionResultHandler) {
	lastInfo, err := process.CreateLastExecutionResultInfoFromExecutionResult(header.GetRound(), lastResult, shardID)
	require.NoError(t, err)

	switch h := header.(type) {
	case *block.HeaderV3:
		h.LastExecutionResult = lastInfo.(*block.ExecutionResultInfo)
		for _, result := range results {
			h.ExecutionResults = append(h.ExecutionResults, result.(*block.ExecutionResult))
		}
	case *block.MetaBlockV3:
		h.LastExecutionResult = lastInfo.(*block.MetaExecutionResultInfo)
		for _, result := range results {
			h.ExecutionResults = append(h.ExecutionResults, result.(*block.MetaExecutionResult))
		}
	default:
		require.Fail(t, "unexpected header type")
	}
}

func newV3Header(shardID uint32, nonce uint64, epoch uint32, prevHash []byte) data.HeaderHandler {
	if shardID == core.MetachainShardId {
		return &block.MetaBlockV3{
			Nonce:    nonce,
			Round:    nonce + 338,
			Epoch:    epoch,
			PrevHash: prevHash,
			ChainID:  []byte("chain"),
		}
	}

	return &block.HeaderV3{
		Nonce:    nonce,
		Round:    nonce + 338,
		Epoch:    epoch,
		ShardID:  shardID,
		PrevHash: prevHash,
		ChainID:  []byte("chain"),
	}
}

func createV3CommitFailureChain(t *testing.T, shardID uint32) *v3CommitFailureChain {
	return createV3CommitFailureChainWithLastHeader(t, shardID, nil)
}

// createV3CommitFailureChainWithLastHeader lets the caller change header n before it is hashed
func createV3CommitFailureChainWithLastHeader(t *testing.T, shardID uint32, changeLastHeader func(header data.HeaderHandler)) *v3CommitFailureChain {
	marshaller := &marshal.GogoProtoMarshalizer{}
	hasher := sha256.NewSha256()

	headersPool, err := headersCache.NewHeadersPool(config.HeadersPoolConfig{MaxHeadersPerShard: 100, NumElementsToRemoveOnEviction: 10})
	require.NoError(t, err)

	var chainHandler data.ChainHandler
	if shardID == core.MetachainShardId {
		chainHandler, err = blockchain.NewMetaChain(&statusHandlerMock.AppStatusHandlerStub{})
		require.NoError(t, err)
		require.NoError(t, chainHandler.SetGenesisHeader(&block.MetaBlock{Nonce: 0}))
	} else {
		chainHandler, err = blockchain.NewBlockChain(&statusHandlerMock.AppStatusHandlerStub{})
		require.NoError(t, err)
		require.NoError(t, chainHandler.SetGenesisHeader(&block.Header{Nonce: 0, ShardID: shardID}))
	}
	chainHandler.SetGenesisHeaderHash([]byte("genesis-hash"))

	c := &v3CommitFailureChain{blockChain: chainHandler, headersPool: headersPool}

	// n-3 is only the anchor whose result header n-2 does not carry
	anchor := newV3Header(shardID, 382, 2, []byte("prev-of-382"))
	anchorHash, err := core.CalculateHash(marshaller, hasher, anchor)
	require.NoError(t, err)
	anchorResult := newExecutionResultFor(shardID, anchor, anchorHash)
	setV3ExecutionResults(t, shardID, anchor, nil, anchorResult)

	prevHash := anchorHash
	prevResult := anchorResult
	epochs := []uint32{2, 2, 3}
	for i, nonce := range []uint64{383, 384, 385} {
		header := newV3Header(shardID, nonce, epochs[i], prevHash)
		if i == 0 {
			setV3ExecutionResults(t, shardID, header, nil, anchorResult)
		} else {
			setV3ExecutionResults(t, shardID, header, []data.BaseExecutionResultHandler{prevResult}, prevResult)
		}
		if nonce == 385 && changeLastHeader != nil {
			changeLastHeader(header)
		}
		hash, errHash := core.CalculateHash(marshaller, hasher, header)
		require.NoError(t, errHash)
		headersPool.AddHeader(hash, header)

		c.headers = append(c.headers, header)
		c.hashes = append(c.hashes, hash)
		prevResult = newExecutionResultFor(shardID, header, hash)
		c.results = append(c.results, prevResult)
		prevHash = hash
	}

	c.headersCache = headerBodyCache.NewHeaderBodyCache(config.HeaderBodyCacheConfig{})
	tracker, err := executionTrack.NewExecutionResultsTracker(disabled.NewDisabledStateAccessesCollector())
	require.NoError(t, err)
	c.tracker = tracker

	shardCoordinator := mock.NewMultiShardsCoordinatorMock(3)
	shardCoordinator.CurrentShard = shardID
	execManager, err := executionManager.NewExecutionManager(executionManager.ArgsExecutionManager{
		BlocksCache:             c.headersCache,
		ExecutionResultsTracker: tracker,
		BlockChain:              chainHandler,
		Headers:                 headersPool,
		PostProcessTransactions: initDataPool().PostProcessTransactions(),
		ExecutedMiniBlocks:      initDataPool().ExecutedMiniBlocks(),
		StorageService:          initStore(),
		Marshaller:              marshaller,
		ShardCoordinator:        shardCoordinator,
	})
	require.NoError(t, err)
	require.NoError(t, execManager.SetHeadersExecutor(&processMocks.HeadersExecutorMock{}))
	c.execManager = execManager

	c.verifier, err = blproc.NewExecutionResultsVerifier(chainHandler, execManager)
	require.NoError(t, err)

	// state of the syncing node once n-2 and n-1 are committed and n is executed, before n is committed:
	// n-1 notarized the result of n-2, the results of n-1 and n are pending
	require.NoError(t, tracker.SetLastNotarizedResult(c.results[0]))
	for _, result := range c.results[1:] {
		added, errAdd := tracker.AddExecutionResult(result)
		require.NoError(t, errAdd)
		require.True(t, added)
	}
	require.NoError(t, chainHandler.SetCurrentBlockHeaderAndHash(c.hashes[1], c.headers[1]))
	chainHandler.SetLastExecutionInfo(c.headers[2], c.results[2])

	return c
}

func createV3BlockProcessor(t *testing.T, c *v3CommitFailureChain, shardID uint32) interface {
	RestoreConfirmedExecutionResultsOnCommit(headerHandler data.HeaderHandler)
	RevertHeaderV3OnCommit(headerHandler data.HeaderHandler)
} {
	if shardID == core.MetachainShardId {
		coreComponents, dataComponents, bootstrapComponents, statusComponents := createMockComponentHolders()
		dataComponents.BlockChain = c.blockChain
		arguments := createMockMetaArguments(coreComponents, dataComponents, bootstrapComponents, statusComponents)
		arguments.ExecutionManager = c.execManager
		arguments.ExecutionResultsVerifier = c.verifier
		mp, err := blproc.NewMetaProcessor(arguments)
		require.NoError(t, err)

		return mp
	}

	coreComponents, dataComponents, bootstrapComponents, statusComponents := createComponentHolderMocks()
	dataComponents.BlockChain = c.blockChain
	arguments := CreateMockArguments(coreComponents, dataComponents, bootstrapComponents, statusComponents)
	arguments.ExecutionManager = c.execManager
	arguments.ExecutionResultsVerifier = c.verifier
	sp, err := blproc.NewShardProcessor(arguments)
	require.NoError(t, err)

	return sp
}

func pendingNonces(t *testing.T, execManager process.ExecutionManager) []uint64 {
	pending, err := execManager.GetPendingExecutionResults()
	require.NoError(t, err)

	nonces := make([]uint64, 0, len(pending))
	for _, result := range pending {
		nonces = append(nonces, result.GetHeaderNonce())
	}

	return nonces
}

// The commit of header n confirms the result of n-1 in the tracker, then fails to persist it.
// The revert of that commit must leave the tracker able to verify header n again.
func TestCommitBlockV3FailedSaveAfterTrackerCleanupCanBeRetried(t *testing.T) {
	t.Parallel()

	for _, shardID := range []uint32{1, core.MetachainShardId} {
		shardID := shardID
		name := "shard"
		if shardID == core.MetachainShardId {
			name = "metachain"
		}

		t.Run(name, func(t *testing.T) {
			t.Parallel()

			c := createV3CommitFailureChain(t, shardID)
			bp := createV3BlockProcessor(t, c, shardID)
			failedHeader := c.headers[2]

			require.NoError(t, c.verifier.VerifyHeaderExecutionResults(failedHeader), "header n verifies before the commit")

			// CommitBlock: the tracker cleanup runs before saveExecutedData
			require.NoError(t, c.execManager.CleanConfirmedExecutionResults(failedHeader))
			lastNotarized, err := c.execManager.GetLastNotarizedExecutionResult()
			require.NoError(t, err)
			require.Equal(t, uint64(384), lastNotarized.GetHeaderNonce())

			// saveExecutedData fails; the deferred revert of CommitBlock runs and the head goes back to n-1
			bp.RestoreConfirmedExecutionResultsOnCommit(failedHeader)
			bp.RevertHeaderV3OnCommit(failedHeader)
			require.NoError(t, c.blockChain.SetCurrentBlockHeaderAndHash(c.hashes[1], c.headers[1]))

			// the retry of header n (sync or consensus) verifies it against the tracker again
			require.NoError(t, c.verifier.VerifyHeaderExecutionResults(failedHeader), "header n must verify on retry")

			lastNotarized, err = c.execManager.GetLastNotarizedExecutionResult()
			require.NoError(t, err)
			require.Equal(t, uint64(383), lastNotarized.GetHeaderNonce(), "the failed commit must not keep the result of n-1 notarized")
			require.Equal(t, []uint64{384}, pendingNonces(t, c.execManager), "the result of n-1 must be pending again")
			require.Equal(t, uint64(384), c.blockChain.GetLastExecutedBlockHeader().GetNonce(), "last executed header must be n-1")
			require.Equal(t, uint64(384), c.blockChain.GetLastExecutionResult().GetHeaderNonce())

			// and the retried commit confirms the result once more
			require.NoError(t, c.execManager.CleanConfirmedExecutionResults(failedHeader))
			lastNotarized, err = c.execManager.GetLastNotarizedExecutionResult()
			require.NoError(t, err)
			require.Equal(t, uint64(384), lastNotarized.GetHeaderNonce())
			require.Empty(t, pendingNonces(t, c.execManager))
		})
	}
}
