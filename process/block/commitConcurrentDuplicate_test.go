package block_test

import (
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/sha256"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/asyncExecution/cache"
	blproc "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/storage"
)

const concurrentCommitStepTimeout = 10 * time.Second

// concurrentCommitOverlapWindow is how long the first commit stays in flight, past its validity
// check, for a second commit of the same header to show up inside it
const concurrentCommitOverlapWindow = 2 * time.Second

// waitConcurrentCommitStep may run on a commit goroutine: it reports with t.Errorf, never FailNow
func waitConcurrentCommitStep(t *testing.T, ch chan struct{}, step string) bool {
	select {
	case <-ch:
		return true
	case <-time.After(concurrentCommitStepTimeout):
		t.Errorf("the interleaving did not reach: %s", step)
		return false
	}
}

func commitConcurrentDuplicateName(shardID uint32) string {
	if shardID == core.MetachainShardId {
		return "metachain"
	}

	return "shard"
}

// newCommitDuplicateProcessor builds a real shard or meta processor over the chain fixture, with the
// given execution results storer and fork detector, and returns its CommitBlock for header n
func newCommitDuplicateProcessor(
	t *testing.T,
	c *v3CommitFailureChain,
	shardID uint32,
	executionResultsStorer storage.Storer,
	forkDetector process.ForkDetector,
) func() error {
	commitHeader := newCommitDuplicateProcessorForAnyHeader(t, c, shardID, executionResultsStorer, forkDetector)

	return func() error { return commitHeader(c.headers[2]) }
}

func newCommitDuplicateProcessorForAnyHeader(
	t *testing.T,
	c *v3CommitFailureChain,
	shardID uint32,
	executionResultsStorer storage.Storer,
	forkDetector process.ForkDetector,
) func(header data.HeaderHandler) error {
	var coreComponents *mock.CoreComponentsMock
	var dataComponents *mock.DataComponentsMock
	var bootstrapComponents *mock.BootstrapComponentsMock
	var statusComponents *mock.StatusComponentsMock
	if shardID == core.MetachainShardId {
		coreComponents, dataComponents, bootstrapComponents, statusComponents = createMockComponentHolders()
	} else {
		coreComponents, dataComponents, bootstrapComponents, statusComponents = createComponentHolderMocks()
	}
	coreComponents.IntMarsh = &marshal.GogoProtoMarshalizer{}
	coreComponents.Hash = sha256.NewSha256()
	dataComponents.BlockChain = c.blockChain
	store := initStore()
	store.AddStorer(dataRetriever.ExecutionResultsUnit, executionResultsStorer)
	dataComponents.Storage = store
	dataComponents.DataPool = commitFailureDataPool(c)

	if shardID == core.MetachainShardId {
		arguments := createMockMetaArguments(coreComponents, dataComponents, bootstrapComponents, statusComponents)
		arguments.ExecutionManager = c.execManager
		arguments.ExecutionResultsVerifier = c.verifier
		arguments.ForkDetector = forkDetector
		arguments.BootStorer = (&commitFailureObservations{}).bootStorer()
		arguments.BlockTracker = mock.NewBlockTrackerMock(mock.NewOneShardCoordinatorMock(), createGenesisBlocks(mock.NewOneShardCoordinatorMock()))
		mp, err := blproc.NewMetaProcessor(arguments)
		require.NoError(t, err)

		return func(header data.HeaderHandler) error { return mp.CommitBlock(header, &block.Body{}) }
	}

	arguments := CreateMockArguments(coreComponents, dataComponents, bootstrapComponents, statusComponents)
	arguments.ExecutionManager = c.execManager
	arguments.ExecutionResultsVerifier = c.verifier
	arguments.ForkDetector = forkDetector
	arguments.BootStorer = (&commitFailureObservations{}).bootStorer()
	arguments.BlockTracker = mock.NewBlockTrackerMock(mock.NewOneShardCoordinatorMock(), createGenesisBlocks(mock.NewOneShardCoordinatorMock()))
	sp, err := blproc.NewShardProcessor(arguments)
	require.NoError(t, err)

	return func(header data.HeaderHandler) error { return sp.CommitBlock(header, &block.Body{}) }
}

// headerAfterCommittedTip builds header n+1, which carries the execution result of n
func headerAfterCommittedTip(t *testing.T, c *v3CommitFailureChain, shardID uint32) data.HeaderHandler {
	next := newV3Header(shardID, 386, 3, c.hashes[2])
	setV3ExecutionResults(t, shardID, next, []data.BaseExecutionResultHandler{c.results[2]}, c.results[2])

	return next
}

// requireCommittedTipKeepsItsExecutionState checks the state a node has once header n is committed:
// head n, the result of n-1 notarized, the result of n pending and executed, header n+1 verifiable
func requireCommittedTipKeepsItsExecutionState(t *testing.T, c *v3CommitFailureChain, shardID uint32) {
	lastNotarized, err := c.execManager.GetLastNotarizedExecutionResult()
	require.NoError(t, err)
	t.Logf("head nonce=%d lastNotarized=%d pending=%v", c.blockChain.GetCurrentBlockHeader().GetNonce(), lastNotarized.GetHeaderNonce(), pendingNonces(t, c.execManager))

	require.Equal(t, c.hashes[2], c.blockChain.GetCurrentBlockHeaderHash(), "header n is committed: the head stays n")
	require.Equal(t, uint64(384), lastNotarized.GetHeaderNonce(), "header n notarized the result of n-1")
	require.Equal(t, []uint64{385}, pendingNonces(t, c.execManager), "the result of n stays pending")
	require.Equal(t, uint64(385), c.blockChain.GetLastExecutedBlockHeader().GetNonce(), "header n stays executed")
	require.NoError(t, c.verifier.VerifyHeaderExecutionResults(headerAfterCommittedTip(t, c, shardID)), "header n+1 must verify")
}

// V3 CommitBlock can be entered by consensus (end of round) and by sync for the same header: no
// lock outside the block processor spans both. Two commits of header n, A then B, run together:
// B must not enter the commit while A is in flight, else B passes the validity check of n too and
// its failure undoes what A did (the head, the execution results of n), or A's revert finds its
// tracker restore record taken by B.
func TestCommitBlockV3ConcurrentDuplicateCommitsAreSerialized(t *testing.T) {
	t.Parallel()

	for _, firstSucceeds := range []bool{false, true} {
		firstSucceeds := firstSucceeds
		caseName := "the first fails at the save"
		if firstSucceeds {
			caseName = "the first succeeds"
		}
		for _, shardID := range []uint32{0, core.MetachainShardId} {
			shardID := shardID
			t.Run(caseName+"/"+commitConcurrentDuplicateName(shardID), func(t *testing.T) {
				t.Parallel()

				c := createV3CommitFailureChain(t, shardID)
				header := c.headers[2]

				aArrived := make(chan struct{})
				bStarted := make(chan struct{})
				bInside := make(chan struct{})
				var overlapped atomic.Bool
				var addHeaderCalls atomic.Int32
				forkDetector := &mock.ForkDetectorMock{
					AddHeaderCalled: func(_ data.HeaderHandler, _ []byte, _ process.BlockHeaderState, _ []data.HeaderHandler, _ [][]byte) error {
						if addHeaderCalls.Add(1) != 1 {
							close(bInside)
							return nil
						}
						// A, past its validity check and before it sets the chain head
						close(aArrived)
						if !waitConcurrentCommitStep(t, bStarted, "B started") {
							return nil
						}
						select {
						case <-bInside:
							overlapped.Store(true)
						case <-time.After(concurrentCommitOverlapWindow):
						}
						return nil
					},
				}

				// with the persister of epoch 2 the result of n-1 saves; without it the save fails
				storerEpoch := uint32(7)
				if firstSucceeds {
					storerEpoch = 2
				}
				commit := newCommitDuplicateProcessor(t, c, shardID, createExecutionResultsStorerWithoutEpoch(t, storerEpoch), forkDetector)

				errA := make(chan error, 1)
				go func() {
					errA <- commit()
				}()
				require.True(t, waitConcurrentCommitStep(t, aArrived, "A at the fork detector"))

				errB := make(chan error, 1)
				go func() {
					close(bStarted)
					errB <- commit()
				}()

				results := make([]error, 0, 2)
				for _, ch := range []chan error{errA, errB} {
					select {
					case err := <-ch:
						results = append(results, err)
					case <-time.After(3 * concurrentCommitStepTimeout):
						require.Fail(t, "a commit did not return")
					}
				}
				t.Logf("A: %v", results[0])
				t.Logf("B: %v", results[1])
				lastNotarized, err := c.execManager.GetLastNotarizedExecutionResult()
				require.NoError(t, err)
				t.Logf("after both commits: head nonce=%d lastNotarized=%d pending=%v header n verify=%v",
					c.blockChain.GetCurrentBlockHeader().GetNonce(), lastNotarized.GetHeaderNonce(), pendingNonces(t, c.execManager),
					c.verifier.VerifyHeaderExecutionResults(header))

				require.False(t, overlapped.Load(), "B entered the commit of header n while A was in flight")

				if firstSucceeds {
					require.NoError(t, results[0])
					require.Error(t, results[1], "header n is committed already")
					requireCommittedTipKeepsItsExecutionState(t, c, shardID)
					return
				}

				for _, err := range results {
					require.Error(t, err)
					require.True(t, strings.Contains(err.Error(), "persister for epoch 2 not found"), "unexpected commit error: %v", err)
				}
				require.Equal(t, c.hashes[1], c.blockChain.GetCurrentBlockHeaderHash(), "the head goes back to n-1")
				require.Equal(t, uint64(383), lastNotarized.GetHeaderNonce(), "a failed commit must not keep the result of n-1 notarized")
				require.Equal(t, []uint64{384}, pendingNonces(t, c.execManager), "the result of n-1 must be pending again")
				require.NoError(t, c.verifier.VerifyHeaderExecutionResults(header), "header n must verify on retry")
			})
		}
	}
}

// A commit of header n that arrives after n is committed (sync behind consensus, or the other way)
// fails its validity check. Its revert must not take the execution result of n out of the tracker
// or the executed state, else header n+1, which carries that result, can never be verified.
func TestCommitBlockV3RepeatedCommitOfTheChainTipKeepsItsExecutionState(t *testing.T) {
	t.Parallel()

	for _, shardID := range []uint32{0, core.MetachainShardId} {
		shardID := shardID
		t.Run(commitConcurrentDuplicateName(shardID), func(t *testing.T) {
			t.Parallel()

			c := createV3CommitFailureChain(t, shardID)
			commit := newCommitDuplicateProcessor(t, c, shardID, createExecutionResultsStorerWithoutEpoch(t, 2), &mock.ForkDetectorMock{})

			require.NoError(t, commit())
			requireCommittedTipKeepsItsExecutionState(t, c, shardID)

			err := commit()
			require.Error(t, err, "header n is committed already")
			t.Logf("repeated commit: %v", err)
			requireCommittedTipKeepsItsExecutionState(t, c, shardID)
		})
	}
}

// Sync that fetched header n before consensus committed it adds n for execution again, then commits
// it. The execution manager takes n as a replacement: it rewinds the executed state to n-1 and keeps
// n in its blocks cache, to be executed again. The failed commit must leave n there, else nothing
// executes n again, the result of n is gone and header n+1 can never be verified.
func TestCommitBlockV3RepeatedSyncCommitOfTheChainTipKeepsTheBlockForExecution(t *testing.T) {
	t.Parallel()

	for _, shardID := range []uint32{0, core.MetachainShardId} {
		shardID := shardID
		t.Run(commitConcurrentDuplicateName(shardID), func(t *testing.T) {
			t.Parallel()

			c := createV3CommitFailureChain(t, shardID)
			commit := newCommitDuplicateProcessor(t, c, shardID, createExecutionResultsStorerWithoutEpoch(t, 2), &mock.ForkDetectorMock{})

			require.NoError(t, commit())
			requireCommittedTipKeepsItsExecutionState(t, c, shardID)

			// as baseSync.syncBlockV3 does before CommitBlock
			require.NoError(t, c.execManager.AddPairForExecution(cache.HeaderBodyPair{
				Header:     c.headers[2],
				Body:       &block.Body{},
				HeaderHash: c.hashes[2],
			}))
			require.Equal(t, uint64(384), c.blockChain.GetLastExecutedBlockHeader().GetNonce(), "the replacement rewinds the executed state to n-1")

			err := commit()
			require.Error(t, err, "header n is committed already")
			t.Logf("repeated sync commit: %v", err)

			pair, found := c.headersCache.GetByNonce(385)
			require.True(t, found, "header n must stay in the blocks cache, to be executed again")
			require.Equal(t, c.hashes[2], pair.HeaderHash)
			require.Equal(t, c.hashes[2], c.blockChain.GetCurrentBlockHeaderHash(), "header n is committed: the head stays n")
			lastNotarized, err := c.execManager.GetLastNotarizedExecutionResult()
			require.NoError(t, err)
			require.Equal(t, uint64(384), lastNotarized.GetHeaderNonce(), "header n notarized the result of n-1")
		})
	}
}

// The revert skip is only for a header at or below the chain head. A V3 header above the head that
// fails the validity check reverts as upstream does: its execution state goes, as for any failed
// commit.
func TestCommitBlockV3FailedValidityOfAnotherHeaderRevertsAsBefore(t *testing.T) {
	t.Parallel()

	for _, shardID := range []uint32{0, core.MetachainShardId} {
		shardID := shardID
		t.Run(commitConcurrentDuplicateName(shardID)+"/a header above the head", func(t *testing.T) {
			t.Parallel()

			c := createV3CommitFailureChain(t, shardID)
			commitHeader := newCommitDuplicateProcessorForAnyHeader(t, c, shardID, createExecutionResultsStorerWithoutEpoch(t, 2), &mock.ForkDetectorMock{})
			require.NoError(t, commitHeader(c.headers[2]))

			// n+1 on another parent: added for execution as sync and consensus do, then refused
			above := newV3Header(shardID, 386, 3, []byte("another-prev-hash"))
			setV3ExecutionResults(t, shardID, above, []data.BaseExecutionResultHandler{c.results[2]}, c.results[2])
			aboveHash, err := core.CalculateHash(&marshal.GogoProtoMarshalizer{}, sha256.NewSha256(), above)
			require.NoError(t, err)
			require.NoError(t, c.execManager.AddPairForExecution(cache.HeaderBodyPair{Header: above, Body: &block.Body{}, HeaderHash: aboveHash}))
			_, found := c.headersCache.GetByNonce(386)
			require.True(t, found)

			err = commitHeader(above)
			require.Error(t, err)
			t.Logf("commit above the head: %v", err)
			_, found = c.headersCache.GetByNonce(386)
			require.False(t, found, "the revert removes the refused header from the blocks cache")
			requireCommittedTipKeepsItsExecutionState(t, c, shardID)
		})
		t.Run(commitConcurrentDuplicateName(shardID)+"/no chain head", func(t *testing.T) {
			t.Parallel()

			c := createV3CommitFailureChain(t, shardID)
			require.NoError(t, c.blockChain.SetCurrentBlockHeaderAndHash(nil, nil))
			commit := newCommitDuplicateProcessor(t, c, shardID, createExecutionResultsStorerWithoutEpoch(t, 2), &mock.ForkDetectorMock{})

			err := commit()
			require.Error(t, err)
			t.Logf("commit without a chain head: %v", err)
			require.Equal(t, []uint64{384}, pendingNonces(t, c.execManager), "the revert removes the results from the nonce of the failed header")
		})
	}
}

// A late commit of a header at or below the chain head, the head's own ancestors or a fork of them,
// fails its validity check without changing anything. It must leave the head's execution state.
func TestCommitBlockV3FailedValidityAtOrBelowTheHeadKeepsTheHeadState(t *testing.T) {
	t.Parallel()

	for _, shardID := range []uint32{0, core.MetachainShardId} {
		shardID := shardID
		cases := map[string]func(c *v3CommitFailureChain) data.HeaderHandler{
			"a fork of header n": func(c *v3CommitFailureChain) data.HeaderHandler {
				fork := newV3Header(shardID, 385, 3, []byte("another-prev-hash"))
				setV3ExecutionResults(t, shardID, fork, []data.BaseExecutionResultHandler{c.results[1]}, c.results[1])
				return fork
			},
			"a fork of header n-1": func(c *v3CommitFailureChain) data.HeaderHandler {
				fork := newV3Header(shardID, 384, 2, []byte("another-prev-hash"))
				setV3ExecutionResults(t, shardID, fork, []data.BaseExecutionResultHandler{c.results[0]}, c.results[0])
				return fork
			},
			"header n-2": func(c *v3CommitFailureChain) data.HeaderHandler {
				return c.headers[0]
			},
		}
		for name, headerToCommit := range cases {
			headerToCommit := headerToCommit
			t.Run(commitConcurrentDuplicateName(shardID)+"/"+name, func(t *testing.T) {
				t.Parallel()

				c := createV3CommitFailureChain(t, shardID)
				commitHeader := newCommitDuplicateProcessorForAnyHeader(t, c, shardID, createExecutionResultsStorerWithoutEpoch(t, 2), &mock.ForkDetectorMock{})
				require.NoError(t, commitHeader(c.headers[2]))

				err := commitHeader(headerToCommit(c))
				require.Error(t, err)
				t.Logf("late commit: %v", err)
				requireCommittedTipKeepsItsExecutionState(t, c, shardID)
			})
		}
	}
}
