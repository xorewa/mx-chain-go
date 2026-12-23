package sync_test

import (
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/sync"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/chainParameters"
	dataRetrieverMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
)

type observedHeaderInfo interface {
	Hash() []byte
	HasProof() bool
	GetBlockHeaderState() process.BlockHeaderState
}

func headerInfoStrings[H observedHeaderInfo](nonce uint64, infos []H) []string {
	result := make([]string, 0, len(infos))
	for _, info := range infos {
		result = append(result, fmt.Sprintf("%d:%x:%v:%v", nonce, info.Hash(), info.GetBlockHeaderState(), info.HasProof()))
	}

	return result
}

type observableForkDetector interface {
	process.ForkDetector
	LastCheckpointNonce() uint64
	FinalCheckpointNonce() uint64
	SettledCheckpointNonce() uint64
	Checkpoints() []string
}

type forkDetectorObservation struct {
	headers           []string
	checkpoints       []string
	lastCheckpoint    uint64
	finalCheckpoint   uint64
	settledCheckpoint uint64
	probableHighest   uint64
	highestFinal      uint64
	highestFinalHash  string
	fork              string
}

func observeForkDetector(fd observableForkDetector, headers func(nonce uint64) []string, nonces []uint64) forkDetectorObservation {
	obs := forkDetectorObservation{
		checkpoints:       fd.Checkpoints(),
		lastCheckpoint:    fd.LastCheckpointNonce(),
		finalCheckpoint:   fd.FinalCheckpointNonce(),
		settledCheckpoint: fd.SettledCheckpointNonce(),
		probableHighest:   fd.ProbableHighestNonce(),
		highestFinal:      fd.GetHighestFinalBlockNonce(),
		highestFinalHash:  string(fd.GetHighestFinalBlockHash()),
		fork:              fmt.Sprintf("%+v", *fd.CheckFork()),
	}
	for _, nonce := range nonces {
		obs.headers = append(obs.headers, headers(nonce)...)
	}

	return obs
}

func newObservedForkDetector(t *testing.T, shardID uint32, flagsEnabled bool) (observableForkDetector, func(nonce uint64) []string) {
	enableEpochs := &enableEpochsHandlerMock.EnableEpochsHandlerStub{
		IsFlagEnabledInEpochCalled: func(flag core.EnableEpochFlag, epoch uint32) bool {
			return flagsEnabled
		},
	}
	// a committed block has its proof in the pool
	proofsPool := &dataRetrieverMock.ProofsPoolMock{
		HasProofCalled: func(shardID uint32, headerHash []byte) bool {
			return true
		},
	}
	if shardID == core.MetachainShardId {
		fd, err := sync.NewMetaForkDetector(&mock.RoundHandlerMock{RoundIndex: 730}, &testscommon.TimeCacheStub{}, &mock.BlockTrackerMock{},
			0, 0, enableEpochs, &testscommon.EnableRoundsHandlerStub{}, proofsPool,
			&chainParameters.ChainParametersHandlerStub{}, testscommon.GetDefaultProcessConfigsHandler())
		require.NoError(t, err)
		return fd, func(nonce uint64) []string { return headerInfoStrings(nonce, fd.GetHeaders(nonce)) }
	}

	fd, err := sync.NewShardForkDetector(&mock.RoundHandlerMock{RoundIndex: 730}, &testscommon.TimeCacheStub{}, &mock.BlockTrackerMock{},
		0, 0, enableEpochs, &testscommon.EnableRoundsHandlerStub{}, proofsPool,
		&chainParameters.ChainParametersHandlerStub{}, testscommon.GetDefaultProcessConfigsHandler(), shardID)
	require.NoError(t, err)
	return fd, func(nonce uint64) []string { return headerInfoStrings(nonce, fd.GetHeaders(nonce)) }
}

// The commit of block n adds it to the fork detector as processed before its execution result save.
// When that save fails and n is committed again, the repeated add must leave the fork detector as a
// single commit leaves it, also for the blocks after n and for a later roll back of them: the header
// record is deduplicated and the checkpoint is only added for an inserted record.
func TestForkDetector_RetriedCommitOfTheSameHeaderIsIdempotent(t *testing.T) {
	t.Parallel()

	for _, shardID := range []uint32{0, core.MetachainShardId} {
		for _, flagsEnabled := range []bool{false, true} {
			shardID, flagsEnabled := shardID, flagsEnabled
			t.Run(fmt.Sprintf("shard %d flags enabled %v", shardID, flagsEnabled), func(t *testing.T) {
				t.Parallel()

				once, headersOfOnce := newObservedForkDetector(t, shardID, flagsEnabled)
				retried, headersOfRetried := newObservedForkDetector(t, shardID, flagsEnabled)
				nonces := []uint64{383, 384, 385, 386}
				observeBoth := func() (forkDetectorObservation, forkDetectorObservation) {
					return observeForkDetector(once, headersOfOnce, nonces), observeForkDetector(retried, headersOfRetried, nonces)
				}

				headers := make([]data.HeaderHandler, 0, 4)
				hashes := make([][]byte, 0, 4)
				prevHash := []byte("hash382")
				for nonce := uint64(383); nonce <= 386; nonce++ {
					var header data.HeaderHandler = &block.HeaderV3{Nonce: nonce, Round: nonce + 338, Epoch: 2, PrevHash: prevHash, ShardID: shardID}
					if shardID == core.MetachainShardId {
						header = &block.MetaBlockV3{Nonce: nonce, Round: nonce + 338, Epoch: 2, PrevHash: prevHash}
					}
					headers = append(headers, header)
					prevHash = []byte(fmt.Sprintf("hash%d", nonce))
					hashes = append(hashes, prevHash)
				}
				// what the shard commit passes: the self headers the last cross notarized meta block notarized
				var selfNotarized []data.HeaderHandler
				var selfNotarizedHashes [][]byte
				if shardID != core.MetachainShardId {
					selfNotarized = []data.HeaderHandler{headers[0]}
					selfNotarizedHashes = [][]byte{hashes[0]}
				}

				for _, fd := range []observableForkDetector{once, retried} {
					require.NoError(t, fd.AddHeader(headers[0], hashes[0], process.BHProcessed, nil, nil))
					require.NoError(t, fd.AddHeader(headers[1], hashes[1], process.BHProcessed, selfNotarized, selfNotarizedHashes))
				}

				// block n: committed once, or failed after the fork detector add and committed on retries
				require.NoError(t, once.AddHeader(headers[2], hashes[2], process.BHProcessed, selfNotarized, selfNotarizedHashes))
				for i := 0; i < 6; i++ {
					require.NoError(t, retried.AddHeader(headers[2], hashes[2], process.BHProcessed, selfNotarized, selfNotarizedHashes))
				}
				afterOnce, afterRetries := observeBoth()
				t.Logf("after n: once %+v", afterOnce)
				t.Logf("after n: retried %+v", afterRetries)
				require.Equal(t, afterOnce, afterRetries, "after the commit of n")
				require.Equal(t, uint64(385), afterRetries.lastCheckpoint)

				// the chain goes on the same way
				for _, fd := range []observableForkDetector{once, retried} {
					require.NoError(t, fd.AddHeader(headers[3], hashes[3], process.BHProcessed, selfNotarized, selfNotarizedHashes))
				}
				afterOnce, afterRetries = observeBoth()
				require.Equal(t, afterOnce, afterRetries, "after the commit of n+1")

				// and a roll back of n+1 and n removes the same records
				for _, fd := range []observableForkDetector{once, retried} {
					fd.RemoveCommittedHeader(386, hashes[3])
					fd.RemoveCommittedHeader(385, hashes[2])
				}
				afterOnce, afterRetries = observeBoth()
				t.Logf("after roll back: once %+v", afterOnce)
				require.Equal(t, afterOnce, afterRetries, "after the roll back of n+1 and n")
			})
		}
	}
}
