package block_test

import (
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/storage"
)

// epochForPutRecordingStorer records the epochs a real storer is set to put in
type epochForPutRecordingStorer struct {
	storage.StorerWithPutInEpoch
	mut    sync.Mutex
	epochs []uint32
}

func (s *epochForPutRecordingStorer) SetEpochForPutOperation(epoch uint32) {
	s.mut.Lock()
	s.epochs = append(s.epochs, epoch)
	s.mut.Unlock()

	s.StorerWithPutInEpoch.SetEpochForPutOperation(epoch)
}

func (s *epochForPutRecordingStorer) recordedEpochs() []uint32 {
	s.mut.Lock()
	defer s.mut.Unlock()

	return append([]uint32(nil), s.epochs...)
}

// A late commit of a header at or below the head changes nothing: neither the head's execution state
// nor the epoch the storers put in. Header n-1 is of epoch 2, the head n of epoch 3; the storers must
// keep putting in epoch 3 after the refused commit of n-1.
func TestCommitBlockV3LateCommitOfAnOlderEpochHeaderKeepsTheEpochForPut(t *testing.T) {
	t.Parallel()

	for _, shardID := range []uint32{0, core.MetachainShardId} {
		shardID := shardID
		t.Run(commitConcurrentDuplicateName(shardID), func(t *testing.T) {
			t.Parallel()

			c := createV3CommitFailureChain(t, shardID)
			storer := &epochForPutRecordingStorer{
				StorerWithPutInEpoch: createExecutionResultsStorerWithoutEpoch(t, 2).(storage.StorerWithPutInEpoch),
			}
			commitHeader := newCommitDuplicateProcessorForAnyHeader(t, c, shardID, storer, &mock.ForkDetectorMock{})
			require.NoError(t, commitHeader(c.headers[2]))
			require.Equal(t, []uint32{3}, storer.recordedEpochs(), "the commit of n puts in its epoch")

			require.Equal(t, uint32(2), c.headers[1].GetEpoch())
			err := commitHeader(c.headers[1])
			require.Error(t, err)
			t.Logf("late commit of n-1: %v", err)
			require.Equal(t, []uint32{3}, storer.recordedEpochs(), "the refused commit of n-1 must not move the epoch for put")
			requireCommittedTipKeepsItsExecutionState(t, c, shardID)
		})
	}
}
