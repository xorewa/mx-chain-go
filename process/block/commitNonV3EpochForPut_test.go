package block_test

import (
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/dataRetriever"
	blproc "github.com/multiversx/mx-chain-go/process/block"
)

// epochForPutRecordingStorageService records the epochs the storage service is set to put in
type epochForPutRecordingStorageService struct {
	dataRetriever.StorageService
	mut    sync.Mutex
	epochs []uint32
}

func (s *epochForPutRecordingStorageService) SetEpochForPutOperation(epoch uint32) {
	s.mut.Lock()
	s.epochs = append(s.epochs, epoch)
	s.mut.Unlock()

	s.StorageService.SetEpochForPutOperation(epoch)
}

// Non-V3 shard commits keep the upstream order: the epoch for put is set before the validity check,
// also for a header the check refuses.
func TestShardProcessor_NonV3CommitSetsTheEpochForPutBeforeTheValidityCheck(t *testing.T) {
	t.Parallel()

	coreComponents, dataComponents, bootstrapComponents, statusComponents := createComponentHolderMocks()
	storageService := &epochForPutRecordingStorageService{StorageService: dataComponents.Storage}
	dataComponents.Storage = storageService
	arguments := CreateMockArguments(coreComponents, dataComponents, bootstrapComponents, statusComponents)
	sp, err := blproc.NewShardProcessor(arguments)
	require.NoError(t, err)

	err = sp.CommitBlock(&block.HeaderV2{Header: &block.Header{Nonce: 100, Epoch: 7}}, &block.Body{})
	t.Logf("non-V3 commit refused by the validity check: err=%v epochs set=%v", err, storageService.epochs)
	require.Error(t, err)
	require.Equal(t, []uint32{7}, storageService.epochs)
}
