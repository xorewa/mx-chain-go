package smartContract

import (
	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	storageStubs "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestQualSP218Z4R39OrdinaryEpochCacheEviction(t *testing.T) {
	marshalizer := &marshallerMock.MarshalizerMock{}
	reads := make(map[uint32]int)
	store := &storageStubs.StorerStub{GetFromEpochCalled: func(key []byte, epoch uint32) ([]byte, error) {
		require.Equal(t, []byte(core.EpochStartIdentifier(epoch)), key)
		reads[epoch]++
		return marshalizer.Marshal(&block.Header{Epoch: epoch, Nonce: uint64(epoch) * 100, Round: uint64(epoch) * 200})
	}}
	coordinator := mock.NewMultiShardsCoordinatorMock(2)
	service := &SCQueryService{
		shardCoordinator: coordinator,
		marshaller:       marshalizer,
		storageService: &storageStubs.ChainStorerStub{GetStorerCalled: func(unitType dataRetriever.UnitType) (storage.Storer, error) {
			require.Equal(t, dataRetriever.GetHeadersDataUnit(coordinator.SelfId()), unitType)
			return store, nil
		}},
		epochStartHdrCache: make(map[uint32]data.HeaderHandler),
	}
	read := func(epoch uint32) {
		hdr, err := service.getEpochStartBlockHdr(epoch)
		require.NoError(t, err)
		require.Equal(t, epoch, hdr.GetEpoch())
		require.Equal(t, uint64(epoch)*100, hdr.GetNonce())
		require.Equal(t, uint64(epoch)*200, hdr.GetRound())
	}
	require.Equal(t, 5, EpochStartHdrCacheSize)
	for _, epoch := range []uint32{9, 5, 8, 6, 7} {
		read(epoch)
	}
	read(5)
	require.Equal(t, 1, reads[5])
	read(10)
	require.Len(t, service.epochStartHdrCache, EpochStartHdrCacheSize)
	require.NotContains(t, service.epochStartHdrCache, uint32(5))
	read(9)
	require.Equal(t, 1, reads[9])
	read(5)
	require.Equal(t, 2, reads[5])
	require.NotContains(t, service.epochStartHdrCache, uint32(6))
}
