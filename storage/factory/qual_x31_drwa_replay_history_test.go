package factory

import (
	"crypto/sha256"
	"errors"
	"sort"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	retrieverMock "github.com/multiversx/mx-chain-go/dataRetriever/mock"
	"github.com/multiversx/mx-chain-go/dataRetriever/resolvers"
	"github.com/multiversx/mx-chain-go/epochStart"
	"github.com/multiversx/mx-chain-go/p2p"
	"github.com/multiversx/mx-chain-go/storage"
	storageMock "github.com/multiversx/mx-chain-go/storage/mock"
	drMocks "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/p2pmocks"
	"github.com/stretchr/testify/require"
)

func TestQualX31DRWADurableReplayHistory(t *testing.T) {
	for _, mode := range []string{"oldest_record", "pruning_boundary", "restart", "ordinary_peer"} {
		t.Run(mode, func(t *testing.T) {
			args := createMockArgument(t)
			args.RetainDRWAReplayHistory = mode != "ordinary_peer"
			args.DRWAReplayHashSize = sha256.Size
			var handlers []epochStart.ActionHandler
			args.EpochStartNotifier = &storageMock.EpochStartNotifierStub{
				RegisterHandlerCalled: func(handler epochStart.ActionHandler) {
					handlers = append(handlers, handler)
				},
			}
			args.Config.StoragePruning.NumActivePersisters = 4
			args.Config.DbLookupExtensions.Enabled = false
			args.Config.StoragePruning.AccountsTrieCleanOldEpochsData = true
			open := func() dataRetriever.StorageService {
				factory, err := NewStorageServiceFactory(args)
				require.NoError(t, err)
				service, err := factory.CreateForShard()
				require.NoError(t, err)
				return service
			}

			oldest := &block.MetaBlock{Nonce: 1, Epoch: 0, Round: 1}
			wire, err := (&marshal.GogoProtoMarshalizer{}).Marshal(oldest)
			require.NoError(t, err)
			hash := sha256.Sum256(wire)
			service := open()
			t.Cleanup(func() { require.NoError(t, service.CloseAll()) })
			if mode == "ordinary_peer" {
				_, marked := service.(interface{ HasDRWADurableReplayHistory() bool })
				require.False(t, marked)
			} else {
				durable, marked := service.(interface{ HasDRWADurableReplayHistory() bool })
				require.True(t, marked)
				require.True(t, durable.HasDRWADurableReplayHistory())
			}
			require.NoError(t, service.Put(dataRetriever.MetaBlockUnit, hash[:], wire))
			sort.SliceStable(handlers, func(i, j int) bool {
				return handlers[i].NotifyOrder() < handlers[j].NotifyOrder()
			})

			// Exercise storage/pruning/pruningStorer.go:644 using a cold resolver.
			// At epoch 3, epoch 0 is the last active native epoch. At epoch 4
			// it has left both the native active and four-epoch keep windows.
			for epoch := uint32(1); epoch <= 5; epoch++ {
				for _, handler := range handlers {
					handler.EpochStartAction(&block.MetaBlock{Epoch: epoch, Nonce: uint64(epoch + 1)})
				}
				service.SetEpochForPutOperation(epoch)
				if epoch == 3 && mode == "pruning_boundary" {
					reply, resolveErr := x31RequestOldestMeta(t, service, hash[:], epoch)
					require.NoError(t, resolveErr)
					require.Equal(t, wire, reply)
				}
			}
			if mode == "restart" {
				require.NoError(t, service.CloseAll())
				args.CurrentEpoch = 5
				args.EpochStartNotifier = &storageMock.EpochStartNotifierStub{}
				service = open()
			}
			meta, err := service.GetStorer(dataRetriever.MetaBlockUnit)
			require.NoError(t, err)
			meta.ClearCache()
			if mode == "pruning_boundary" {
				require.NoDirExists(t, args.PathManager.PathForEpoch("0", 0, args.Config.MetaBlockStorage.DB.FilePath))
			}

			reply, resolveErr := x31RequestOldestMeta(t, service, hash[:], 5)
			if mode == "ordinary_peer" {
				require.True(t, storage.IsNotFoundInStorageErr(resolveErr), "ordinary peer lookup = %v", resolveErr)
				require.Empty(t, reply)
				return
			}
			require.NoError(t, resolveErr)
			require.Equal(t, wire, reply)
		})
	}
}

func x31RequestOldestMeta(t *testing.T, service dataRetriever.StorageService, hash []byte, epoch uint32) ([]byte, error) {
	t.Helper()
	meta, err := service.GetStorer(dataRetriever.MetaBlockUnit)
	require.NoError(t, err)
	nonces, err := service.GetStorer(dataRetriever.MetaHdrNonceHashDataUnit)
	require.NoError(t, err)
	codec := &marshal.GogoProtoMarshalizer{}
	const requester = core.PeerID("cold_restarting_peer")
	var reply []byte
	resolver, err := resolvers.NewHeaderResolver(resolvers.ArgHeaderResolver{
		ArgBaseResolver: resolvers.ArgBaseResolver{
			SenderResolver: &retrieverMock.TopicResolverSenderStub{
				SendCalled: func(raw []byte, peer core.PeerID, _ p2p.MessageHandler) error {
					require.Equal(t, requester, peer)
					reply = raw
					return nil
				},
			},
			Marshaller:       codec,
			AntifloodHandler: &retrieverMock.P2PAntifloodHandlerStub{},
			Throttler:        &retrieverMock.ThrottlerStub{},
		},
		Headers: &retrieverMock.HeadersCacherStub{GetHeaderByHashCalled: func([]byte) (data.HeaderHandler, error) {
			return nil, errors.New("cold header cache")
		}},
		Proofs:               &drMocks.ProofsPoolMock{},
		HdrStorage:           meta,
		HeadersNoncesStorage: nonces,
		NonceConverter:       retrieverMock.NewNonceHashConverterMock(),
		ShardCoordinator:     retrieverMock.NewOneShardCoordinatorMock(),
	})
	require.NoError(t, err)
	request, err := codec.Marshal(&dataRetriever.RequestData{Type: dataRetriever.HashType, Value: hash, Epoch: epoch})
	require.NoError(t, err)
	msg := &p2pmocks.P2PMessageMock{DataField: request, PeerField: requester}
	_, err = resolver.ProcessReceivedMessage(msg, requester, &p2pmocks.MessengerStub{})
	return reply, err
}
