package startInEpoch

import (
	"errors"
	"sort"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/partitioning"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/typeConverters/uint64ByteSlice"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/statistics/disabled"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	resolverMocks "github.com/multiversx/mx-chain-go/dataRetriever/mock"
	"github.com/multiversx/mx-chain-go/dataRetriever/resolvers"
	"github.com/multiversx/mx-chain-go/epochStart"
	"github.com/multiversx/mx-chain-go/epochStart/notifier"
	"github.com/multiversx/mx-chain-go/integrationTests"
	"github.com/multiversx/mx-chain-go/p2p"
	"github.com/multiversx/mx-chain-go/process/block/bootstrapStorage"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage"
	storageFactory "github.com/multiversx/mx-chain-go/storage/factory"
	storageMock "github.com/multiversx/mx-chain-go/storage/mock"
	"github.com/multiversx/mx-chain-go/testscommon"
	caches "github.com/multiversx/mx-chain-go/testscommon/cache"
	pools "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/nodeTypeProviderMock"
	"github.com/multiversx/mx-chain-go/testscommon/p2pmocks"
	"github.com/stretchr/testify/require"
)

func TestQualX31ColdPeerServesReplayRecordsOverLoopback(t *testing.T) {
	paths, err := storageFactory.CreatePathManagerFromSinglePathString(t.TempDir())
	require.NoError(t, err)
	shard, err := sharding.NewMultiShardCoordinator(1, core.MetachainShardId)
	require.NoError(t, err)
	cfg := testscommon.GetGeneralConfig()
	cfg.DbLookupExtensions.Enabled = false
	cfg.StoragePruning.Enabled = true
	cfg.StoragePruning.NumActivePersisters = 4
	cfg.StoragePruning.NumEpochsToKeep = 4
	cfg.StoragePruning.AccountsTrieCleanOldEpochsData = true
	var handlers []epochStart.ActionHandler
	args := storageFactory.StorageServiceFactoryArgs{
		Config:           cfg,
		ShardCoordinator: shard,
		PathManager:      paths,
		EpochStartNotifier: &storageMock.EpochStartNotifierStub{RegisterHandlerCalled: func(handler epochStart.ActionHandler) {
			handlers = append(handlers, handler)
		}},
		NodeTypeProvider:        &nodeTypeProviderMock.NodeTypeProviderStub{},
		ManagedPeersHolder:      &testscommon.ManagedPeersHolderStub{},
		StateStatsHandler:       disabled.NewStateStatistics(),
		StorageType:             storageFactory.ProcessStorageService,
		CurrentEpoch:            6,
		RetainDRWAReplayHistory: true,
		DRWAReplayHashSize:      integrationTests.TestHasher.Size(),
	}
	open := func() dataRetriever.StorageService {
		factory, createErr := storageFactory.NewStorageServiceFactory(args)
		require.NoError(t, createErr)
		service, createErr := factory.CreateForMeta()
		require.NoError(t, createErr)
		return service
	}
	codec := integrationTests.TestMarshalizer
	packer, err := partitioning.NewSimpleDataPacker(codec)
	require.NoError(t, err)
	validatorInfo := &state.ShardValidatorInfo{PublicKey: []byte("required historical validator"), ShardId: 0, List: string(common.EligibleList)}
	rawInfo, err := codec.Marshal(validatorInfo)
	require.NoError(t, err)
	infoHash := integrationTests.TestHasher.Compute(string(rawInfo))
	peer := &block.MiniBlock{Type: block.PeerBlock, SenderShardID: core.MetachainShardId, ReceiverShardID: core.AllShardId, TxHashes: [][]byte{infoHash}}
	rawPeer, err := codec.Marshal(peer)
	require.NoError(t, err)
	peerHash := integrationTests.TestHasher.Compute(string(rawPeer))
	oldest := &block.MetaBlockV3{
		Nonce: 61, Epoch: 6, Round: 62,
		LastExecutionResult: &block.MetaExecutionResultInfo{ExecutionResult: &block.BaseMetaExecutionResult{
			BaseExecutionResult: &block.BaseExecutionResult{HeaderNonce: 60},
		}},
		EpochStart:       block.EpochStart{LastFinalizedHeaders: []block.EpochStartShardData{{ShardID: 0}}},
		ExecutionResults: []*block.MetaExecutionResult{{MiniBlockHeaders: []block.MiniBlockHeader{{Hash: peerHash, Type: block.PeerBlock}}}},
	}
	raw, err := codec.Marshal(oldest)
	require.NoError(t, err)
	hash := integrationTests.TestHasher.Compute(string(raw))
	proof := &block.HeaderProof{HeaderHash: hash, HeaderEpoch: oldest.Epoch, HeaderNonce: oldest.Nonce,
		HeaderRound: oldest.Round, HeaderShardId: core.MetachainShardId, IsStartOfEpoch: oldest.IsStartOfEpochBlock()}
	rawProof, err := codec.Marshal(proof)
	require.NoError(t, err)
	nonceConverter := uint64ByteSlice.NewBigEndianConverter()
	servingDisk := open()
	for _, item := range []struct {
		unit dataRetriever.UnitType
		key  []byte
		data []byte
	}{
		{dataRetriever.MetaBlockUnit, hash, raw},
		{dataRetriever.ProofsUnit, hash, rawProof},
		{dataRetriever.MiniBlockUnit, peerHash, rawPeer},
		{dataRetriever.UnsignedTransactionUnit, infoHash, rawInfo},
	} {
		storer, getErr := servingDisk.GetStorer(item.unit)
		require.NoError(t, getErr)
		require.NoError(t, storer.PutInEpoch(item.key, item.data, oldest.Epoch))
	}
	require.NoError(t, storageFactory.SaveDRWAReplayRecords(servingDisk, []storageFactory.DRWAReplayRecord{
		{Unit: dataRetriever.MetaBlockUnit, Key: hash, Data: raw},
		{Unit: dataRetriever.ProofsUnit, Key: hash, Data: rawProof},
		{Unit: dataRetriever.MiniBlockUnit, Key: peerHash, Data: rawPeer},
		{Unit: dataRetriever.UnsignedTransactionUnit, Key: infoHash, Data: rawInfo},
		{Unit: dataRetriever.MetaHdrNonceHashDataUnit, Key: nonceConverter.ToByteSlice(oldest.Nonce), Data: hash},
	}, int64(oldest.Round), hash))
	boot, err := servingDisk.GetStorer(dataRetriever.BootstrapUnit)
	require.NoError(t, err)
	snapshot, err := codec.Marshal(&bootstrapStorage.BootstrapData{LastHeader: bootstrapStorage.BootstrapHeaderInfo{Hash: hash}})
	require.NoError(t, err)
	require.NoError(t, boot.Put([]byte("62"), snapshot))
	require.NoError(t, storageFactory.CommitDRWAReplayRecords(servingDisk, int64(oldest.Round), hash))
	sort.SliceStable(handlers, func(i, j int) bool { return handlers[i].NotifyOrder() < handlers[j].NotifyOrder() })
	for epoch := oldest.Epoch + 1; epoch <= 13; epoch++ {
		for _, handler := range handlers {
			handler.EpochStartAction(&block.MetaBlock{Epoch: epoch, Nonce: uint64(epoch + 1)})
		}
		servingDisk.SetEpochForPutOperation(epoch)
	}
	for _, item := range []struct {
		unit dataRetriever.UnitType
		key  []byte
	}{
		{dataRetriever.MetaBlockUnit, hash},
		{dataRetriever.ProofsUnit, hash},
		{dataRetriever.MiniBlockUnit, peerHash},
		{dataRetriever.UnsignedTransactionUnit, infoHash},
	} {
		storer, getErr := servingDisk.GetStorer(item.unit)
		require.NoError(t, getErr)
		storer.ClearCache()
	}
	require.NoError(t, servingDisk.CloseAll())
	require.NoDirExists(t, paths.PathForEpoch(core.GetShardIDString(core.MetachainShardId), oldest.Epoch, cfg.MetaBlockStorage.DB.FilePath))
	args.CurrentEpoch = 13
	args.RetainDRWAReplayHistory = false
	args.EpochStartNotifier = notifier.NewEpochStartSubscriptionHandler()
	ordinaryDisk := open()
	for _, item := range []struct {
		unit dataRetriever.UnitType
		key  []byte
	}{
		{dataRetriever.MetaBlockUnit, hash},
		{dataRetriever.ProofsUnit, hash},
		{dataRetriever.MiniBlockUnit, peerHash},
		{dataRetriever.UnsignedTransactionUnit, infoHash},
		{dataRetriever.MetaHdrNonceHashDataUnit, nonceConverter.ToByteSlice(oldest.Nonce)},
	} {
		_, getErr := ordinaryDisk.Get(item.unit, item.key)
		require.True(t, storage.IsNotFoundInStorageErr(getErr), "native unit %s retained a pruned dependency: %v", item.unit, getErr)
	}
	require.NoError(t, ordinaryDisk.CloseAll())
	args.RetainDRWAReplayHistory = true
	servingDisk = open()
	defer func() { require.NoError(t, servingDisk.CloseAll()) }()
	meta, err := servingDisk.GetStorer(dataRetriever.MetaBlockUnit)
	require.NoError(t, err)
	nonces, err := servingDisk.GetStorer(dataRetriever.MetaHdrNonceHashDataUnit)
	require.NoError(t, err)

	server := integrationTests.CreateMessengerWithKadDht("")
	require.NotNil(t, server)
	defer func() { require.NoError(t, server.Close()) }()
	client := integrationTests.CreateMessengerWithKadDht("")
	require.NotNil(t, client)
	defer func() { require.NoError(t, client.Close()) }()
	const headerTopic, proofTopic, bodyTopic, infoTopic, replies = "x31-header", "x31-proof", "x31-body", "x59-validator-info", "x31-replay-reply"
	require.NoError(t, client.CreateTopic(replies, true))
	base := resolvers.ArgBaseResolver{
		SenderResolver: &resolverMocks.TopicResolverSenderStub{
			SendCalled: func(payload []byte, peer core.PeerID, _ p2p.MessageHandler) error {
				return server.SendToConnectedPeer(replies, payload, peer)
			},
		},
		Marshaller:       codec,
		AntifloodHandler: &resolverMocks.P2PAntifloodHandlerStub{},
		Throttler:        &resolverMocks.ThrottlerStub{},
	}
	serverResolver, err := resolvers.NewHeaderResolver(resolvers.ArgHeaderResolver{
		ArgBaseResolver: base,
		Headers: &resolverMocks.HeadersCacherStub{
			GetHeaderByHashCalled: func([]byte) (data.HeaderHandler, error) {
				return nil, errors.New("cold serving cache")
			},
		},
		Proofs:               &pools.ProofsPoolMock{},
		HdrStorage:           meta,
		HeadersNoncesStorage: nonces,
		NonceConverter:       nonceConverter,
		ShardCoordinator:     shard,
	})
	require.NoError(t, err)
	proofResolver, err := resolvers.NewEquivalentProofsResolver(resolvers.ArgEquivalentProofsResolver{
		ArgBaseResolver: base, DataPacker: packer, Storage: servingDisk,
		EquivalentProofsPool: &pools.ProofsPoolMock{
			GetProofCalled: func(uint32, []byte) (data.HeaderProofHandler, error) {
				return nil, errors.New("cold serving proof cache")
			},
		},
		NonceConverter: nonceConverter, IsFullHistoryNode: true,
	})
	require.NoError(t, err)
	mini, err := servingDisk.GetStorer(dataRetriever.MiniBlockUnit)
	require.NoError(t, err)
	bodyResolver, err := resolvers.NewMiniblockResolver(resolvers.ArgMiniblockResolver{
		ArgBaseResolver: base, MiniBlockPool: caches.NewCacherStub(), MiniBlockStorage: mini, DataPacker: packer,
		IsFullHistoryNode: true,
	})
	require.NoError(t, err)
	infoStorer, err := servingDisk.GetStorer(dataRetriever.UnsignedTransactionUnit)
	require.NoError(t, err)
	infoResolver, err := resolvers.NewTxResolver(resolvers.ArgTxResolver{
		ArgBaseResolver: base, TxPool: testscommon.NewShardedDataStub(), TxStorage: infoStorer, DataPacker: packer,
		IsFullHistoryNode: true,
	})
	require.NoError(t, err)
	for _, item := range []struct {
		topic    string
		resolver p2p.MessageProcessor
	}{
		{headerTopic, serverResolver}, {proofTopic, proofResolver}, {bodyTopic, bodyResolver}, {infoTopic, infoResolver},
	} {
		require.NoError(t, server.CreateTopic(item.topic, true))
		require.NoError(t, server.RegisterMessageProcessor(item.topic, "resolver", item.resolver))
	}
	received := make(chan []byte, 1)
	require.NoError(t, client.RegisterMessageProcessor(replies, "receiver", &p2pmocks.MessageProcessorStub{
		ProcessReceivedMessageCalled: func(message p2p.MessageP2P, _ core.PeerID, _ p2p.MessageHandler) ([]byte, error) {
			select {
			case received <- message.Data():
			default:
			}
			return nil, nil
		},
	}))
	require.NoError(t, client.ConnectToPeer(integrationTests.GetConnectableAddress(server)))
	exchange := func(topic string, kind dataRetriever.RequestDataType, key []byte) []byte {
		t.Helper()
		request, err := codec.Marshal(&dataRetriever.RequestData{Type: kind, Value: key, Epoch: 13})
		require.NoError(t, err)
		require.NoError(t, client.SendToConnectedPeer(topic, request, server.ID()))
		select {
		case reply := <-received:
			return reply
		case <-time.After(5 * time.Second):
			t.Fatalf("restarting peer did not receive epoch %d key %x from %s", oldest.Epoch, key, topic)
			return nil
		}
	}
	require.Equal(t, raw, exchange(headerTopic, dataRetriever.HashType, hash))
	require.Equal(t, raw, exchange(headerTopic, dataRetriever.NonceType, nonceConverter.ToByteSlice(oldest.Nonce)))
	proofResponse := exchange(proofTopic, dataRetriever.HashType, []byte(common.GetEquivalentProofHashShardKey(hash, core.MetachainShardId)))
	require.Equal(t, rawProof, proofResponse)
	receivedProof := &block.HeaderProof{}
	require.NoError(t, codec.Unmarshal(receivedProof, proofResponse))
	require.NoError(t, common.VerifyProofAgainstHeader(receivedProof, oldest))
	bodyResponse := exchange(bodyTopic, dataRetriever.HashType, peerHash)
	receivedBody := &batch.Batch{}
	require.NoError(t, codec.Unmarshal(receivedBody, bodyResponse))
	require.Equal(t, [][]byte{rawPeer}, receivedBody.Data)
	infoResponse := exchange(infoTopic, dataRetriever.HashType, infoHash)
	receivedInfo := &batch.Batch{}
	require.NoError(t, codec.Unmarshal(receivedInfo, infoResponse))
	require.Equal(t, [][]byte{rawInfo}, receivedInfo.Data)
	require.Equal(t, peer.TxHashes[0], integrationTests.TestHasher.Compute(string(receivedInfo.Data[0])))
}
