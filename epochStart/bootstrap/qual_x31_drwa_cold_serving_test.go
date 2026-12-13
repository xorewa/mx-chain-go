package bootstrap

import (
	"context"
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/statistics/disabled"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/block/bootstrapStorage"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage"
	storageFactory "github.com/multiversx/mx-chain-go/storage/factory"
	storageMock "github.com/multiversx/mx-chain-go/storage/mock"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/nodeTypeProviderMock"
	"github.com/multiversx/mx-chain-go/update"
	updateSync "github.com/multiversx/mx-chain-go/update/sync"
	"github.com/stretchr/testify/require"
)

func TestQualX31DRWAColdServingWithholdsReadinessForExactMissingOldestHeader(t *testing.T) {
	for _, withhold := range []bool{false, true} {
		t.Run(fmt.Sprintf("withhold_oldest=%t", withhold), func(t *testing.T) {
			receiver, _, anchor, _ := x31FullDepthSource(t, 9, 7, 1, 0)
			codec := receiver.coreComponentsHolder.InternalMarshalizer()
			originalSource := receiver.headersSyncer
			args := x31ReplayServingArgs(t, receiver, 6)
			open := func() dataRetriever.StorageService {
				factory, factoryErr := storageFactory.NewStorageServiceFactory(args)
				require.NoError(t, factoryErr)
				serving, createErr := factory.CreateForShard()
				require.NoError(t, createErr)
				return serving
			}
			writer := open()
			latest := receiver.prevEpochStartMeta
			var oldestHash []byte
			for epoch := uint32(7); epoch >= 6; epoch-- {
				hash := latest.GetEpochStartHandler().GetEconomicsHandler().GetPrevEpochStartHash()
				require.NoError(t, originalSource.SyncMissingHeadersByHash([]uint32{core.MetachainShardId}, [][]byte{hash}, context.Background()))
				headers, getErr := originalSource.GetHeaders()
				require.NoError(t, getErr)
				latest = headers[string(hash)].(data.MetaHeaderHandler)
				require.Equal(t, epoch, latest.GetEpoch())
				if epoch == 6 {
					oldestHash = hash
					if withhold {
						continue
					}
				}
				raw, marshalErr := codec.Marshal(latest)
				require.NoError(t, marshalErr)
				require.NoError(t, writer.Put(dataRetriever.MetaBlockUnit, hash, raw))
			}
			require.NoError(t, writer.CloseAll())

			args.CurrentEpoch = 13
			serving := open()
			defer func() { require.NoError(t, serving.CloseAll()) }()
			meta, err := serving.GetStorer(dataRetriever.MetaBlockUnit)
			require.NoError(t, err)
			requester := &testscommon.RequestHandlerStub{
				RequestMetaHeaderCalled: func(hash []byte) {
					raw, storageErr := meta.SearchFirst(hash)
					if storageErr != nil {
						return
					}
					header, decodeErr := process.UnmarshalMetaHeader(codec, raw)
					if decodeErr == nil {
						go receiver.dataPool.Headers().AddHeader(hash, header)
					}
				},
			}
			syncer, err := updateSync.NewMissingheadersByHashSyncer(updateSync.ArgsNewMissingHeadersByHashSyncer{
				Storage:             testscommon.CreateMemUnit(),
				Cache:               receiver.dataPool.Headers(),
				ProofsPool:          receiver.dataPool.Proofs(),
				Marshalizer:         codec,
				RequestHandler:      requester,
				EnableEpochsHandler: receiver.enableEpochsHandler,
			})
			require.NoError(t, err)
			receiver.headersSyncer = syncer
			before := receiver.nodesConfig
			_, err = receiver.completeDRWAReplayHistory(anchor, []drwaBootstrapPeerSource{{timeout: 750 * time.Millisecond}})
			if withhold {
				require.EqualError(t, err, fmt.Sprintf("DRWA metachain epoch start epoch=6 hash=%x: missing header: %s", oldestHash, update.ErrTimeIsOut))
				require.Same(t, before, receiver.nodesConfig)
				require.Nil(t, receiver.drwaOldestEpoch)
				return
			}
			require.NoError(t, err)
			require.Equal(t, uint32(6), *receiver.drwaOldestEpoch)
		})
	}
}

func x31ReplayServingArgs(t *testing.T, receiver *epochStartBootstrap, epoch uint32) storageFactory.StorageServiceFactoryArgs {
	t.Helper()
	paths, err := storageFactory.CreatePathManagerFromSinglePathString(t.TempDir())
	require.NoError(t, err)
	cfg := testscommon.GetGeneralConfig()
	cfg.DbLookupExtensions.Enabled = false
	cfg.StoragePruning.Enabled = true
	cfg.StoragePruning.NumActivePersisters = 4
	cfg.StoragePruning.NumEpochsToKeep = 4
	return storageFactory.StorageServiceFactoryArgs{
		Config:                  cfg,
		ShardCoordinator:        receiver.shardCoordinator,
		PathManager:             paths,
		EpochStartNotifier:      &storageMock.EpochStartNotifierStub{},
		NodeTypeProvider:        &nodeTypeProviderMock.NodeTypeProviderStub{},
		ManagedPeersHolder:      &testscommon.ManagedPeersHolderStub{},
		StateStatsHandler:       disabled.NewStateStatistics(),
		StorageType:             storageFactory.ProcessStorageService,
		CurrentEpoch:            epoch,
		RetainDRWAReplayHistory: true,
		DRWAReplayHashSize:      receiver.coreComponentsHolder.Hasher().Size(),
	}
}

func TestQualX31DRWABootstrapPublishesNativeReplayRecordsTogether(t *testing.T) {
	e, _, anchor, _ := x31FullDepthSource(t, 9, 7, 1, 0)
	peers, err := e.completeDRWAReplayHistory(anchor, nil)
	require.NoError(t, err)
	require.Len(t, e.drwaHistoryHeaders, 4)
	enabled := e.enableEpochsHandler.(*enableEpochsHandlerMock.EnableEpochsHandlerStub)
	enabled.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool {
		return flag == common.AndromedaFlag
	}
	codec, hasher := e.coreComponentsHolder.InternalMarshalizer(), e.coreComponentsHolder.Hasher()
	hashOf := func(value any) []byte {
		hash, hashErr := core.CalculateHash(codec, hasher, value)
		require.NoError(t, hashErr)
		return hash
	}
	anchorHash := hashOf(anchor)
	e.drwaContinuationObserver()(anchor, anchorHash)
	info := &state.ShardValidatorInfo{PublicKey: []byte("historical-validator")}
	infoHash := hashOf(info)
	status := e.nodesConfigHandler.(*syncValidatorStatus)
	status.captureDRWAReplayValidatorInfos(map[string]*state.ShardValidatorInfo{string(infoHash): info})

	args := x31ReplayServingArgs(t, e, 9)
	open := func() dataRetriever.StorageService {
		factory, factoryErr := storageFactory.NewStorageServiceFactory(args)
		require.NoError(t, factoryErr)
		result, createErr := factory.CreateForShard()
		require.NoError(t, createErr)
		return result
	}
	oldest := e.drwaHistoryHeaders[len(e.drwaHistoryHeaders)-1]
	for _, header := range append(append([]data.HeaderHandler(nil), e.drwaHistoryHeaders...), anchor) {
		if header == oldest {
			continue
		}
		require.True(t, e.dataPool.Proofs().AddProof(x31ReplayProof(header, hashOf(header))))
	}

	service := open()
	oldHash := hashOf(oldest)
	err = e.persistDRWABootstrapReplay(service, peers, anchor)
	require.ErrorContains(t, err, fmt.Sprintf("epoch=6 nonce=%d hash=%x equivalent proof", oldest.GetNonce(), oldHash))
	_, err = service.Get(dataRetriever.MetaBlockUnit, hashOf(e.epochStartMeta))
	require.True(t, storage.IsNotFoundInStorageErr(err), "a failed publication exposed a partial record: %v", err)

	oldProof := x31ReplayProof(oldest, oldHash)
	oldProof.HeaderRound++
	require.True(t, e.dataPool.Proofs().AddProof(oldProof))
	err = e.persistDRWABootstrapReplay(service, peers, anchor)
	require.ErrorIs(t, err, common.ErrInvalidHeaderProof)
	oldProof.HeaderRound--
	require.NoError(t, e.persistDRWABootstrapReplay(service, peers, anchor))
	boot, err := service.GetStorer(dataRetriever.BootstrapUnit)
	require.NoError(t, err)
	snapshot, err := codec.Marshal(&bootstrapStorage.BootstrapData{LastHeader: bootstrapStorage.BootstrapHeaderInfo{Hash: anchorHash}})
	require.NoError(t, err)
	require.NoError(t, boot.Put([]byte(strconv.FormatUint(anchor.GetRound(), 10)), snapshot))
	require.NoError(t, e.commitDRWABootstrapReplay(service, anchor))
	require.NoError(t, service.CloseAll())
	args.CurrentEpoch = 15
	service = open()
	defer func() { require.NoError(t, service.CloseAll()) }()
	nonce := e.coreComponentsHolder.Uint64ByteSliceConverter().ToByteSlice(anchor.GetNonce())
	shardNonceUnit := dataRetriever.GetHdrNonceHashDataUnit(anchor.GetShardID())
	for _, tc := range []struct {
		unit dataRetriever.UnitType
		key  []byte
		want any
	}{
		{dataRetriever.MetaBlockUnit, oldHash, oldest},
		{dataRetriever.ProofsUnit, oldHash, oldProof},
		{dataRetriever.MiniBlockUnit, hashOf(peers[0]), peers[0]},
		{dataRetriever.UnsignedTransactionUnit, infoHash, info},
		{dataRetriever.BlockHeaderUnit, anchorHash, anchor},
	} {
		raw, getErr := service.Get(tc.unit, tc.key)
		require.NoError(t, getErr, tc.unit.String())
		want, marshalErr := codec.Marshal(tc.want)
		require.NoError(t, marshalErr)
		require.Equal(t, want, raw)
	}
	nonces, err := service.GetStorer(shardNonceUnit)
	require.NoError(t, err)
	hash, err := nonces.SearchFirst(nonce)
	require.NoError(t, err)
	require.Equal(t, anchorHash, hash)
	hash, err = nonces.Get(nonce)
	require.NoError(t, err)
	require.Equal(t, anchorHash, hash)
	require.NoError(t, nonces.Remove(nonce))
	_, err = nonces.SearchFirst(nonce)
	require.True(t, storage.IsNotFoundInStorageErr(err), "rolled-back nonce remained servable: %v", err)
}

func x31ReplayProof(header data.HeaderHandler, hash []byte) *block.HeaderProof {
	return &block.HeaderProof{
		HeaderHash:     hash,
		HeaderEpoch:    header.GetEpoch(),
		HeaderNonce:    header.GetNonce(),
		HeaderRound:    header.GetRound(),
		HeaderShardId:  header.GetShardID(),
		IsStartOfEpoch: header.IsStartOfEpochBlock(),
	}
}

func TestQualX31DRWAMetaBootstrapRefusesInvalidNativeReplayLink(t *testing.T) {
	e, _, _, _ := x31FullDepthSource(t, 9, 7, 1, 0)
	meta := e.epochStartMeta.(*block.MetaBlockV3)
	meta.LastExecutionResult.ExecutionResult.BaseExecutionResult.HeaderHash = []byte("wrong native parent")
	before := e.nodesConfig
	err := e.requestAndProcessForMeta(nil)
	require.ErrorIs(t, err, process.ErrBlockHashDoesNotMatch)
	require.Same(t, before, e.nodesConfig)
	require.Nil(t, e.drwaOldestEpoch)
}
