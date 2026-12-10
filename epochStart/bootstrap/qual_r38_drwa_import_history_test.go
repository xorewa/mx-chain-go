package bootstrap

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/epochStart"
	"github.com/multiversx/mx-chain-go/epochStart/mock"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	epochStartMocks "github.com/multiversx/mx-chain-go/testscommon/bootstrapMocks/epochStart"
	"github.com/multiversx/mx-chain-go/testscommon/chainParameters"
	dataRetrieverMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	updateMock "github.com/multiversx/mx-chain-go/update/mock"
	"github.com/stretchr/testify/require"
)

// This is import component qualification, using the upstream import test's
// storage/request fixtures. The registry is always produced by the real native
// validator status code, not provided by the fixture. The network/bootstrap
// authentication of the header input is qualified separately in startInEpoch.
func TestQualR38DRWAImportHistory(t *testing.T) {
	for _, name := range []string{"complete", "historical header unavailable", "historical parameters unavailable", "later parameters unavailable", "import coordinate preparation unavailable", "native destination changed", "native rating configuration changed"} {
		t.Run(name, func(t *testing.T) {
			cc, crypto := createComponentsForEpochStart()
			args := createMockStorageEpochStartBootstrapArgs(cc, crypto)
			args.DRWAConfigured = true
			args.GenesisNodesConfig = getNodesConfigMock(1)
			args.DestinationShardAsObserver = 0
			args.GeneralConfig.StoragePruning.NumActivePersisters = 4
			args.GeneralConfig.StoragePruning.NumEpochsToKeep = 4
			s, err := NewStorageEpochStartBootstrap(args)
			require.NoError(t, err)
			s.dataPool = dataRetrieverMock.NewPoolsHolderMock()
			s.requestHandler = &testscommon.RequestHandlerStub{}

			hash := func(obj interface{}) []byte {
				h, err := core.CalculateHash(cc.InternalMarshalizer(), cc.Hasher(), obj)
				require.NoError(t, err)
				return h
			}
			keys := createPkBytes(1)
			peer := &block.MiniBlock{Type: block.PeerBlock, SenderShardID: core.MetachainShardId, ReceiverShardID: core.AllShardId}
			for _, shard := range []uint32{0, core.MetachainShardId} {
				info := &state.ShardValidatorInfo{PublicKey: keys[shard], ShardId: shard, List: string(common.EligibleList), TempRating: initRating}
				b, err := cc.InternalMarshalizer().Marshal(info)
				require.NoError(t, err)
				peer.TxHashes = append(peer.TxHashes, b)
			}
			peerHash := hash(peer)
			s.dataPool.MiniBlocks().Put(peerHash, peer, peer.Size())
			prevShard := &block.Header{Epoch: 2, Nonce: 29, Round: 29}
			shard := &block.Header{Epoch: 2, Nonce: 30, Round: 30, PrevHash: hash(prevShard)}
			finished := &block.MetaBlock{Epoch: 2, Nonce: 25, Round: 25}
			pending := &block.MetaBlock{Epoch: 2, Nonce: 26, Round: 26, PrevHash: hash(finished)}
			newMeta := func(epoch uint32, previous []byte) *block.MetaBlock {
				return &block.MetaBlock{Epoch: epoch, Nonce: uint64(epoch) * 10, Round: uint64(epoch) * 10,
					PrevRandSeed:     []byte{byte(epoch)},
					MiniBlockHeaders: []block.MiniBlockHeader{{Hash: peerHash, Type: block.PeerBlock, SenderShardID: core.MetachainShardId}},
					EpochStart: block.EpochStart{
						LastFinalizedHeaders: []block.EpochStartShardData{{ShardID: 0, Epoch: 2, Nonce: 30,
							HeaderHash: hash(shard), LastFinishedMetaBlock: hash(finished), FirstPendingMetaBlock: hash(pending)}},
						Economics: block.Economics{PrevEpochStartHash: previous},
					},
				}
			}
			oldest := newMeta(1, nil)
			previous := newMeta(2, hash(oldest))
			current := newMeta(3, hash(previous))
			s.epochStartMeta = current
			// The ordinary upstream native constructor processes all three
			// epoch starts in order; independent of the DRWA import extension.
			ref, err := s.newNativeValidatorStatus(keys[0])
			require.NoError(t, err)
			ref.drwaConfigured = false
			_, err = ref.processValidatorChangesFor(oldest)
			require.NoError(t, err)
			expected, _, _, err := ref.NodesConfigFromMetaBlock(current, previous)
			require.NoError(t, err)
			require.Contains(t, expected.GetEpochsConfig(), "1")
			require.Contains(t, expected.GetEpochsConfig(), "2")
			require.Contains(t, expected.GetEpochsConfig(), "3")
			recent, err := s.newNativeValidatorStatus(keys[0])
			require.NoError(t, err)
			recent.drwaConfigured = false
			recentRegistry, _, _, err := recent.NodesConfigFromMetaBlock(current, previous)
			require.NoError(t, err)
			beforeFailure, err := cc.InternalMarshalizer().Marshal(recentRegistry)
			require.NoError(t, err)
			require.NotContains(t, recentRegistry.GetEpochsConfig(), "1")
			nativeHeaders := make(map[string]data.HeaderHandler)
			for _, h := range []data.HeaderHandler{shard, prevShard, finished, pending, oldest, previous, current} {
				nativeHeaders[string(hash(h))] = h
			}
			if name == "historical header unavailable" {
				delete(nativeHeaders, string(hash(oldest)))
			}
			requestedHistory := false
			paramsUnavailable := errors.New("native epoch parameters service unavailable")
			chainParams := cc.ChainParametersHandler().(*chainParameters.ChainParametersHandlerStub)
			chainParams.ChainParametersForEpochCalled = func(epoch uint32) (config.ChainParametersByEpochConfig, error) {
				if requestedHistory && ((name == "historical parameters unavailable" && epoch == 1) ||
					(name == "later parameters unavailable" && epoch == 2)) {
					return config.ChainParametersByEpochConfig{}, paramsUnavailable
				}
				return chainParams.CurrentChainParameters(), nil
			}
			var requested map[string]data.HeaderHandler
			s.headersSyncer = &epochStartMocks.HeadersByHashSyncerStub{
				SyncMissingHeadersByHashCalled: func(_ []uint32, hashes [][]byte, _ context.Context) error {
					requested = make(map[string]data.HeaderHandler)
					for _, h := range hashes {
						if string(h) == string(hash(oldest)) {
							requestedHistory = true
						}
						if header, ok := nativeHeaders[string(h)]; ok {
							requested[string(h)] = header
						}
					}
					return nil
				},
				GetHeadersCalled: func() (map[string]data.HeaderHandler, error) { return requested, nil },
			}
			s.epochStartShardHeaderSyncer = &updateMock.PendingEpochStartShardHeaderStub{
				GetEpochStartHeaderCalled: func() (data.HeaderHandler, []byte, error) {
					h := &block.Header{Epoch: 3, Nonce: 31, Round: 31}
					return h, hash(h), nil
				},
			}
			s.miniBlocksSyncer = &epochStartMocks.PendingMiniBlockSyncHandlerStub{}
			baseline := hash(oldest)
			previousBefore, currentBefore := hash(previous), hash(current)
			if name == "native destination changed" || name == "native rating configuration changed" {
				// Local configuration drift between the native recent-set
				// construction and historical reconstruction is not a
				// successful restart. Neither the existing registry nor the
				// native source data may be replaced on refusal.
				s.prevEpochStartMeta = previous
				s.nodesConfig = recentRegistry
				s.baseData.numberOfShards = 1
				if name == "native destination changed" {
					s.shardCoordinator, err = sharding.NewMultiShardCoordinator(1, core.MetachainShardId)
					require.NoError(t, err)
				} else {
					s.shardCoordinator, err = sharding.NewMultiShardCoordinator(1, 0)
					require.NoError(t, err)
					rater := s.rater.(*mock.RaterStub)
					// Labelled component fixture for a changed local rating
					// service; this does not change the native header data.
					rater.GetChanceCalled = func(uint32) uint32 { return 81 }
				}
				blocks, err := s.completeDRWAShardHistory(shard.GetEpoch(), []drwaBootstrapPeerSource{{
					timeout: time.Second, prepare: s.applyCurrentShardIDOnMiniblocksCopy,
				}})
				require.ErrorIs(t, err, epochStart.ErrMissingNodesConfigForBootstrapEpoch)
				require.Nil(t, blocks)
				require.True(t, requestedHistory)
				after, err := cc.InternalMarshalizer().Marshal(s.nodesConfig)
				require.NoError(t, err)
				require.Equal(t, beforeFailure, after)
				require.Equal(t, baseline, hash(oldest))
				require.Equal(t, previousBefore, hash(previous))
				require.Equal(t, currentBefore, hash(current))
				return
			}
			if name == "import coordinate preparation unavailable" {
				// The historical extension takes the native import preparation
				// callback as a service. Verify an unavailable service cannot
				// publish a replacement registry or modify a source header.
				s.prevEpochStartMeta = previous
				s.nodesConfig = recentRegistry
				s.baseData.numberOfShards = 1
				preparationUnavailable := errors.New("native import coordinate preparation unavailable")
				blocks, err := s.completeDRWAShardHistory(shard.GetEpoch(), []drwaBootstrapPeerSource{{
					timeout: time.Second,
					prepare: func(header data.HeaderHandler) error {
						require.NotSame(t, oldest, header)
						require.Equal(t, baseline, hash(header))
						return preparationUnavailable
					},
				}})
				require.ErrorIs(t, err, preparationUnavailable)
				require.Nil(t, blocks)
				require.True(t, requestedHistory)
				after, err := cc.InternalMarshalizer().Marshal(s.nodesConfig)
				require.NoError(t, err)
				require.Equal(t, beforeFailure, after)
				require.Equal(t, baseline, hash(oldest))
				require.Equal(t, previousBefore, hash(previous))
				require.Equal(t, currentBefore, hash(current))
				return
			}
			params, err := s.requestAndProcessFromStorage()
			require.True(t, requestedHistory)
			require.Equal(t, baseline, hash(oldest), "import coordinate preparation must not mutate the source header")
			require.Equal(t, previousBefore, hash(previous))
			require.Equal(t, currentBefore, hash(current))
			if name != "complete" {
				if name == "historical header unavailable" {
					require.ErrorIs(t, err, epochStart.ErrMissingHeader)
				} else {
					require.ErrorIs(t, err, paramsUnavailable)
				}
				require.Equal(t, Parameters{}, params)
				require.NotContains(t, s.nodesConfig.GetEpochsConfig(), "1")
				afterFailure, err := cc.InternalMarshalizer().Marshal(s.nodesConfig)
				require.NoError(t, err)
				require.Equal(t, beforeFailure, afterFailure, "failure must not publish a partially extended registry")
				return
			}
			require.NoError(t, err)
			require.EqualValues(t, 3, params.Epoch)
			require.EqualValues(t, 0, params.SelfShardId)
			// The unchanged native shard storage writer selects the actual
			// executing header (shardStorageHandler.go:121).
			require.EqualValues(t, 3, expected.GetCurrentEpoch())
			require.Equal(t, shard.GetEpoch(), params.NodesConfig.GetCurrentEpoch())
			expected.SetCurrentEpoch(shard.GetEpoch())
			actual, err := cc.InternalMarshalizer().Marshal(params.NodesConfig)
			require.NoError(t, err)
			want, err := cc.InternalMarshalizer().Marshal(expected)
			require.NoError(t, err)
			require.Equal(t, want, actual)
		})
	}
}

func TestQualR38DRWANativeStatusConstructorUnavailable(t *testing.T) {
	cc, crypto := createComponentsForEpochStart()
	args := createMockEpochStartBootstrapArgs(cc, crypto)
	args.DRWAConfigured = true
	e, err := NewEpochStartBootstrap(args)
	require.NoError(t, err)
	e.dataPool = dataRetrieverMock.NewPoolsHolderMock()
	// Missing native request service is a native constructor error, not an
	// ordinary fallback or an empty successful registry.
	e.requestHandler = nil
	blocks, err := e.processNodesConfig([]byte("ordinary native test public key"))
	require.ErrorIs(t, err, process.ErrNilRequestHandler)
	require.Nil(t, blocks)
	require.Nil(t, e.nodesConfig)
	var unavailable *syncValidatorStatus
	require.Equal(t, unavailable, e.nodesConfigHandler)
}
