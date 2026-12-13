package bootstrap

import (
	"context"
	"fmt"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/sha256"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	"github.com/multiversx/mx-chain-go/epochStart"
	"github.com/multiversx/mx-chain-go/epochStart/bootstrap/disabled"
	"github.com/multiversx/mx-chain-go/epochStart/mock"
	"github.com/multiversx/mx-chain-go/process"
	executionCache "github.com/multiversx/mx-chain-go/process/asyncExecution/cache"
	"github.com/multiversx/mx-chain-go/process/block/bootstrapStorage"
	processMock "github.com/multiversx/mx-chain-go/process/mock"
	processSync "github.com/multiversx/mx-chain-go/process/sync"
	"github.com/multiversx/mx-chain-go/process/sync/storageBootstrap"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/sharding/nodesCoordinator"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/cache"
	"github.com/multiversx/mx-chain-go/storage/pathmanager"
	"github.com/multiversx/mx-chain-go/testscommon"
	epochStartMocks "github.com/multiversx/mx-chain-go/testscommon/bootstrapMocks/epochStart"
	"github.com/multiversx/mx-chain-go/testscommon/chainParameters"
	"github.com/multiversx/mx-chain-go/testscommon/cryptoMocks"
	dataRetrieverMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/dblookupext"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/outport"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/multiversx/mx-chain-go/update"
	updateMock "github.com/multiversx/mx-chain-go/update/mock"
	updateSync "github.com/multiversx/mx-chain-go/update/sync"
	"github.com/stretchr/testify/require"
)

const x11SelectedEpoch = uint32(9)

func TestQualX11FastShardRecovery(t *testing.T) {
	x11FastShardRecovery(t, false, 1)
}

func TestQualX16SupernovaShardRecoveryBoundary(t *testing.T) {
	x11FastShardRecovery(t, true, 1)
}

func TestQualX31NativeOrdinaryBootstrapWithLaggedAnchor(t *testing.T) {
	for _, lag := range []uint32{2, 4} {
		t.Run(fmt.Sprintf("anchor_lag_%d", lag), func(t *testing.T) {
			x11FastShardRecovery(t, true, lag)
		})
	}
}

func x11FastShardRecovery(t *testing.T, supernova bool, anchorLag uint32) {
	t.Helper()
	// The network fixture starts at the selected epoch-start header. The
	// native fast-bootstrap processing branch builds and saves the registry.
	cases := []string{"missing_set", "configured", "ordinary"}
	if supernova {
		cases = append(cases, "unavailable", "deep_unavailable", "deep_forged")
	}
	if anchorLag > 1 {
		cases = []string{"ordinary", "stalled"}
	}
	anchorEpoch := x11SelectedEpoch - anchorLag
	for _, name := range cases {
		t.Run(name, func(t *testing.T) {
			// The missing-set control uses the ordinary producer to persist
			// the pre-supply registry, then enables DRWA on the reader below.
			configured := name != "ordinary" && name != "missing_set" && name != "stalled"
			cc, crypto := createComponentsForEpochStart()
			keys := createPkBytes(1)
			crypto.PubKey = &cryptoMocks.PublicKeyStub{ToByteArrayStub: func() ([]byte, error) { return keys[0], nil }}
			cc.IntMarsh = &marshal.GogoProtoMarshalizer{}
			cc.Hash = sha256.NewSha256()
			root := t.TempDir()
			paths, err := pathmanager.NewPathManager(filepath.Join(root, "Epoch_[E]", "Shard_[S]", "[I]"), filepath.Join(root, "Static", "Shard_[S]", "[I]"), root)
			require.NoError(t, err)
			cc.PathHdl = paths
			chainParams := cc.ChainParametersHandler().(*chainParameters.ChainParametersHandlerStub)
			chainParams.ChainParametersForEpochCalled = func(uint32) (config.ChainParametersByEpochConfig, error) {
				params := chainParams.CurrentChainParameters()
				params.ShardMinNumNodes = 1
				params.MetachainMinNumNodes = 1
				return params, nil
			}

			args := createMockEpochStartBootstrapArgs(cc, crypto)
			args.DRWAConfigured = configured
			if supernova {
				flags := cc.EnableEpochsHandlerField.(*enableEpochsHandlerMock.EnableEpochsHandlerStub)
				flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, epoch uint32) bool {
					return epoch >= 3 && (flag == common.SupernovaFlag || flag == common.AndromedaFlag)
				}
				args.EnableEpochsHandler = flags
				args.GeneralConfig.ProofsStorage.DB.Type = "LvlDBSerial"
			}
			args.GeneralConfig.GeneralSettings.StartInEpochEnabled = true
			args.GeneralConfig.StoragePruning.NumEpochsToKeep = 4
			args.GeneralConfig.StoragePruning.NumActivePersisters = 4
			args.GeneralConfig.BootstrapStorage.DB.Type = "LvlDBSerial"
			args.GeneralConfig.BlockHeaderStorage.DB.Type = "LvlDBSerial"
			args.GeneralConfig.MetaBlockStorage.DB.Type = "LvlDBSerial"
			args.GeneralConfig.ShardHdrNonceHashStorage.DB.Type = "LvlDBSerial"
			args.GeneralConfig.MetaHdrNonceHashStorage.DB.Type = "LvlDBSerial"
			args.GenesisNodesConfig = getNodesConfigMock(1)
			args.GenesisShardCoordinator, err = sharding.NewMultiShardCoordinator(1, 0)
			require.NoError(t, err)
			registryFactory, err := nodesCoordinator.NewNodesCoordinatorRegistryFactory(cc.IntMarsh, 99999)
			require.NoError(t, err)
			args.NodesCoordinatorRegistryFactory = registryFactory
			args.NodeShuffler, err = nodesCoordinator.NewHashValidatorsShuffler(&nodesCoordinator.NodesShufflerArgs{
				EnableEpochsHandler: cc.EnableEpochsHandler(),
			})
			require.NoError(t, err)
			args.Rater.(*mock.RaterStub).GetChanceCalled = func(rating uint32) uint32 { return rating + 1 }
			e, err := NewEpochStartBootstrap(args)
			require.NoError(t, err)
			defer e.closeTrieComponents()
			defer e.closeBootstrapHeartbeatSender()
			e.shardCoordinator = args.GenesisShardCoordinator
			e.dataPool = dataRetrieverMock.NewPoolsHolderMock()
			e.requestHandler = &testscommon.RequestHandlerStub{}
			e.miniBlocksSyncer = &epochStartMocks.PendingMiniBlockSyncHandlerStub{}

			hash := func(obj interface{}) []byte {
				t.Helper()
				h, hashErr := core.CalculateHash(cc.IntMarsh, cc.Hash, obj)
				require.NoError(t, hashErr)
				return h
			}
			finished := &block.MetaBlock{Epoch: anchorEpoch, Round: 81, Nonce: 81}
			pending := &block.MetaBlock{Epoch: anchorEpoch, Round: 82, Nonce: 82, PrevHash: hash(finished)}
			var anchor data.ShardHeaderHandler = &block.HeaderV2{Header: &block.Header{Epoch: 8, Round: 83, Nonce: 83, MetaBlockHashes: [][]byte{hash(pending)}}}
			headers := map[string]data.HeaderHandler{string(hash(finished)): finished, string(hash(pending)): pending}
			if supernova {
				anchor = x16V3ShardReplayFixture(hash, headers, hash(finished), hash(pending), anchorEpoch)
			}
			headers[string(hash(anchor))] = anchor
			var selectedParent data.MetaHeaderHandler = pending
			metaEpochHashes := make(map[uint32][]byte)
			newMeta := func(epoch uint32, predecessor []byte) data.MetaHeaderHandler {
				peer := &block.MiniBlock{Type: block.PeerBlock, SenderShardID: core.MetachainShardId, ReceiverShardID: core.AllShardId}
				for _, shard := range []uint32{0, core.MetachainShardId} {
					raw, encodeErr := cc.IntMarsh.Marshal(&state.ShardValidatorInfo{
						PublicKey: keys[shard], ShardId: shard, List: string(common.EligibleList), TempRating: initRating + epoch,
					})
					require.NoError(t, encodeErr)
					peer.TxHashes = append(peer.TxHashes, raw)
				}
				peerHash := hash(peer)
				e.dataPool.MiniBlocks().Put(peerHash, peer, peer.Size())
				meta := &block.MetaBlock{
					Epoch: epoch, Round: uint64(epoch) * 10, Nonce: uint64(epoch) * 10, PrevRandSeed: []byte{byte(epoch)},
					MiniBlockHeaders: []block.MiniBlockHeader{{Hash: peerHash, Type: block.PeerBlock, SenderShardID: core.MetachainShardId}},
					EpochStart: block.EpochStart{
						LastFinalizedHeaders: []block.EpochStartShardData{{
							ShardID: 0, Epoch: anchor.GetEpoch(), Nonce: anchor.GetNonce(), HeaderHash: hash(anchor),
							LastFinishedMetaBlock: hash(finished), FirstPendingMetaBlock: hash(pending),
						}},
						Economics: block.Economics{PrevEpochStartHash: predecessor},
					},
				}
				var header data.MetaHeaderHandler = meta
				if supernova {
					nonce, parentNonce, parentHash := meta.Nonce, meta.Nonce-1, predecessor
					round, parentEpoch := meta.Round, epoch-1
					extendsAnchor := anchorLag > 1 && epoch > anchorEpoch
					if epoch == x11SelectedEpoch || extendsAnchor {
						nonce, parentNonce, parentHash = selectedParent.GetNonce()+1, selectedParent.GetNonce(), hash(selectedParent)
						parentEpoch = selectedParent.GetEpoch()
						if extendsAnchor {
							round = selectedParent.GetRound() + 1
						}
					}
					base := &block.BaseMetaExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
						HeaderNonce: parentNonce, HeaderEpoch: parentEpoch, HeaderHash: parentHash,
						RootHash: common.EmptyTrieHash,
					}}
					header = &block.MetaBlockV3{
						Epoch: meta.Epoch, Nonce: nonce, Round: round,
						PrevRandSeed: meta.PrevRandSeed, PrevHash: parentHash, EpochStart: meta.EpochStart,
						LastExecutionResult: &block.MetaExecutionResultInfo{ExecutionResult: base},
						ExecutionResults: []*block.MetaExecutionResult{{
							ExecutionResult: base, MiniBlockHeaders: meta.MiniBlockHeaders,
						}},
					}
					if extendsAnchor {
						selectedParent = header
					}
				}
				key := hash(header)
				headers[string(key)] = header
				metaEpochHashes[epoch] = key
				return header
			}
			var deepHash []byte
			if supernova {
				deepHash = hash(newMeta(6, nil))
			}
			oldest := newMeta(7, deepHash)
			previous := newMeta(8, hash(oldest))
			selected := newMeta(x11SelectedEpoch, hash(previous))
			e.epochStartMeta = selected
			if supernova {
				for key, header := range headers {
					if (name == "unavailable" && key == string(hash(oldest))) ||
						(name == "deep_unavailable" && key == string(deepHash)) {
						continue
					}
					require.True(t, e.dataPool.Proofs().AddProof(x16RecoveryProof(header, []byte(key))))
				}
			}

			// Build the comparison through a separate native coordinator
			// that sees all required epoch starts in chronological order.
			reference, err := e.newNativeValidatorStatus(keys[0], 0)
			require.NoError(t, err)
			reference.drwaConfigured = false
			referenceSelector, ok := reference.nodeCoordinator.(nodesCoordinator.PublicKeysSelector)
			require.True(t, ok)
			if supernova {
				_, err = reference.processValidatorChangesFor(headers[string(deepHash)])
				require.NoError(t, err)
			}
			_, err = reference.processValidatorChangesFor(oldest)
			require.NoError(t, err)
			expected, _, _, err := reference.NodesConfigFromMetaBlock(selected, previous)
			require.NoError(t, err)
			require.NotEqual(t, expected.GetEpochsConfig()["7"], expected.GetEpochsConfig()["8"])
			require.NotEqual(t, expected.GetEpochsConfig()["8"], expected.GetEpochsConfig()["9"])

			olderRequests := 0
			deepRequests := 0
			var reply map[string]data.HeaderHandler
			e.headersSyncer = &epochStartMocks.HeadersByHashSyncerStub{
				SyncMissingHeadersByHashCalled: func(shards []uint32, hashes [][]byte, _ context.Context) error {
					reply = make(map[string]data.HeaderHandler)
					for i, h := range hashes {
						if string(h) == string(hash(oldest)) {
							require.Equal(t, core.MetachainShardId, shards[i])
							olderRequests++
							if name == "unavailable" {
								continue
							}
						}
						if supernova && string(h) == string(deepHash) {
							require.Equal(t, core.MetachainShardId, shards[i])
							deepRequests++
							switch name {
							case "deep_unavailable":
								continue
							case "deep_forged":
								forged := headers[string(h)].ShallowClone().(*block.MetaBlockV3)
								forged.PrevRandSeed = []byte("wrong hash")
								reply[string(h)] = forged
								continue
							}
						}
						require.Contains(t, headers, string(h))
						reply[string(h)] = headers[string(h)]
					}
					return nil
				},
				GetHeadersCalled: func() (map[string]data.HeaderHandler, error) { return reply, nil },
			}
			e.epochStartShardHeaderSyncer = &updateMock.PendingEpochStartShardHeaderStub{
				SyncEpochStartShardHeaderCalled: func(shard, epoch uint32, nonce uint64, _ context.Context) error {
					require.Zero(t, shard)
					require.Equal(t, x11SelectedEpoch, epoch)
					require.Equal(t, anchor.GetNonce(), nonce)
					return nil
				},
				GetEpochStartHeaderCalled: func() (data.HeaderHandler, []byte, error) {
					var h data.HeaderHandler = &block.HeaderV2{Header: &block.Header{Epoch: x11SelectedEpoch, Nonce: 85, Round: 85}}
					if supernova {
						h = &block.HeaderV3{
							Epoch: x11SelectedEpoch, Nonce: 85, Round: 85, EpochStartMetaHash: hash(selected),
							LastExecutionResult: anchor.(*block.HeaderV3).LastExecutionResult,
						}
					}
					key := hash(h)
					if supernova {
						require.True(t, e.dataPool.Proofs().AddProof(x16RecoveryProof(h, key)))
					}
					return h, key, nil
				},
			}

			if anchorLag > 1 {
				nativeTargetSync, createErr := updateSync.NewPendingEpochStartShardHeaderSyncer(updateSync.ArgsPendingEpochStartShardHeaderSyncer{
					HeadersPool: e.dataPool.Headers(), ProofsPool: e.dataPool.Proofs(), Marshalizer: cc.IntMarsh,
					RequestHandler: e.requestHandler, EnableEpochsHandler: e.enableEpochsHandler,
				})
				require.NoError(t, createErr)
				e.epochStartShardHeaderSyncer = nativeTargetSync
				if name == "ordinary" {
					parent := anchor
					for epoch := anchorEpoch; epoch <= x11SelectedEpoch; epoch++ {
						next := &block.HeaderV3{
							Epoch: epoch, Nonce: parent.GetNonce() + 1, Round: parent.GetRound() + 1,
							PrevHash: hash(parent), LastExecutionResult: anchor.(*block.HeaderV3).LastExecutionResult,
						}
						if epoch != anchorEpoch {
							next.EpochStartMetaHash = metaEpochHashes[epoch]
						}
						key := hash(next)
						e.dataPool.Headers().AddHeader(key, next)
						require.True(t, e.dataPool.Proofs().AddProof(x16RecoveryProof(next, key)))
						parent = next
					}
				} else {
					ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
					defer cancel()
					require.ErrorIs(t, nativeTargetSync.SyncEpochStartShardHeader(0, x11SelectedEpoch, anchor.GetNonce(), ctx), update.ErrTimeIsOut)
					require.Zero(t, olderRequests)
					require.NoDirExists(t, filepath.Join(root, "Epoch_9"))
					t.Logf("native target epoch %d shard start unavailable after epoch %d nonce %d: %v", x11SelectedEpoch, anchorEpoch, anchor.GetNonce(), update.ErrTimeIsOut)
					return
				}
			}

			params, err := e.requestAndProcessing()
			if name == "unavailable" {
				require.ErrorIs(t, err, epochStart.ErrMissingHeader)
				require.Zero(t, params)
				require.Equal(t, 1, olderRequests)
				require.NotContains(t, e.nodesConfig.GetEpochsConfig(), "7")
				require.NoDirExists(t, filepath.Join(root, "Epoch_9"))
				t.Logf("withheld hash-linked V3 epoch-7 header: %v; no registry persisted", err)
				return
			}
			if name == "deep_unavailable" || name == "deep_forged" {
				expected := epochStart.ErrMissingHeader
				if name == "deep_forged" {
					expected = process.ErrBlockHashDoesNotMatch
				}
				require.ErrorIs(t, err, expected)
				require.ErrorContains(t, err, fmt.Sprintf("DRWA metachain epoch start epoch=6 hash=%x", deepHash))
				require.Zero(t, params)
				require.Equal(t, 1, olderRequests)
				require.Equal(t, 1, deepRequests)
				require.NotContains(t, e.nodesConfig.GetEpochsConfig(), "6")
				require.NotContains(t, e.nodesConfig.GetEpochsConfig(), "7")
				require.NoDirExists(t, filepath.Join(root, "Epoch_9"))
				return
			}
			require.NoError(t, err)
			require.Equal(t, x11SelectedEpoch, params.Epoch)
			require.Zero(t, params.SelfShardId)
			require.EqualValues(t, 1, params.NumOfShards)
			require.Equal(t, anchor.GetEpoch(), params.NodesConfig.GetCurrentEpoch())

			// Reopen native disk storage after the bootstrap writer closes it.
			native, err := NewShardStorageHandler(StorageHandlerArgs{
				GeneralConfig: e.generalConfig, PreferencesConfig: e.prefsConfig,
				ShardCoordinator: e.shardCoordinator, PathManagerHandler: paths, Marshaller: cc.IntMarsh,
				Hasher: cc.Hash, CurrentEpoch: params.Epoch, Uint64Converter: cc.Uint64ByteSliceConverter(),
				NodeTypeProvider: cc.NodeTypeProvider(), NodesCoordinatorRegistryFactory: registryFactory,
				ManagedPeersHolder: crypto.ManagedPeersHolder(), StateStatsHandler: e.stateStatsHandler,
				ProofsPool: e.dataPool.Proofs(), EnableEpochsHandler: e.enableEpochsHandler,
			})
			require.NoError(t, err)
			defer native.CloseStorageService()
			bootUnit, err := native.storageService.GetStorer(dataRetriever.BootstrapUnit)
			require.NoError(t, err)
			boot, err := bootstrapStorage.NewBootstrapStorer(cc.IntMarsh, bootUnit)
			require.NoError(t, err)
			saved, err := boot.Get(boot.GetHighestRound())
			require.NoError(t, err)
			require.Equal(t, hash(anchor), saved.LastHeader.Hash)
			require.Equal(t, anchor.GetEpoch(), saved.LastHeader.Epoch)
			if anchorLag > 1 {
				metaUnit, err := native.storageService.GetStorer(dataRetriever.MetaBlockUnit)
				require.NoError(t, err)
				for _, header := range []data.MetaHeaderHandler{previous, selected} {
					expectedBytes, err := cc.IntMarsh.Marshal(header)
					require.NoError(t, err)
					storedBytes, err := metaUnit.GetFromEpoch([]byte(core.EpochStartIdentifier(header.GetEpoch())), params.Epoch)
					require.NoError(t, err)
					require.Equal(t, expectedBytes, storedBytes)
				}

				proofUnit, err := native.storageService.GetStorer(dataRetriever.ProofsUnit)
				require.NoError(t, err)
				proofBytes, err := proofUnit.GetFromEpoch(hash(anchor), params.Epoch)
				require.NoError(t, err)
				storedProof := &block.HeaderProof{}
				require.NoError(t, cc.IntMarsh.Unmarshal(storedProof, proofBytes))
				require.NoError(t, common.VerifyProofAgainstHeader(storedProof, anchor))
			}
			key := append([]byte(common.NodesCoordinatorRegistryKeyPrefix), saved.NodesCoordinatorConfigKey...)
			raw, err := bootUnit.Get(key)
			require.NoError(t, err)
			registry, err := registryFactory.CreateNodesCoordinatorRegistry(raw)
			require.NoError(t, err)
			require.Equal(t, anchor.GetEpoch(), registry.GetCurrentEpoch())
			require.Equal(t, params.NodesConfig.GetEpochsConfig(), registry.GetEpochsConfig())

			coordinator := x11OpenCoordinator(t, e, keys[0], bootUnit)
			if name != "ordinary" {
				require.NoError(t, coordinator.InstallDRWABootstrapSets(params.NodesConfig, params.Epoch, params.NumOfShards, params.SelfShardId))
			}
			beforeLoad := coordinator.NodesCoordinatorToRegistry(params.Epoch)
			beforeKey := coordinator.GetSavedStateKey()
			loadErr := x11ResumeShard(t, e, native.storageService, boot, coordinator, anchor, name == "missing_set", configured, anchorLag > 1)
			if name == "missing_set" {
				require.ErrorIs(t, loadErr, nodesCoordinator.ErrDRWAEpochReadiness)
				require.ErrorIs(t, loadErr, nodesCoordinator.ErrEpochNodesConfigDoesNotExist)
				require.EqualError(t, loadErr, "DRWA epoch validator readiness failed: epoch nodes configuration does not exist epoch=7")
				require.Equal(t, beforeLoad, coordinator.NodesCoordinatorToRegistry(params.Epoch))
				require.Equal(t, beforeKey, coordinator.GetSavedStateKey())
				t.Log(loadErr)
			} else {
				require.NoError(t, loadErr)
				require.Equal(t, anchor.GetEpoch(), coordinator.NodesCoordinatorToRegistry(params.Epoch).GetCurrentEpoch())
				require.Equal(t, saved.NodesCoordinatorConfigKey, coordinator.GetSavedStateKey())
			}

			epochs := []uint32{8, 9}
			if configured {
				require.Equal(t, 1, olderRequests)
				epochs = []uint32{7, 8, 9}
				if supernova {
					require.Equal(t, 1, deepRequests)
					epochs = []uint32{6, 7, 8, 9}
				}
			} else {
				// A lagged ordinary anchor may require these same headers as
				// part of the native V3 metachain walk, without building their sets.
				if anchorLag == 4 {
					require.Equal(t, 1, deepRequests)
					require.Equal(t, 1, olderRequests)
				} else {
					require.Zero(t, deepRequests)
					require.Zero(t, olderRequests)
				}
				require.NotContains(t, registry.GetEpochsConfig(), "7")
			}
			require.Len(t, registry.GetEpochsConfig(), len(epochs))
			for _, epoch := range epochs {
				epochKey := strconv.FormatUint(uint64(epoch), 10)
				require.Equal(t, expected.GetEpochsConfig()[epochKey], registry.GetEpochsConfig()[epochKey])
				for _, shard := range []uint32{0, core.MetachainShardId} {
					wantLeader, wantGroup, err := referenceSelector.GetConsensusValidatorsPublicKeys([]byte("selected group"), 84, shard, epoch)
					require.NoError(t, err)
					gotLeader, gotGroup, err := coordinator.GetConsensusValidatorsPublicKeys([]byte("selected group"), 84, shard, epoch)
					require.NoError(t, err)
					require.Equal(t, wantLeader, gotLeader)
					require.Equal(t, wantGroup, gotGroup)
				}
			}
			t.Logf("selected=%d stored=%d registry epochs=%v older requests=%d", params.Epoch, saved.LastHeader.Epoch, epochs, olderRequests)
			if anchorLag > 1 {
				_, err := coordinator.GetAllEligibleValidatorsPublicKeys(anchorEpoch)
				require.ErrorIs(t, err, nodesCoordinator.ErrEpochNodesConfigDoesNotExist)
				t.Logf("ordinary bootstrap accepts proofed replay data at anchor epoch %d with native sets %v", anchorEpoch, epochs)
			}
		})
	}
}

type x11Coordinator interface {
	nodesCoordinator.NodesCoordinator
	InstallDRWABootstrapSets(nodesCoordinator.NodesCoordinatorRegistryHandler, uint32, uint32, uint32) error
	NodesCoordinatorToRegistry(uint32) nodesCoordinator.NodesCoordinatorRegistryHandler
}

func x11OpenCoordinator(t *testing.T, e *epochStartBootstrap, selfKey []byte, bootUnit storage.Storer) x11Coordinator {
	t.Helper()
	eligibleInfo, waitingInfo := e.genesisNodesConfig.InitialNodesInfo()
	eligible, err := nodesCoordinator.NodesInfoToValidators(eligibleInfo)
	require.NoError(t, err)
	waiting, err := nodesCoordinator.NodesInfoToValidators(waitingInfo)
	require.NoError(t, err)
	selectionCache, err := cache.NewLRUCache(16)
	require.NoError(t, err)
	coordinator, err := nodesCoordinator.NewIndexHashedNodesCoordinator(nodesCoordinator.ArgNodesCoordinator{
		ChainParametersHandler: e.coreComponentsHolder.ChainParametersHandler(),
		Marshalizer:            e.coreComponentsHolder.InternalMarshalizer(), Hasher: e.coreComponentsHolder.Hasher(),
		Shuffler: e.nodeShuffler, EpochStartNotifier: &disabled.EpochStartNotifier{}, BootStorer: bootUnit,
		NbShards: 1, EligibleNodes: eligible, WaitingNodes: waiting, SelfPublicKey: selfKey, ConsensusGroupCache: selectionCache,
		ShuffledOutHandler: disabled.NewShuffledOutHandler(), ChanStopNode: e.coreComponentsHolder.ChanStopNodeProcess(),
		NodeTypeProvider: e.coreComponentsHolder.NodeTypeProvider(), EnableEpochsHandler: e.coreComponentsHolder.EnableEpochsHandler(),
		ValidatorInfoCacher: e.dataPool.CurrentEpochValidatorInfo(), GenesisNodesSetupHandler: e.genesisNodesConfig,
		NodesCoordinatorRegistryFactory: e.nodesCoordinatorRegistryFactory,
	})
	require.NoError(t, err)
	rated, err := nodesCoordinator.NewIndexHashedNodesCoordinatorWithRater(coordinator, e.rater)
	require.NoError(t, err)
	return rated
}

// Use the same storage and sync entry points as consensus startup. The
// processor is the observation boundary: this test supplies no transactions
// and makes no claim about execution beyond that boundary.
func x11ResumeShard(
	t *testing.T,
	e *epochStartBootstrap,
	store dataRetriever.StorageService,
	boot process.BootStorer,
	coordinator x11Coordinator,
	anchor data.ShardHeaderHandler,
	missingSet, configured, firstProofAlreadySupplied bool,
) error {
	t.Helper()
	appStatus := e.statusHandler
	chain, err := blockchain.NewBlockChain(appStatus)
	require.NoError(t, err)
	require.NoError(t, chain.SetGenesisHeader(&block.HeaderV2{Header: &block.Header{}}))
	restoreCalls := 0
	forkDetector := &processMock.ForkDetectorMock{
		ProbableHighestNonceCalled: func() uint64 { return anchor.GetNonce() + 1 },
		CheckForkCalled:            func() *process.ForkInfo { return process.NewForkInfo() },
		RestoreToGenesisCalled:     func() { restoreCalls++ },
	}
	blockTracker := processMock.NewBlockTrackerMock(e.shardCoordinator, map[uint32]data.HeaderHandler{0: chain.GetGenesisHeader(), core.MetachainShardId: &block.MetaBlock{}})
	received := 0
	marshalizer, hasher := e.coreComponentsHolder.InternalMarshalizer(), e.coreComponentsHolder.Hasher()
	anchorHash, err := core.CalculateHash(marshalizer, hasher, anchor)
	require.NoError(t, err)
	var first data.ShardHeaderHandler = &block.HeaderV2{Header: &block.Header{Epoch: 8, Nonce: anchor.GetNonce() + 1, Round: anchor.GetRound() + 1, PrevHash: anchorHash}}
	if anchor.IsHeaderV3() {
		first = &block.HeaderV3{
			Epoch: anchor.GetEpoch(), Nonce: anchor.GetNonce() + 1, Round: anchor.GetRound() + 1, PrevHash: anchorHash,
			LastExecutionResult: anchor.(*block.HeaderV3).LastExecutionResult,
		}
	}
	firstHash, err := core.CalculateHash(marshalizer, hasher, first)
	require.NoError(t, err)
	if anchor.IsHeaderV3() {
		if firstProofAlreadySupplied {
			require.True(t, e.dataPool.Proofs().HasProof(first.GetShardID(), firstHash))
		} else {
			require.True(t, e.dataPool.Proofs().AddProof(x16RecoveryProof(first, firstHash)))
		}
	}
	processor := &testscommon.BlockProcessorStub{
		ProcessBlockCalled: func(header data.HeaderHandler, body data.BodyHandler, _ func() time.Duration) error {
			require.Equal(t, first, header)
			require.NotNil(t, body)
			received++
			return nil
		},
	}
	epochTrigger := &x11SyncTrigger{EpochStartTriggerStub: &processMock.EpochStartTriggerStub{}}
	miniBlocks := &processMock.MiniBlocksProviderStub{}
	scheduled := &testscommon.ScheduledTxsExecutionStub{}
	var replayed []data.HeaderHandler
	executionManager := &processMocks.ExecutionManagerMock{
		AddPairForExecutionCalled: func(pair executionCache.HeaderBodyPair) error {
			replayed = append(replayed, pair.Header)
			return nil
		},
	}
	stored, err := storageBootstrap.NewShardStorageBootstrapper(storageBootstrap.ArgsShardStorageBootstrapper{
		ArgsBaseStorageBootstrapper: storageBootstrap.ArgsBaseStorageBootstrapper{
			BootStorer: boot, ForkDetector: forkDetector, BlockProcessor: processor, ChainHandler: chain,
			Marshalizer: marshalizer, Store: store, Uint64Converter: e.coreComponentsHolder.Uint64ByteSliceConverter(),
			BootstrapRoundIndex: anchor.GetRound(), ShardCoordinator: e.shardCoordinator, NodesCoordinator: coordinator,
			EpochStartTrigger: epochTrigger, BlockTracker: blockTracker, ScheduledTxsExecutionHandler: scheduled,
			MiniblocksProvider: miniBlocks, EpochNotifier: e.coreComponentsHolder.EpochNotifier(),
			ProcessedMiniBlocksTracker: &testscommon.ProcessedMiniBlocksTrackerStub{}, AppStatusHandler: appStatus,
			EnableEpochsHandler: e.enableEpochsHandler, ProofsPool: e.dataPool.Proofs(), ExecutionManager: executionManager,
		},
	})
	require.NoError(t, err)
	pools := dataRetrieverMock.NewPoolsHolderStub()
	headers := &processMock.HeadersCacherStub{
		GetHeaderByNonceAndShardIdCalled: func(nonce uint64, shard uint32) ([]data.HeaderHandler, [][]byte, error) {
			if nonce == first.GetNonce() && shard == first.GetShardID() {
				return []data.HeaderHandler{first}, [][]byte{firstHash}, nil
			}
			return nil, nil, process.ErrMissingHeader
		},
	}
	if anchor.IsHeaderV3() {
		headers.GetHeaderByHashCalled = func(hash []byte) (data.HeaderHandler, error) {
			if string(hash) == string(firstHash) {
				return first, nil
			}
			return nil, process.ErrMissingHeader
		}
	}
	pools.HeadersCalled = func() dataRetriever.HeadersPool { return headers }
	pools.MiniBlocksCalled = e.dataPool.MiniBlocks
	pools.ProofsCalled = e.dataPool.Proofs
	syncer, err := processSync.NewShardBootstrap(processSync.ArgShardBootstrapper{
		ArgBaseBootstrapper: processSync.ArgBaseBootstrapper{
			PoolsHolder: pools, Store: store, ChainHandler: chain, RoundHandler: &processMock.RoundHandlerMock{RoundIndex: int64(first.GetRound()), RoundTimeDuration: time.Second},
			BlockProcessor: processor, ExecutionManager: executionManager, Hasher: hasher, Marshalizer: marshalizer,
			ForkDetector: forkDetector, RequestHandler: e.requestHandler, ShardCoordinator: e.shardCoordinator,
			Accounts: &stateMock.AccountsStub{}, BlackListHandler: &testscommon.TimeCacheStub{},
			NetworkWatcher: &processMock.NetworkConnectionWatcherStub{IsConnectedToTheNetworkCalled: func() bool { return true }},
			BootStorer:     boot, StorageBootstrapper: stored, EpochHandler: epochTrigger, EpochStartTrigger: epochTrigger,
			MiniblocksProvider: miniBlocks, Uint64Converter: e.coreComponentsHolder.Uint64ByteSliceConverter(),
			AppStatusHandler: appStatus, OutportHandler: &outport.OutportStub{},
			AccountsDBSyncer: &processMock.AccountsDBSyncerStub{}, CurrentEpochProvider: &testscommon.CurrentEpochProviderStub{},
			HistoryRepo: &dblookupext.HistoryRepositoryStub{}, ScheduledTxsExecutionHandler: scheduled,
			ProcessWaitTime: time.Second, ProcessWaitTimeSupernova: time.Second, EnableEpochsHandler: e.enableEpochsHandler,
			EnableRoundsHandler: &testscommon.EnableRoundsHandlerStub{}, ProcessConfigsHandler: testscommon.GetDefaultProcessConfigsHandler(),
		},
		MetaFinalityView: &testscommon.MetaFinalityViewStub{}, BlockTracker: blockTracker,
	})
	require.NoError(t, err)
	defer func() { require.NoError(t, syncer.Close()) }()
	if missingSet {
		round := boot.GetHighestRound()
		err = syncer.StartSyncingBlocks()
		require.ErrorIs(t, err, nodesCoordinator.ErrDRWAEpochReadiness)
		require.Equal(t, round, boot.GetHighestRound(), "refusal cannot publish a fallback round")
		// applyBootInfos rolls back the fork tracker on the rejected load.
		// A genesis fallback would also clear the chain head and saved round.
		require.Equal(t, 1, restoreCalls)
		require.Equal(t, anchor, chain.GetCurrentBlockHeader())
		require.False(t, epochTrigger.completed)
		require.Zero(t, received)
		require.Empty(t, replayed)
		return err
	}
	require.NoError(t, stored.LoadFromStorage())
	require.Equal(t, anchor.GetNonce(), chain.GetCurrentBlockHeader().GetNonce())
	require.NoError(t, syncer.SyncBlock(context.Background()))
	if anchor.IsHeaderV3() {
		require.Zero(t, received)
		require.Len(t, replayed, 4)
		executed, err := common.GetLastBaseExecutionResultHandler(anchor)
		require.NoError(t, err)
		require.Equal(t, anchor.GetEpoch()-1, executed.GetHeaderEpoch())
		require.Equal(t, executed.GetHeaderNonce()+1, replayed[0].GetNonce())
		require.Less(t, replayed[0].GetEpoch(), anchor.GetEpoch())
		require.Equal(t, anchor.GetEpoch()-1, replayed[0].GetEpoch())
		require.False(t, replayed[0].IsStartOfEpochBlock())
		require.Equal(t, anchor.GetEpoch(), replayed[1].GetEpoch())
		require.True(t, replayed[1].IsStartOfEpochBlock())
		require.Equal(t, anchor, replayed[2])
		require.Equal(t, first, replayed[3])
		if configured {
			proofEpochs := []uint32{anchor.GetEpoch() - 1, anchor.GetEpoch() - 1, anchor.GetEpoch(), anchor.GetEpoch()}
			for i, header := range replayed {
				// A DRWA execution can require authenticated proofs from either
				// the executing epoch or its predecessor, across all shards.
				for _, epoch := range []uint32{header.GetEpoch(), header.GetEpoch() - 1} {
					sets, err := coordinator.GetAllEligibleValidatorsPublicKeys(epoch)
					require.NoError(t, err, "V3 replay nonce %d in epoch %d requires epoch %d", header.GetNonce(), header.GetEpoch(), epoch)
					require.NotEmpty(t, sets[0])
					require.NotEmpty(t, sets[core.MetachainShardId])
				}
				hash, err := core.CalculateHash(marshalizer, hasher, header)
				require.NoError(t, err)
				proof, err := e.dataPool.Proofs().GetProof(header.GetShardID(), hash)
				require.NoError(t, err)
				require.NoError(t, common.VerifyProofAgainstHeader(proof, header))
				epoch := common.GetEpochForConsensus(proof)
				require.Equal(t, proofEpochs[i], epoch)
				_, group, err := coordinator.GetConsensusValidatorsPublicKeys([]byte("replay proof"), proof.GetHeaderRound(), header.GetShardID(), epoch)
				require.NoError(t, err)
				require.NotEmpty(t, group)
			}
		}
		t.Logf("V3 notarized epoch %d nonce %d; last result epoch %d nonce %d; first native execution queue entry epoch %d nonce %d",
			anchor.GetEpoch(), anchor.GetNonce(), executed.GetHeaderEpoch(), executed.GetHeaderNonce(), replayed[0].GetEpoch(), replayed[0].GetNonce())
		return nil
	}
	require.Equal(t, 1, received)
	t.Logf("native sync reached ProcessBlock at epoch=%d nonce=%d", first.GetEpoch(), first.GetNonce())
	return nil
}

type x11SyncTrigger struct {
	*processMock.EpochStartTriggerStub
	completed bool
}

func (trigger *x11SyncTrigger) OnBootstrapCompleted() {
	trigger.completed = true
}

// The carried result predates the last block of the epoch before the
// notarized head, so native catch-up must enqueue blocks in both epochs.
func x16V3ShardReplayFixture(
	hash func(interface{}) []byte,
	headers map[string]data.HeaderHandler,
	finishedMetaHash, pendingMetaHash []byte,
	anchorEpoch uint32,
) *block.HeaderV3 {
	previousEpoch := anchorEpoch - 1
	parent := &block.HeaderV3{Epoch: previousEpoch, Nonce: 79, Round: 79}
	parentHash := hash(parent)
	executed := &block.HeaderV3{
		Epoch: previousEpoch, Nonce: 80, Round: 80, PrevHash: parentHash, MetaBlockHashes: [][]byte{finishedMetaHash},
		LastExecutionResult: &block.ExecutionResultInfo{ExecutionResult: &block.BaseExecutionResult{
			HeaderEpoch: parent.GetEpoch(), HeaderNonce: parent.GetNonce(), HeaderRound: parent.GetRound(),
			HeaderHash: parentHash, RootHash: common.EmptyTrieHash,
		}},
	}
	executedHash := hash(executed)
	result := &block.BaseExecutionResult{
		HeaderEpoch: previousEpoch, HeaderNonce: 80, HeaderRound: 80, HeaderHash: executedHash, RootHash: common.EmptyTrieHash,
	}
	lastPreviousEpoch := &block.HeaderV3{
		Epoch: previousEpoch, Nonce: 81, Round: 81, PrevHash: executedHash,
		LastExecutionResult: &block.ExecutionResultInfo{ExecutionResult: result},
		ExecutionResults:    []*block.ExecutionResult{{BaseExecutionResult: result}},
	}
	lastPreviousEpochHash := hash(lastPreviousEpoch)
	replay := &block.HeaderV3{
		Epoch: anchorEpoch, Nonce: 82, Round: 82, PrevHash: lastPreviousEpochHash, EpochStartMetaHash: finishedMetaHash,
		LastExecutionResult: &block.ExecutionResultInfo{ExecutionResult: result},
	}
	replayHash := hash(replay)
	headers[string(executedHash)] = executed
	headers[string(lastPreviousEpochHash)] = lastPreviousEpoch
	headers[string(replayHash)] = replay
	return &block.HeaderV3{
		Epoch: anchorEpoch, Nonce: 83, Round: 83, PrevHash: replayHash, MetaBlockHashes: [][]byte{pendingMetaHash},
		LastExecutionResult: &block.ExecutionResultInfo{ExecutionResult: result},
	}
}

func x16RecoveryProof(header data.HeaderHandler, hash []byte) *block.HeaderProof {
	return &block.HeaderProof{
		HeaderHash: hash, HeaderShardId: header.GetShardID(), HeaderEpoch: header.GetEpoch(),
		HeaderNonce: header.GetNonce(), HeaderRound: header.GetRound(), IsStartOfEpoch: header.IsStartOfEpochBlock(),
	}
}
