package sync

import (
	"errors"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"math/big"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	pools "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/stretchr/testify/require"
)

func TestR38StandardTokenProposedTransactionCacheRestore(t *testing.T) {
	localErr := errors.New("local transaction store unavailable")
	for _, stage := range []string{"open", "read", "decode", "success"} {
		t.Run(stage, func(t *testing.T) {
			m := &mock.MarshalizerMock{}
			tx := &transaction.Transaction{Nonce: 4, Value: big.NewInt(22), SndAddr: []byte("sender"), RcvAddr: []byte("receiver")}
			raw, err := m.Marshal(tx)
			require.NoError(t, err)
			m.Fail = stage == "decode"
			body := &block.Body{MiniBlocks: []*block.MiniBlock{{Type: block.TxBlock, SenderShardID: 0, ReceiverShardID: 1, TxHashes: [][]byte{[]byte("cached"), []byte("stored")}}}}
			var reads, adds int
			boot := &baseBootstrap{
				marshalizer: m,
				dataPool: &pools.PoolsHolderStub{
					TransactionsCalled: func() dataRetriever.ShardedDataCacherNotifier {
						return &testscommon.ShardedDataStub{
							SearchFirstDataCalled: func(key []byte) (interface{}, bool) { return tx, string(key) == "cached" },
							AddDataCalled: func(key []byte, value interface{}, size int, cacheID string) {
								adds++
								require.Equal(t, []byte("stored"), key)
								require.Equal(t, tx, value)
								require.Equal(t, tx.Size(), size)
								require.Equal(t, process.ShardCacherIdentifier(0, 1), cacheID)
							},
						}
					},
				},
				store: &storageMock.ChainStorerStub{GetStorerCalled: func(unit dataRetriever.UnitType) (storage.Storer, error) {
					require.Equal(t, dataRetriever.TransactionUnit, unit)
					if stage == "open" {
						return nil, localErr
					}
					return &storageMock.StorerStub{GetCalled: func(key []byte) ([]byte, error) {
						reads++
						require.Equal(t, []byte("stored"), key)
						if stage == "read" {
							return nil, localErr
						}
						return raw, nil
					}}, nil
				}},
			}
			err = boot.saveProposedTxsToPool(&block.HeaderV3{}, body)
			switch stage {
			case "open":
				require.ErrorIs(t, err, localErr)
				require.Zero(t, reads)
				require.Zero(t, adds)
			case "read":
				require.ErrorIs(t, err, localErr)
				require.Equal(t, 1, reads)
				require.Zero(t, adds)
			case "decode":
				require.Error(t, err)
				require.Equal(t, 1, reads)
				require.Zero(t, adds)
			default:
				require.NoError(t, err)
				require.Equal(t, 1, reads)
				require.Equal(t, 1, adds)
			}
		})
	}
}

type r38CheckpointReader struct {
	mock.StorageBootstrapperMock
	statusErr, errorReadingRoots error
}

func (r *r38CheckpointReader) RecoveryCheckpointRequired() (bool, error) { return true, r.statusErr }
func (r *r38CheckpointReader) RecoveryCheckpointState() ([]byte, []byte, uint32, error) {
	return nil, nil, 0, r.errorReadingRoots
}

func TestR38StandardTokenRecoveryCheckpointStorageErrors(t *testing.T) {
	localErr := errors.New("read checkpoint metadata failed")
	for _, stage := range []string{"status", "roots"} {
		t.Run(stage, func(t *testing.T) {
			reads := 0
			reader := &r38CheckpointReader{StorageBootstrapperMock: mock.StorageBootstrapperMock{LoadFromStorageCalled: func() error { reads++; return nil }}}
			if stage == "status" {
				reader.statusErr = localErr
			} else {
				reader.errorReadingRoots = localErr
			}
			var route []bool
			boot := &baseBootstrap{storageBootstrapper: reader, requestHandler: &testscommon.RequestHandlerStub{SetRecoveryTrieRequestsCalled: func(enabled bool) { route = append(route, enabled) }}}
			require.ErrorIs(t, boot.loadRecoveryCheckpointFromStorage(nil), localErr)
			require.Empty(t, route)
			require.Zero(t, reads)
		})
	}
}

func TestR38StandardTokenMetaMissingLocalBody(t *testing.T) {
	hash := []byte("miniblock")
	meta := &block.MetaBlock{MiniBlockHeaders: []block.MiniBlockHeader{{Hash: hash}}}
	boot := &MetaBootstrap{baseBootstrap: &baseBootstrap{miniBlocksProvider: &mock.MiniBlocksProviderStub{
		GetMiniBlocksCalled: func(hashes [][]byte) ([]*block.MiniblockAndHash, [][]byte) {
			require.Equal(t, [][]byte{hash}, hashes)
			return nil, hashes
		},
	}}}
	body, err := boot.getBlockBody(meta)
	require.ErrorIs(t, err, process.ErrMissingBody)
	require.Nil(t, body)
}

func TestR38StandardTokenLegacySyncLocalProcessingLifecycle(t *testing.T) {
	localErr := errors.New("local processing interrupted")
	for _, stage := range []string{"prepare", "process", "scheduled", "commit", "success"} {
		t.Run(stage, func(t *testing.T) {
			current := &block.Header{Nonce: 2, RootHash: []byte("current state")}
			next := &block.Header{Nonce: 3, Round: 4}
			body := &block.Body{}
			var order []string
			step := func(name string) error {
				order = append(order, name)
				if name == stage {
					return localErr
				}
				return nil
			}
			boot := &baseBootstrap{
				chainHandler: &testscommon.ChainHandlerStub{
					GetCurrentBlockHeaderCalled:   func() data.HeaderHandler { return current },
					GetCurrentBlockRootHashCalled: func() []byte { return current.RootHash },
				},
				poolsHolder: &pools.PoolsHolderStub{TransactionsCalled: func() dataRetriever.ShardedDataCacherNotifier {
					return &testscommon.ShardedDataStub{
						OnExecutedBlockCalled: func(h data.HeaderHandler, root []byte) error {
							require.Same(t, current, h)
							require.Equal(t, current.RootHash, root)
							return step("prepare")
						},
						ResetTrackerCalled: func() { order = append(order, "reset tracker") },
					}
				}},
				enableRoundsHandler: &testscommon.EnableRoundsHandlerStub{},
				enableEpochsHandler: &enableEpochsHandlerMock.EnableEpochsHandlerStub{},
				forkDetector:        &processMocks.ForkDetectorStub{},
				processWaitTime:     time.Second,
				blockProcessor: &testscommon.BlockProcessorStub{
					ProcessBlockCalled: func(h data.HeaderHandler, b data.BodyHandler, _ func() time.Duration) error {
						require.Same(t, next, h)
						require.Same(t, body, b)
						return step("process")
					},
					ProcessScheduledBlockCalled: func(h data.HeaderHandler, b data.BodyHandler, _ func() time.Duration) error {
						require.Same(t, next, h)
						require.Same(t, body, b)
						return step("scheduled")
					},
					CommitBlockCalled: func(h data.HeaderHandler, b data.BodyHandler) error {
						require.Same(t, next, h)
						require.Same(t, body, b)
						return step("commit")
					},
				},
			}
			err := boot.syncBlockLegacy(body, next)
			steps := []string{"prepare", "process", "scheduled", "commit"}
			if stage == "success" {
				require.NoError(t, err)
				require.Equal(t, steps, order)
				return
			}
			require.ErrorIs(t, err, localErr)
			if stage == "prepare" {
				require.Equal(t, []string{"prepare", "reset tracker"}, order)
				require.False(t, boot.preparedForSync)
				return
			}
			for i, step := range steps {
				if step == stage {
					require.Equal(t, steps[:i+1], order)
					break
				}
			}
		})
	}
}
