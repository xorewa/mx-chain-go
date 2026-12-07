package sync_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/consensus/round"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/sync"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	storagemock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/stretchr/testify/require"
)

func TestR41ShardBootstrapMissingMiniBlockStore(t *testing.T) {
	t.Parallel()
	unavailable := errors.New("miniblock storage unavailable")
	args := CreateShardBootstrapMockArguments()
	args.Store = &storagemock.ChainStorerStub{
		GetStorerCalled: func(unit dataRetriever.UnitType) (storage.Storer, error) {
			if unit == dataRetriever.MiniBlockUnit {
				return nil, unavailable
			}
			return &storagemock.StorerStub{}, nil
		},
	}
	boot, err := sync.NewShardBootstrap(args)
	require.ErrorIs(t, err, unavailable)
	require.Nil(t, boot)
}

func TestR41ShardBootstrapPropagatesUnkeyedTrieError(t *testing.T) {
	t.Parallel()
	args := CreateShardBootstrapMockArguments()
	parent := &block.Header{Nonce: 1, PubKeysBitmap: []byte("X")}
	args.ChainHandler = &testscommon.ChainHandlerStub{
		GetCurrentBlockHeaderCalled: func() data.HeaderHandler { return parent },
		GetGenesisHeaderCalled:      func() data.HeaderHandler { return &block.Header{} },
	}
	// An older component reports the ordinary storage failure without a
	// typed trie key. No request can identify a trie to fetch.
	unavailable := errors.New(core.GetNodeFromDBErrorString)
	processor := createBlockProcessor(args.ChainHandler)
	processor.ProcessBlockCalled = func(data.HeaderHandler, data.BodyHandler, func() time.Duration) error { return unavailable }
	args.BlockProcessor = processor
	args.PoolsHolder = setupPools(headerAndHash{header: &block.Header{Nonce: 2, Round: 1, BlockBodyType: block.TxBlock}, hash: []byte("next")})
	args.ForkDetector = setupForkDetector(2)
	var err error
	args.RoundHandler, err = round.NewRound(createDefaultRoundArgs())
	require.NoError(t, err)
	syncs := 0
	args.AccountsDBSyncer = &mock.AccountsDBSyncerStub{
		SyncAccountsCalled: func([]byte, common.StorageMarker) error { syncs++; return nil },
	}
	boot, err := sync.NewShardBootstrap(args)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, boot.Close()) })
	require.ErrorIs(t, boot.SyncBlock(context.Background()), unavailable)
	require.Zero(t, syncs)
}
