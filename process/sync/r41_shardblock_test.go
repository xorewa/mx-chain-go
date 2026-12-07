package sync

import (
	"errors"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/testscommon"
	statemock "github.com/multiversx/mx-chain-go/testscommon/state"
	storagemock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/stretchr/testify/require"
)

func TestR41ShardBootstrapUnavailableBodiesAndHeaders(t *testing.T) {
	t.Parallel()
	unavailable := errors.New("previous header store unavailable")
	chain := &testscommon.ChainHandlerStub{
		GetGenesisHeaderCalled:      func() data.HeaderHandler { return &block.Header{} },
		GetCurrentBlockHeaderCalled: func() data.HeaderHandler { return &block.MetaBlock{Nonce: 1} },
	}
	hash := []byte("miniblock")
	header := &block.Header{Nonce: 2, PrevHash: []byte("previous"), MiniBlockHeaders: []block.MiniBlockHeader{{Hash: hash}}}
	requests := 0
	b := &ShardBootstrap{baseBootstrap: &baseBootstrap{
		chainHandler: chain,
		marshalizer:  &mock.MarshalizerMock{},
		forkDetector: &mock.ForkDetectorMock{ProbableHighestNonceCalled: func() uint64 { return 2 }},
		miniBlocksProvider: &mock.MiniBlocksProviderStub{
			GetMiniBlocksCalled: func(hashes [][]byte) ([]*block.MiniblockAndHash, [][]byte) {
				require.Equal(t, [][]byte{hash}, hashes)
				return nil, hashes
			},
			GetMiniBlocksFromPoolCalled: func(hashes [][]byte) ([]*block.MiniblockAndHash, [][]byte) {
				require.Equal(t, [][]byte{hash}, hashes)
				return nil, hashes
			},
		},
		shardCoordinator: mock.NewOneShardCoordinatorMock(),
		roundHandler:     &mock.RoundHandlerMock{RoundTimeDuration: time.Second},
		chRcvMiniBlocks:  make(chan bool, 1),
	}}
	b.requestHandler = &testscommon.RequestHandlerStub{
		RequestMiniBlocksHandlerCalled: func(shard uint32, hashes [][]byte) {
			require.Zero(t, shard)
			require.Equal(t, [][]byte{hash}, hashes)
			requests++
			b.chRcvMiniBlocks <- true
		},
	}
	body, err := b.getBlockBody(&block.MetaBlock{})
	require.ErrorIs(t, err, process.ErrWrongTypeAssertion)
	require.Nil(t, body)
	body, err = b.getBlockBody(header)
	require.ErrorIs(t, err, process.ErrMissingBody)
	require.Nil(t, body)
	body, err = b.getBlockBodyRequestingIfMissing(&block.MetaBlock{})
	require.ErrorIs(t, err, process.ErrWrongTypeAssertion)
	require.Nil(t, body)
	require.Zero(t, requests)
	b.requestMiniBlocksFromHeaderWithNonceIfMissing(&block.MetaBlock{Nonce: 2})
	require.Zero(t, requests, "a meta header never generates a shard miniblock request")
	body, err = b.getBlockBodyRequestingIfMissing(header)
	require.ErrorIs(t, err, process.ErrMissingBody)
	require.Nil(t, body)
	require.Equal(t, 1, requests)

	got, err := b.getCurrHeader()
	require.Nil(t, got)
	require.ErrorIs(t, err, process.ErrWrongTypeAssertion)
	got, err = b.getPrevHeader(header, &storagemock.StorerStub{GetCalled: func(key []byte) ([]byte, error) {
		require.Equal(t, header.PrevHash, key)
		return nil, unavailable
	}})
	require.Nil(t, got)
	require.ErrorIs(t, err, unavailable)
	got, err = b.getPrevHeader(header, &storagemock.StorerStub{GetCalled: func(key []byte) ([]byte, error) {
		require.Equal(t, header.PrevHash, key)
		return []byte("invalid serialized data"), nil
	}})
	require.Error(t, err)
	require.Nil(t, got)
}

func TestR41ShardBootstrapStartRefusesUnavailableState(t *testing.T) {
	t.Parallel()
	t.Run("recovery state source unavailable", func(t *testing.T) {
		b := &ShardBootstrap{baseBootstrap: &baseBootstrap{
			recoveryCheckpoint:  &common.RecoveryCheckpoint{Round: 100},
			storageBootstrapper: &mock.StorageBootstrapperMock{},
		}}
		require.EqualError(t, b.StartSyncingBlocks(), "recovery bootstrapper does not expose checkpoint state")
		require.Nil(t, b.cancelFunc)
	})
	t.Run("token supplies iteration unavailable", func(t *testing.T) {
		unavailable := errors.New("account trie root unavailable")
		b := &ShardBootstrap{baseBootstrap: &baseBootstrap{
			storageBootstrapper:      &mock.StorageBootstrapperMock{},
			marshalizer:              &mock.MarshalizerMock{},
			store:                    &storagemock.ChainStorerStub{},
			accounts:                 &statemock.AccountsStub{RootHashCalled: func() ([]byte, error) { return nil, unavailable }},
			repopulateTokensSupplies: true,
		}}
		err := b.StartSyncingBlocks()
		require.ErrorIs(t, err, unavailable)
		require.ErrorContains(t, err, "while handling accounts trie iteration")
		require.NotNil(t, b.cancelFunc)
		b.cancelFunc()
	})
}
