package sync

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/testscommon"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/stretchr/testify/require"
)

func TestR38StandardTokenMetaStartupReportsLocalRecoveryReadError(t *testing.T) {
	localErr := errors.New("failed to read checkpoint metadata")
	boot := &MetaBootstrap{baseBootstrap: &baseBootstrap{
		recoveryCheckpoint:  &common.RecoveryCheckpoint{},
		storageBootstrapper: &r38CheckpointReader{statusErr: localErr},
	}}
	require.ErrorIs(t, boot.StartSyncingBlocks(), localErr)
	require.Nil(t, boot.cancelFunc)
	require.Nil(t, boot.watchdogCtx)
}

func TestR38StandardTokenMetaLocalPreviousHeaderReadback(t *testing.T) {
	localErr := errors.New("previous header unavailable")
	m := &mock.MarshalizerMock{}
	current := &block.MetaBlock{Nonce: 5, PrevHash: []byte("previous header")}
	previous := &block.MetaBlock{Nonce: 4, Round: 6}
	raw, err := m.Marshal(previous)
	require.NoError(t, err)
	diskErr := localErr
	store := &storageMock.StorerStub{GetCalled: func(key []byte) ([]byte, error) {
		require.Equal(t, current.PrevHash, key)
		return raw, diskErr
	}}
	boot := &MetaBootstrap{baseBootstrap: &baseBootstrap{marshalizer: m, chainHandler: &testscommon.ChainHandlerStub{GetCurrentBlockHeaderCalled: func() data.HeaderHandler { return current }}}}
	got, err := boot.getPrevHeader(current, store)
	require.ErrorIs(t, err, localErr)
	require.Nil(t, got)
	diskErr = nil
	got, err = boot.getPrevHeader(current, store)
	require.NoError(t, err)
	require.Equal(t, previous, got)
	got, err = boot.getCurrHeader()
	require.NoError(t, err)
	require.Same(t, current, got)
}

func TestR38StandardTokenMetaSyncerDependencyType(t *testing.T) {
	// A bootstrapper wired with a different shard header must report a type error.
	boot := &MetaBootstrap{baseBootstrap: &baseBootstrap{chainHandler: &testscommon.ChainHandlerStub{
		GetCurrentBlockHeaderCalled: func() data.HeaderHandler { return &block.Header{Nonce: 5} },
	}}}
	hdr, err := boot.getCurrHeader()
	require.ErrorIs(t, err, process.ErrWrongTypeAssertion)
	require.Nil(t, hdr)
}
