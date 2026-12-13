//go:build linux

package processing

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/config"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/hashingMocks"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestX50DRWAChangedEntryClassifiesDisappearanceAsTorn(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		torn bool
	}{{"disappeared", unix.ENOENT, true}, {"symlink", unix.ELOOP, true}, {"not-directory", unix.ENOTDIR, true}, {"io", unix.EIO, false}} {
		t.Run(tc.name, func(t *testing.T) {
			got := drwaChangedEntry(tc.err)
			require.Equal(t, tc.torn, errors.Is(got, errDRWAProvenanceTorn))
			require.ErrorIs(t, got, tc.err)
		})
	}
}

func TestX50PersistedDRWAGenesisPublishesMemoryStateWithoutRewritingStorage(t *testing.T) {
	f := r17SelectionFactory(0)
	header := &block.Header{ShardID: 0, Nonce: 7}
	var publishedHeader data.HeaderHandler
	var publishedHash []byte
	f.data = &factoryMock.DataComponentsMock{Blkc: &testscommon.ChainHandlerStub{
		SetGenesisHeaderCalled:     func(got data.HeaderHandler) error { publishedHeader = got; return nil },
		SetGenesisHeaderHashCalled: func(got []byte) { publishedHash = append([]byte(nil), got...) },
	}}
	f.coreData = &factoryMock.CoreComponentsMock{IntMarsh: &marshal.GogoProtoMarshalizer{}, Hash: &hashingMocks.HasherMock{}}
	f.drwaInitialProgrammeStartup = &config.DRWAInitialProgrammeStartup{Persisted: true}

	require.NoError(t, f.prepareGenesisBlock(map[uint32]data.HeaderHandler{0: header}))
	require.Same(t, header, publishedHeader)
	require.NotNil(t, publishedHash)
}
