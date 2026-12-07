package hooks

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/cache"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func TestQualR50StdHookEpochStartUnavailable(t *testing.T) {
	unavailable := errors.New("ordinary epoch history unavailable")
	for _, tc := range []struct {
		name     string
		last     func() (data.HeaderHandler, error)
		historic func(uint32) (data.HeaderHandler, error)
		want     error
	}{
		{"last-read-error", func() (data.HeaderHandler, error) { return nil, unavailable }, nil, unavailable},
		{"last-read-empty", func() (data.HeaderHandler, error) { return nil, nil }, nil, ErrNilLastCommitedEpochStartHdr},
		{"historical-read-error", func() (data.HeaderHandler, error) { return &block.Header{Epoch: 2}, nil }, func(uint32) (data.HeaderHandler, error) { return nil, unavailable }, unavailable},
		{"historical-read-empty", func() (data.HeaderHandler, error) { return &block.Header{Epoch: 2}, nil }, func(uint32) (data.HeaderHandler, error) { return nil, nil }, ErrNilLastCommitedEpochStartHdr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prior := &block.Header{Epoch: 1, Nonce: 7}
			h := &BlockChainHookImpl{currentHdr: prior, epochStartHdr: prior, epochStartTrigger: &testscommon.EpochStartTriggerStub{LastCommitedEpochStartHdrCalled: tc.last, GetEpochStartHdrFromStorageCalled: tc.historic}}
			require.ErrorIs(t, h.SetCurrentHeader(&block.Header{Epoch: 3, Nonce: 9}), tc.want)
			require.Equal(t, uint64(7), h.CurrentNonce())
			require.Equal(t, uint64(7), h.EpochStartBlockNonce())
			require.ErrorIs(t, h.SetEpochStartHeader(nil), ErrNilEpochStartHeader)
			require.ErrorIs(t, h.SetVMContainer(nil), process.ErrNilVMContainer)
		})
	}
}

func TestQualR50StdHookCompiledCachePersistence(t *testing.T) {
	unavailable := errors.New("cache disk unavailable")
	var cached []byte
	key := []byte("ordinary-contract")
	code := []byte("compiled-code-fixture")
	c := &cache.CacherStub{PutCalled: func(k []byte, v interface{}, size int) bool {
		require.Equal(t, key, k)
		require.Equal(t, len(code), size)
		cached = append([]byte(nil), v.([]byte)...)
		return false
	}, GetCalled: func(k []byte) (interface{}, bool) { require.Equal(t, key, k); return cached, cached != nil },
		RemoveCalled: func(k []byte) { require.Equal(t, key, k); cached = nil }, ClearCalled: func() { cached = nil }}
	writes, deletes, clears := 0, 0, 0
	h := &BlockChainHookImpl{compiledScPool: c, compiledScStorage: &storageMock.StorerStub{
		PutCalled: func(k, v []byte) error {
			writes++
			require.Equal(t, key, k)
			require.Equal(t, code, v)
			return unavailable
		},
		RemoveCalled:      func(k []byte) error { deletes++; require.Equal(t, key, k); return unavailable },
		GetCalled:         func(k []byte) ([]byte, error) { return nil, unavailable },
		DestroyUnitCalled: func() error { clears++; return unavailable },
	}, nilCompiledSCStore: true}
	h.SaveCompiledCode(key, code)
	ok, got := h.GetCompiledCode(key)
	require.True(t, ok)
	require.Equal(t, code, got)
	require.Equal(t, 1, writes)
	h.DeleteCompiledCode(key)
	ok, got = h.GetCompiledCode(key)
	require.False(t, ok)
	require.Nil(t, got)
	require.Equal(t, 1, deletes)
	h.ClearCompiledCodes()
	require.Equal(t, 1, clears)
	require.Nil(t, cached)
	require.NoError(t, h.Close())
}

func TestQualR50StdHookCodeMetadataReadback(t *testing.T) {
	h := &BlockChainHookImpl{enableEpochsHandler: &enableEpochsHandlerMock.EnableEpochsHandlerStub{IsFlagEnabledCalled: func(f core.EnableEpochFlag) bool { return f == common.PayableBySCFlag }}}
	metadata := vmcommon.CodeMetadata{Upgradeable: true, PayableBySC: true}
	wire := metadata.ToBytes()
	got, err := h.FilterCodeMetadataForUpgrade(wire)
	require.NoError(t, err)
	require.Equal(t, wire, got)
}
