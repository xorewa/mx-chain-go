package esdtSupply

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	storageStubs "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/stretchr/testify/require"
)

func TestQualSP218OrdinaryReportingIO(t *testing.T) {
	t.Parallel()
	unavailable := errors.New("fixture storage unavailable")

	t.Run("processed block read", func(t *testing.T) {
		proc := newNonceProcessor(&marshallerMock.MarshalizerStub{}, &storageStubs.StorerStub{
			GetCalled: func(key []byte) ([]byte, error) {
				require.Equal(t, []byte(processedBlockKey), key)
				return nil, unavailable
			},
		})
		ok, err := proc.shouldProcessLog(1, false)
		require.False(t, ok)
		require.ErrorIs(t, err, unavailable)
	})

	t.Run("processed block decoder", func(t *testing.T) {
		proc := newNonceProcessor(&marshallerMock.MarshalizerStub{
			UnmarshalCalled: func(obj interface{}, data []byte) error {
				require.IsType(t, &ProcessedBlockNonce{}, obj)
				require.Equal(t, []byte("stored fixture"), data)
				return unavailable
			},
		}, &storageStubs.StorerStub{
			GetCalled: func([]byte) ([]byte, error) { return []byte("stored fixture"), nil },
		})
		value, err := proc.getLatestProcessedBlockNonceFromStorage()
		require.Zero(t, value)
		require.ErrorIs(t, err, unavailable)
	})

	t.Run("processed block encoder", func(t *testing.T) {
		proc := newNonceProcessor(&marshallerMock.MarshalizerStub{
			MarshalCalled: func(obj interface{}) ([]byte, error) {
				require.Equal(t, uint64(9), obj.(*ProcessedBlockNonce).Nonce)
				return nil, unavailable
			},
		}, &storageStubs.StorerStub{
			PutCalled: func(_, _ []byte) error { t.Fatal("encoder failed before store"); return nil },
		})
		require.ErrorIs(t, proc.saveNonceInStorage(9), unavailable)
	})

	t.Run("log report reader", func(t *testing.T) {
		getter := newLogsGetter(&marshallerMock.MarshalizerStub{
			UnmarshalCalled: func(_ interface{}, data []byte) error {
				require.Equal(t, []byte("stored fixture"), data)
				return unavailable
			},
		}, &storageStubs.StorerStub{
			GetCalled: func([]byte) ([]byte, error) { return []byte("stored fixture"), nil },
		})
		result, err := getter.getLogsBasedOnBody(&block.Body{MiniBlocks: []*block.MiniBlock{{
			Type: block.TxBlock, TxHashes: [][]byte{[]byte("report-identifier")},
		}}})
		require.Nil(t, result)
		require.ErrorIs(t, err, unavailable)
	})

	t.Run("supply report read", func(t *testing.T) {
		proc := newLogsProcessor(&marshallerMock.MarshalizerStub{}, &storageStubs.StorerStub{
			GetCalled: func([]byte) ([]byte, error) { return nil, unavailable },
		})
		value, err := proc.getESDTSupply([]byte("ORDINARY-000001"))
		require.Nil(t, value)
		require.ErrorIs(t, err, unavailable)
	})

	t.Run("supply report decoder", func(t *testing.T) {
		proc := newLogsProcessor(&marshallerMock.MarshalizerStub{
			UnmarshalCalled: func(obj interface{}, _ []byte) error {
				require.IsType(t, &SupplyESDT{}, obj)
				return unavailable
			},
		}, &storageStubs.StorerStub{
			GetCalled: func([]byte) ([]byte, error) { return []byte("stored fixture"), nil },
		})
		value, err := proc.getESDTSupply([]byte("ORDINARY-000001"))
		require.Nil(t, value)
		require.ErrorIs(t, err, unavailable)
	})

	t.Run("supply report encoder", func(t *testing.T) {
		proc := newLogsProcessor(&marshallerMock.MarshalizerStub{
			MarshalCalled: func(obj interface{}) ([]byte, error) {
				require.Equal(t, newSupplyESDTZero(), obj)
				return nil, unavailable
			},
		}, &storageStubs.StorerStub{
			PutCalled: func(_, _ []byte) error { t.Fatal("encoder failed before store"); return nil },
		})
		require.ErrorIs(t, proc.saveSupplies(map[string]*SupplyESDT{"ORDINARY-000001": newSupplyESDTZero()}), unavailable)
	})

	t.Run("supply report writer", func(t *testing.T) {
		proc := newLogsProcessor(&marshallerMock.MarshalizerStub{
			MarshalCalled: func(interface{}) ([]byte, error) { return []byte("ordinary report"), nil },
		}, &storageStubs.StorerStub{
			PutCalled: func(key, value []byte) error {
				require.Equal(t, []byte("ORDINARY-000001"), key)
				require.Equal(t, []byte("ordinary report"), value)
				return unavailable
			},
		})
		require.ErrorIs(t, proc.saveSupplies(map[string]*SupplyESDT{"ORDINARY-000001": newSupplyESDTZero()}), unavailable)
	})

	t.Run("empty report reader failure", func(t *testing.T) {
		proc := newLogsProcessor(&marshallerMock.MarshalizerStub{}, &storageStubs.StorerStub{
			GetCalled: func(key []byte) ([]byte, error) {
				require.Equal(t, []byte(processedBlockKey), key)
				return nil, unavailable
			},
			PutCalled: func(_, _ []byte) error { t.Fatal("read failed before store"); return nil },
		})
		require.ErrorIs(t, proc.processLogs(1, nil, false), unavailable)
	})

	t.Run("empty report marker write", func(t *testing.T) {
		proc := newLogsProcessor(&marshallerMock.MarshalizerMock{}, &storageStubs.StorerStub{
			GetCalled: func([]byte) ([]byte, error) { return nil, storage.ErrKeyNotFound },
			PutCalled: func(key, _ []byte) error {
				require.Equal(t, []byte(processedBlockKey), key)
				return unavailable
			},
		})
		require.ErrorIs(t, proc.processLogs(1, nil, false), unavailable)
	})
}
