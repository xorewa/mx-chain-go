package processing_test

import (
	"testing"

	"github.com/multiversx/mx-chain-go/dataRetriever"
	processComp "github.com/multiversx/mx-chain-go/factory/processing"
	testsMocks "github.com/multiversx/mx-chain-go/integrationTests/mock"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/stretchr/testify/require"
)

type f3MissingOrdinaryStore struct {
	dataRetriever.StorageService
	unit  dataRetriever.UnitType
	calls int
}

func (s *f3MissingOrdinaryStore) GetStorer(unit dataRetriever.UnitType) (storage.Storer, error) {
	if unit == s.unit {
		s.calls++
		return nil, nil
	}
	return s.StorageService.GetStorer(unit)
}

// Even when a storage service lookup reports success, an ordinary native
// processor cannot be returned without the requested event or scheduled-result
// store itself.
func TestQualF3StdOrdinaryRequiredStoresPresent(t *testing.T) {
	for _, tc := range []struct {
		name string
		unit dataRetriever.UnitType
		want error
	}{
		{"event logs", dataRetriever.TxLogsUnit, process.ErrNilStore},
		{"scheduled smart contract results", dataRetriever.ScheduledSCRsUnit, process.ErrNilStorage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := createMockProcessComponentsFactoryArgs()
			args.Config.LogsAndEvents.SaveInStorageEnabled = true
			data := args.Data.(*testsMocks.DataComponentsStub)
			missing := &f3MissingOrdinaryStore{StorageService: data.Store, unit: tc.unit}
			data.Store = missing
			f, err := processComp.NewProcessComponentsFactory(args)
			require.NoError(t, err)
			created, err := f.Create()
			if created != nil {
				t.Cleanup(func() { _ = created.Close() })
			}
			require.ErrorIs(t, err, tc.want)
			require.Nil(t, created)
			require.Positive(t, missing.calls)
		})
	}
}
