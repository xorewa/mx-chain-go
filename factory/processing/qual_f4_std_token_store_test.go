package processing_test

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/dataRetriever"
	processComp "github.com/multiversx/mx-chain-go/factory/processing"
	testsMocks "github.com/multiversx/mx-chain-go/integrationTests/mock"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/stretchr/testify/require"
)

type f4OrdinaryStoreUnavailable struct {
	dataRetriever.StorageService
	unit    dataRetriever.UnitType
	failure error
	calls   int
}

func (s *f4OrdinaryStoreUnavailable) GetStorer(unit dataRetriever.UnitType) (storage.Storer, error) {
	if unit == s.unit {
		s.calls++
		return nil, s.failure
	}
	return s.StorageService.GetStorer(unit)
}

// The ordinary token execution/reporting components cannot be published if
// the store for their events or scheduled results cannot be obtained.
func TestQualF4StdOrdinaryTokenStorageUnavailable(t *testing.T) {
	for _, tc := range []struct {
		name string
		unit dataRetriever.UnitType
	}{
		{"transaction-event-log", dataRetriever.TxLogsUnit},
		{"scheduled-results", dataRetriever.ScheduledSCRsUnit},
		{"bootstrap-state", dataRetriever.BootstrapUnit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := createMockProcessComponentsFactoryArgs()
			d := args.Data.(*testsMocks.DataComponentsStub)
			failure := errors.New("ordinary storage service unavailable")
			storer := &f4OrdinaryStoreUnavailable{StorageService: d.Store, unit: tc.unit, failure: failure}
			d.Store = storer

			factory, err := processComp.NewProcessComponentsFactory(args)
			require.NoError(t, err)
			components, err := factory.Create()
			require.ErrorIs(t, err, failure)
			require.Nil(t, components)
			require.Positive(t, storer.calls)
		})
	}
}
