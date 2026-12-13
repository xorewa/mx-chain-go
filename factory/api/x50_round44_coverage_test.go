package api_test

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/factory/api"
	"github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/state/blockInfoProviders"
	"github.com/multiversx/mx-chain-go/storage"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/stretchr/testify/require"
)

func TestX50OriginalSCQueryRefusesMissingAccountsStorer(t *testing.T) {
	cause := errors.New("accounts storer unavailable")
	args := createMockSCQueryElementArgs()
	args.OriginalStartup = true
	args.DataComponents.(*mock.DataComponentsMock).Storage = &storageMock.ChainStorerStub{
		GetStorerCalled: func(unitType dataRetriever.UnitType) (storage.Storer, error) {
			require.Equal(t, dataRetriever.UserAccountsUnit, unitType)
			return nil, cause
		},
	}

	service, manager, err := api.CreateScQueryElement(args)
	require.Nil(t, service)
	require.Nil(t, manager)
	require.ErrorIs(t, err, cause)
}

func TestX50OriginalAccountsAdapterRefusesNilChainAfterTrieCreation(t *testing.T) {
	args := createMockSCQueryElementArgs()
	args.OriginalStartup = true

	adapter, manager, err := api.CreateNewAccountsAdapterApi(args, nil)
	require.Nil(t, adapter)
	require.Nil(t, manager)
	require.ErrorIs(t, err, blockInfoProviders.ErrNilChainHandler)
}
