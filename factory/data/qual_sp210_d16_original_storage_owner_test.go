package data

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	errorsMx "github.com/multiversx/mx-chain-go/errors"
	"github.com/multiversx/mx-chain-go/factory"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa/d16qualification"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	factoryStub "github.com/multiversx/mx-chain-go/testscommon/factory"
	"github.com/multiversx/mx-chain-go/testscommon/nodeTypeProviderMock"
	"github.com/multiversx/mx-chain-go/testscommon/statusHandler"
	updateMock "github.com/multiversx/mx-chain-go/update/mock"

	"github.com/multiversx/mx-chain-go/dataRetriever"
	storageFactory "github.com/multiversx/mx-chain-go/storage/factory"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/stretchr/testify/require"
)

// The existing data-owner getter can expose the live constructed roster
// even when an earlier ordinary owner did not capture placement metadata.
func TestQualD16OrdinaryDataOwnerOriginalStorageRoster(t *testing.T) {
	service := dataRetriever.NewChainStorer()
	service.AddStorer(dataRetriever.ReceiptsUnit, storageunit.NewNilStorer())
	owner := &managedDataComponents{dataComponents: &dataComponents{store: service}}
	rows, available := owner.D16OriginalStorageOrigins("/ordinary-detached-original")
	require.True(t, available)
	require.Equal(t, []storageFactory.OriginalStorageOrigin{{
		Unit: dataRetriever.ReceiptsUnit, Placement: storageFactory.OriginalPlacementUnknown,
	}}, rows)
}

// Exercise the actual data factory and clone on its ordinary memory-backed
// fixture, with an isolated temporary path and no cryptographic or network owner.
func TestQualD16OrdinaryDataFactoryOriginalOwnership(t *testing.T) {
	for _, tc := range []struct {
		name  string
		shard uint32
	}{
		{name: "shard", shard: 0},
		{name: "metachain", shard: core.MetachainShardId},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, err := storageFactory.CreatePathManagerFromSinglePathString(t.TempDir())
			require.NoError(t, err)
			coordinator := factoryMock.NewMultiShardsCoordinatorMock(2)
			coordinator.CurrentShard = tc.shard
			cfg := testscommon.GetGeneralConfig()
			dcf, err := NewDataComponentsFactory(DataComponentsFactoryArgs{
				Config:             cfg,
				NodeProcessingMode: common.Normal,
				ShardCoordinator:   coordinator,
				Core: &factoryStub.CoreComponentsHolderStub{
					InternalMarshalizerCalled:           func() marshal.Marshalizer { return &marshal.GogoProtoMarshalizer{} },
					PathHandlerCalled:                   func() storage.PathManagerHandler { return path },
					EpochStartNotifierWithConfirmCalled: func() factory.EpochStartNotifierWithConfirm { return &updateMock.EpochStartNotifierStub{} },
					NodeTypeProviderCalled:              func() core.NodeTypeProviderHandler { return &nodeTypeProviderMock.NodeTypeProviderStub{} },
					EconomicsDataCalled:                 func() process.EconomicsDataHandler { return &economicsmocks.EconomicsHandlerMock{} },
				},
				StatusCore: &factoryStub.StatusCoreComponentsStub{
					AppStatusHandlerField:  &statusHandler.AppStatusHandlerStub{},
					StateStatsHandlerField: &testscommon.StateStatisticsHandlerStub{},
				},
				Crypto: &factoryMock.CryptoComponentsMock{ManagedPeersHolderField: &testscommon.ManagedPeersHolderStub{}},
			})
			require.NoError(t, err)
			owner, err := NewManagedDataComponents(dcf)
			require.NoError(t, err)
			rows, available := owner.D16OriginalStorageOrigins(path.DatabasePath())
			require.Nil(t, rows)
			require.False(t, available)
			require.Nil(t, owner.originalStorageOriginSnapshot())

			require.NoError(t, owner.Create())
			t.Cleanup(func() { require.NoError(t, owner.Close()) })
			rows, available = owner.D16OriginalStorageOrigins(path.DatabasePath())
			require.True(t, available)
			require.Len(t, rows, len(owner.StorageService().GetAllStorers()))
			clone := owner.Clone().(*managedDataComponents)
			got, ok := clone.D16OriginalStorageOrigins(path.DatabasePath())
			require.True(t, ok)
			require.Equal(t, rows, got)
			require.Same(t, owner.StorageService(), clone.StorageService())
			if d16qualification.Enabled {
				require.NotNil(t, owner.originalStorageOriginSnapshot())
				require.Same(t, owner.originalStorageOriginSnapshot(), clone.originalStorageOriginSnapshot())
			} else {
				require.Nil(t, owner.originalStorageOriginSnapshot())
			}
			for _, row := range rows {
				if row.Unit != dataRetriever.ReceiptsUnit {
					continue
				}
				if d16qualification.Enabled {
					require.Equal(t, storageFactory.OriginalPlacementNone, row.Placement)
				} else {
					require.Equal(t, storageFactory.OriginalPlacementUnknown, row.Placement)
				}
				return
			}
			t.Fatal("constructed receipts unit missing")
		})
	}
}

// The ordinary factory's two error returns must not manufacture a storage
// service or origin record. This exercises constructor routing only; neither
// case creates a native store or reads any state.
func TestQualD16OrdinaryDataFactoryConstructionErrors(t *testing.T) {
	path, err := storageFactory.CreatePathManagerFromSinglePathString(t.TempDir())
	require.NoError(t, err)
	for _, tc := range []struct {
		name  string
		shard uint32
		path  storage.PathManagerHandler
		want  error
	}{
		{"unavailable path manager", 0, nil, storage.ErrNilPathManager},
		{"no matching ordinary shard", 2, path, errorsMx.ErrDataStoreCreation},
	} {
		t.Run(tc.name, func(t *testing.T) {
			coordinator := factoryMock.NewMultiShardsCoordinatorMock(2)
			coordinator.CurrentShard = tc.shard
			dcf, err := NewDataComponentsFactory(DataComponentsFactoryArgs{
				Config:             testscommon.GetGeneralConfig(),
				NodeProcessingMode: common.Normal,
				ShardCoordinator:   coordinator,
				Core: &factoryStub.CoreComponentsHolderStub{
					PathHandlerCalled:                   func() storage.PathManagerHandler { return tc.path },
					EpochStartNotifierWithConfirmCalled: func() factory.EpochStartNotifierWithConfirm { return &updateMock.EpochStartNotifierStub{} },
					NodeTypeProviderCalled:              func() core.NodeTypeProviderHandler { return &nodeTypeProviderMock.NodeTypeProviderStub{} },
				},
				StatusCore: &factoryStub.StatusCoreComponentsStub{
					StateStatsHandlerField: &testscommon.StateStatisticsHandlerStub{},
				},
				Crypto: &factoryMock.CryptoComponentsMock{ManagedPeersHolderField: &testscommon.ManagedPeersHolderStub{}},
			})
			require.NoError(t, err)
			store, origins, err := dcf.createDataStoreFromConfig()
			require.ErrorIs(t, err, tc.want)
			require.Nil(t, store)
			require.Nil(t, origins)
		})
	}
}
