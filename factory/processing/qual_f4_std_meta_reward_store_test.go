package processing_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/factory"
	"github.com/multiversx/mx-chain-go/factory/mock"
	processComp "github.com/multiversx/mx-chain-go/factory/processing"
	"github.com/multiversx/mx-chain-go/testscommon/components"
	"github.com/stretchr/testify/require"
)

type f4OrdinaryDataWithStorage struct {
	factory.DataComponentsHolder
	store dataRetriever.StorageService
}

func (d *f4OrdinaryDataWithStorage) StorageService() dataRetriever.StorageService { return d.store }

// The ordinary metachain's native rewards and result stores must be
// available before the token-processing components are returned.
func TestQualF4StdOrdinaryMetaRewardStorageUnavailable(t *testing.T) {
	for _, tc := range []struct {
		name string
		unit dataRetriever.UnitType
	}{
		{"reward-transaction", dataRetriever.RewardTransactionUnit},
		{"validator-result", dataRetriever.UnsignedTransactionUnit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			coordinator := mock.NewMultiShardsCoordinatorMock(2)
			coordinator.CurrentShard = common.MetachainShardId
			args := components.GetProcessComponentsFactoryArgs(coordinator)
			coordinator.ComputeIdCalled = func(address []byte) uint32 {
				protocol, err := args.CoreData.AddressPubKeyConverter().Decode(testingProtocolSustainabilityAddress)
				require.NoError(t, err)
				if bytes.Equal(protocol, address) {
					return 0
				}
				return coordinator.CurrentShard
			}
			fundGenesisWallets(t, args)
			t.Cleanup(func() { _ = args.State.Close() })
			failure := errors.New("ordinary reward result store unavailable")
			fault := &f4OrdinaryStoreUnavailable{StorageService: args.Data.StorageService(), unit: tc.unit, failure: failure}
			args.Data = &f4OrdinaryDataWithStorage{DataComponentsHolder: args.Data, store: fault}
			f, err := processComp.NewProcessComponentsFactory(args)
			require.NoError(t, err)
			created, err := f.Create()
			if created != nil {
				t.Cleanup(func() { _ = created.Close() })
			}
			require.ErrorIs(t, err, failure)
			require.Nil(t, created)
			require.Positive(t, fault.calls)
		})
	}
}
