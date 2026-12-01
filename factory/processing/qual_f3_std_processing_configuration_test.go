package processing_test

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/factory/mock"
	processComp "github.com/multiversx/mx-chain-go/factory/processing"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/testscommon/components"
	"github.com/stretchr/testify/require"
)

// A node must not publish ordinary token processors when their block gas
// accounting configuration is invalid. Exercise both native processor factories.
func TestQualF3StdOrdinaryBlockGasConfiguration(t *testing.T) {
	for _, shard := range []struct {
		name string
		id   uint32
	}{
		{"shard", 0},
		{"metachain", common.MetachainShardId},
	} {
		t.Run(shard.name, func(t *testing.T) {
			coordinator := mock.NewMultiShardsCoordinatorMock(2)
			coordinator.CurrentShard = shard.id
			args := components.GetProcessComponentsFactoryArgs(coordinator)
			t.Cleanup(func() { _ = args.State.Close() })
			if shard.id == common.MetachainShardId {
				coordinator.ComputeIdCalled = func(address []byte) uint32 {
					protocol, err := args.CoreData.AddressPubKeyConverter().Decode(testingProtocolSustainabilityAddress)
					require.NoError(t, err)
					if bytes.Equal(protocol, address) {
						return 0
					}
					return shard.id
				}
				fundGenesisWallets(t, args)
			}
			args.EconomicsConfig.FeeSettings.BlockCapacityOverestimationFactor = 0
			f, err := processComp.NewProcessComponentsFactory(args)
			require.NoError(t, err)
			created, err := f.Create()
			if created != nil {
				t.Cleanup(func() { _ = created.Close() })
			}
			require.ErrorIs(t, err, process.ErrInvalidValue)
			require.Contains(t, err.Error(), "BlockCapacityOverestimationFactor")
			require.Nil(t, created)
		})
	}
}
