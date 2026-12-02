package processing_test

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/factory/mock"
	processComp "github.com/multiversx/mx-chain-go/factory/processing"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon/components"
	"github.com/stretchr/testify/require"
)

func TestQualSP280NativeReceiptFactoryRefusesMalformedInstallation(t *testing.T) {
	for _, tc := range []struct {
		name            string
		validAllocation bool
		want            error
	}{
		{"missing-allocation", false, drwa.ErrSourceReceiptInvalid},
		{"missing-ingress", true, drwa.ErrRegistrationIngress},
	} {
		t.Run(tc.name, func(t *testing.T) {
			shards := mock.NewMultiShardsCoordinatorMock(2)
			shards.CurrentShard = common.MetachainShardId
			args := components.GetProcessComponentsFactoryArgs(shards)
			defer func() { _ = args.State.Close() }()
			shards.ComputeIdCalled = func(address []byte) uint32 {
				protocolSustainabilityAddr, err := args.CoreData.AddressPubKeyConverter().Decode(testingProtocolSustainabilityAddress)
				require.NoError(t, err)
				if bytes.Equal(protocolSustainabilityAddr, address) {
					return 0
				}
				return shards.CurrentShard
			}
			fundGenesisWallets(t, args)
			pcf, err := processComp.NewProcessComponentsFactory(args)
			require.NoError(t, err)
			pcf.ConfigureSP280ReceiptJournalForTests(tc.validAllocation)
			instance, err := pcf.Create()
			if instance != nil {
				_ = instance.Close()
			}
			require.ErrorContains(t, err, tc.want.Error())
			require.Nil(t, instance)
		})
	}
}
