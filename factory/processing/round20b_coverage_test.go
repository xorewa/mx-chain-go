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

// No allocation is consumed during construction. Only an installed
// registration ingress may own a lifecycle journal.
type round20bUnspentAllocation struct{ claims, checks int }

func (a *round20bUnspentAllocation) IsInterfaceNil() bool { return a == nil }
func (a *round20bUnspentAllocation) CheckPreFundedNativeReceipt([]byte, []byte, uint64, drwa.SourceReceiptCoordinates) (bool, error) {
	a.checks++
	return false, drwa.ErrSourceReceiptInvalid
}
func (a *round20bUnspentAllocation) ClaimPreFundedNativeReceipt([]byte, []byte, uint64, drwa.SourceReceiptCoordinates) (drwa.NativeReceiptClaim, error) {
	a.claims++
	return 0, drwa.ErrSourceReceiptInvalid
}

func TestRound20bMetaFactoryRejectsUnusableReceiptDependencies(t *testing.T) {
	for _, tc := range []struct {
		name       string
		allocation bool
		want       error
	}{
		{"missing allocation", false, drwa.ErrSourceReceiptInvalid},
		{"journal without registration ingress", true, drwa.ErrRegistrationIngress},
	} {
		t.Run(tc.name, func(t *testing.T) {
			shards := mock.NewMultiShardsCoordinatorMock(2)
			shards.CurrentShard = common.MetachainShardId
			args := components.GetProcessComponentsFactoryArgs(shards)
			shards.ComputeIdCalled = func(address []byte) uint32 {
				protocol, err := args.CoreData.AddressPubKeyConverter().Decode(testingProtocolSustainabilityAddress)
				require.NoError(t, err)
				if bytes.Equal(protocol, address) {
					return 0
				}
				return shards.CurrentShard
			}
			fundGenesisWallets(t, args)
			t.Cleanup(func() { _ = args.State.Close() })

			f, err := processComp.NewProcessComponentsFactory(args)
			require.NoError(t, err)
			stub := &round20bUnspentAllocation{}
			var allocation drwa.NativeReceiptAllocation
			if tc.allocation {
				allocation = stub
			}
			f.SetRound20bReceiptInputsForTest(allocation, 4096)
			created, err := f.Create()
			if created != nil {
				t.Cleanup(func() { _ = created.Close() })
			}
			require.ErrorIs(t, err, tc.want)
			require.Nil(t, created, "no incomplete processor may be published")
			require.Nil(t, f.DRWARegistrationIngress())
			require.Zero(t, stub.claims, "startup never spends receipt funding")
			require.Zero(t, stub.checks, "startup never checks individual receipt funding")
		})
	}
}
