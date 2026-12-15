package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/block/preprocess"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon/preprocMocks"
	"github.com/stretchr/testify/require"
)

type x46AssemblyPreprocessor struct {
	preprocMocks.PreProcessorMock
	ready preprocess.EmergencySCRReadiness
}

func (p *x46AssemblyPreprocessor) InstallEmergencyReadiness(ready preprocess.EmergencySCRReadiness) error {
	if p.ready != nil {
		return drwa.ErrEmergencyHead
	}
	p.ready = ready
	return nil
}

type x46AssemblyReadiness struct{}

type x46AssemblyPrices struct{ values map[string]drwa.CarrierPrice }

func (p *x46AssemblyPrices) IsInterfaceNil() bool { return p == nil }
func (p *x46AssemblyPrices) CarrierPrice(class string) (drwa.CarrierPrice, error) {
	price, ok := p.values[class]
	if !ok {
		return drwa.CarrierPrice{}, drwa.ErrCarrierFunding
	}
	return price, nil
}

func (*x46AssemblyReadiness) Ready(_ *smartContractResult.SmartContractResult) (bool, bool, error) {
	return false, false, nil
}
func (*x46AssemblyReadiness) IsInterfaceNil() bool { return false }

func TestX46EmergencyAssemblyOnlyWithInstalledSelection(t *testing.T) {
	pcf := &processComponentsFactory{}
	// Both real assembly call sites must leave their preprocessor untouched when
	// there is no installed selection, including on an ordinary node.
	require.NoError(t, pcf.installDRWAEmergencyShardRoute(nil, nil))
	require.NoError(t, pcf.installDRWAEmergencyMetaRoute(nil, nil))
	pcf.drwaEmergencyRouteSelection = &drwa.EmergencyRouteSelection{}
	require.ErrorIs(t, pcf.installDRWAEmergencyShardRoute(nil, nil), drwa.ErrEmergencyHead)
	require.ErrorIs(t, pcf.installDRWAEmergencyMetaRoute(nil, nil), drwa.ErrEmergencyHead)
	ready := &x46AssemblyReadiness{}
	first, second := &x46AssemblyPreprocessor{}, &x46AssemblyPreprocessor{}
	container := func(p *x46AssemblyPreprocessor) process.PreProcessorsContainer {
		return &preprocMocks.PreProcessorContainerMock{GetCalled: func(key block.Type) (process.PreProcessor, error) {
			require.Equal(t, block.SmartContractResultBlock, key)
			return p, nil
		}}
	}
	require.NoError(t, bindEmergencyPreprocessors(ready, container(first), container(second)))
	require.Same(t, ready, first.ready)
	require.Same(t, ready, second.ready)
	require.Error(t, bindEmergencyPreprocessors(ready, container(first)), "an installed route cannot be replaced")
}

func TestX46EmergencyPricingUsesExistingFundingOwner(t *testing.T) {
	ordinary := drwa.CarrierPrice{Source: 1, Destination: 2, Completion: 3}
	selected := drwa.CarrierPrice{Source: 40_784_800, Destination: 114_500_000, Completion: 23_000_000}
	native := &x46AssemblyPrices{values: map[string]drwa.CarrierPrice{"RegistryDelta": ordinary}}
	pcf := &processComponentsFactory{}
	pricing, err := pcf.selectedEmergencyPricing(native)
	require.NoError(t, err)
	require.Same(t, native, pricing, "nil selection keeps the exact native schedule owner")
	pcf.drwaEmergencyRouteSelection = &drwa.EmergencyRouteSelection{Price: selected}
	pricing, err = pcf.selectedEmergencyPricing(native)
	require.Nil(t, pricing)
	require.ErrorIs(t, err, drwa.ErrEmergencyHead)
	pcf.drwaEmergencyRouteSelection.Prices = &x46AssemblyPrices{values: map[string]drwa.CarrierPrice{"EmergencyHead": selected}}
	pricing, err = pcf.selectedEmergencyPricing(native)
	require.NoError(t, err)
	got, err := pricing.CarrierPrice("RegistryDelta")
	require.NoError(t, err)
	require.Equal(t, ordinary, got)
	got, err = pricing.CarrierPrice("EmergencyHead")
	require.NoError(t, err)
	require.Equal(t, selected, got)
}
