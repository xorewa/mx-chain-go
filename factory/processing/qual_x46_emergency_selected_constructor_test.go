package processing_test

import (
	"bytes"
	"crypto/sha256"
	"os"
	"reflect"
	"testing"

	factoryCore "github.com/multiversx/mx-chain-go/factory/core"
	processComp "github.com/multiversx/mx-chain-go/factory/processing"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
)

type x46FactorySelectedEmergencyPrice struct{ price drwa.CarrierPrice }

func (p *x46FactorySelectedEmergencyPrice) IsInterfaceNil() bool { return p == nil }
func (p *x46FactorySelectedEmergencyPrice) CarrierPrice(class string) (drwa.CarrierPrice, error) {
	if class != "EmergencyHead" {
		return drwa.CarrierPrice{}, drwa.ErrCarrierFunding
	}
	return p.price, nil
}

func TestX46EmergencySelectionCannotAttachToOrdinaryFactory(t *testing.T) {
	args := createMockProcessComponentsFactoryArgs()
	args.DRWAEmergencyRouteSelection = &drwa.EmergencyRouteSelection{}
	factory, err := processComp.NewProcessComponentsFactory(args)
	require.Nil(t, factory)
	require.ErrorIs(t, err, drwa.ErrEmergencyHead)
}

func TestX46EmergencySelectionFlowsIntoDRWAFactoryOnly(t *testing.T) {
	c := lanetCovConstructorArgs(t)
	raw := []byte("DRWAEnforcementEnableEpoch = 3\n")
	pin := sha256.Sum256(raw)
	require.NoError(t, os.WriteFile(c.args.DRWAConfigurationOverlay, raw, 0600))
	candidate, err := factoryCore.NewDRWAConfigurationCandidateFromPinnedOverlay(c.args.DRWAEffectiveConfigs,
		c.args.DRWAConfigurationOverlay, pin, int64(len(raw)), factoryCore.DRWAConfigurationSupport{ProcessorV1: true, RelayedV3: true})
	require.NoError(t, err)
	c.args.DRWAResolvedConfiguration = candidate
	c.startup.OverlaySHA256 = pin
	// X64 ADMITted only this SYNTHETIC payer and two-version tariff domain.
	price := drwa.CarrierPrice{Source: 40_784_800, Destination: 114_500_000, Completion: 23_000_000}
	c.args.DRWAEmergencyRouteSelection = &drwa.EmergencyRouteSelection{
		Payer: bytes.Repeat([]byte{0x5d}, 32),
		Price: price, Prices: &x46FactorySelectedEmergencyPrice{price: price}}
	created, err := processComp.NewProcessComponentsFactory(c.args)
	require.NoError(t, err)
	require.NotNil(t, created)
	require.False(t, reflect.ValueOf(created).Elem().FieldByName("drwaEmergencyRouteSelection").IsNil())
}
