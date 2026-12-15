package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// TEST ONLY explicit route installation. The default node keeps the same
// emergency refusal; its ordinary carrier catalogue is unchanged.
func TestX46EmergencyRouteRequiresSelectedPayerAndPrice(t *testing.T) {
	meta := f1EmergencyNew(t, core.MetachainShardId, nil, qualSP227Rosters(t))
	classification, err := NewMetaClassification(ArgsMetaClassification{Accounts: meta.n.faults,
		PeerAccounts: qualGenesisAccounts(t, false), Coordinator: qualRegistrationCoordinator()})
	require.NoError(t, err)
	container := nativeBuiltins.NewBuiltInFunctionContainer()
	require.NoError(t, InstallMetachainCarrierNames(container))
	_, err = container.Get(emergencyHeadCarrierFunction)
	require.Error(t, err)
	require.False(t, classification.current.IsDRWARegistrationDriver(EmergencyStageFunctionName))
	require.Error(t, InstallEmergencySourceRoute(container, classification, nil))
	require.Error(t, InstallEmergencySourceRoute(container, classification, &EmergencySourceIngress{}))
	_, err = container.Get(emergencyHeadCarrierFunction)
	require.Error(t, err)
	meta.funding.args.Prices = &x46EmergencyTestPrice{}
	r := &emergencyReplication{owner: meta.o, funding: meta.funding}
	require.NoError(t, r.bindHistory())
	payer := bytes.Repeat([]byte{0x46}, len(core.SystemAccountAddress))
	_, err = (&SetupOperations{nativeEmergencyHistory: r}).InstallNativeEmergencyRoute(container, classification,
		&EmergencyRouteSelection{Payer: payer, SourceWork: EmergencyIngressWork{Base: 1, PerByte: 1, MaxInput: 300},
			DestinationWork: EmergencyIngressWork{Base: 1, PerByte: 1, MaxInput: 1, MaxEvidence: 1},
			ReplicaProof:    &x46EmergencyReplicaProof{}})
	require.ErrorIs(t, err, ErrEmergencyHead, "an unpinned price cannot register a native route")
	_, err = container.Get(emergencyHeadCarrierFunction)
	require.Error(t, err)
	require.False(t, classification.current.IsDRWARegistrationDriver(EmergencyStageFunctionName))
	_, err = NewEmergencySourceIngress(r, payer, EmergencyIngressWork{Base: 1, PerByte: 1, MaxInput: 1024})
	require.ErrorIs(t, err, ErrEmergencyHead, "the installed source tariff cannot cover the proposed input ceiling")
	source, err := NewEmergencySourceIngress(r, payer, EmergencyIngressWork{Base: 1, PerByte: 1, MaxInput: 300})
	require.NoError(t, err)
	require.NoError(t, InstallEmergencySourceRoute(container, classification, source))
	_, err = container.Get(emergencyHeadCarrierFunction)
	require.NoError(t, err)
	require.True(t, classification.current.IsDRWARegistrationDriver(EmergencyStageFunctionName))
	require.True(t, r.prepaidRequired)
	require.Error(t, InstallEmergencySourceRoute(container, classification, source), "registration is once only")
}

func TestX46EmergencyRouteSelectionFreezesPayerAndTariff(t *testing.T) {
	require.Nil(t, CloneEmergencyRouteSelection(nil))
	selected := &EmergencyRouteSelection{Payer: bytes.Repeat([]byte{0x5d}, len(core.SystemAccountAddress)),
		Price:           CarrierPrice{Source: 40_784_800, Destination: 114_500_000, Completion: 23_000_000},
		DestinationWork: EmergencyIngressWork{Base: 114_491_808, PerByte: 1, MaxInput: 4096, MaxEvidence: 4096}}
	frozen := CloneEmergencyRouteSelection(selected)
	require.NotSame(t, selected, frozen)
	require.Equal(t, selected, frozen)
	selected.Payer[0] ^= 1
	selected.Price.Source++
	require.Equal(t, byte(0x5d), frozen.Payer[0])
	require.EqualValues(t, 40_784_800, frozen.Price.Source)
	require.True(t, emergencyDestinationWorkFits(frozen.DestinationWork, frozen.Price))
}
