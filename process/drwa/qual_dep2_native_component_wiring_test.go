package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core/check"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// Construction and lookup of the classified component only. The existing
// setup fixture is a test supplier; no resource or writer authority is
// installed and no supply or position effect is invoked.
func TestDep2NativeLocalComponentWiring(t *testing.T) {
	_, _, shards := sp238SShards(t, "preserve-and-close")
	n := shards[0]
	setup := n.withSetup()
	holder, err := NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{
		Accounts: n.store, Marshaller: setup.args.Marshaller, Hasher: setup.args.Hasher,
		Coordinator: n.coord, RecordBytes: 4096, Dependencies: n.gate, Setup: setup,
	})
	require.NoError(t, err)
	before, journal := qualSP224State(t, n.store)

	container := nativeBuiltins.NewBuiltInFunctionContainer()
	got, err := NativeInitialSupplyIngressOf(nil, setup)
	require.ErrorIs(t, err, errSupplyAccounting)
	require.Nil(t, got)
	got, err = NativeInitialSupplyIngressOf(container, setup)
	require.ErrorIs(t, err, errSupplyAccounting)
	require.Nil(t, got)
	require.ErrorIs(t, InstallNativeInitialSupplyOriginal(container, nil), errSupplyAccounting)
	require.NoError(t, InstallNativeInitialSupplyOriginal(container, setup))
	got, err = NativeInitialSupplyIngressOf(container, setup)
	require.NoError(t, err)
	require.Nil(t, got)
	require.Error(t, InstallNativeInitialSupplyOriginal(container, setup))

	invalid, err := NewClassifiedNativeInitialSupplyIngress(setup, nil)
	require.ErrorIs(t, err, errSupplyAccounting)
	require.True(t, check.IfNil(invalid))
	ingress, err := NewClassifiedNativeInitialSupplyIngress(setup, holder)
	require.NoError(t, err)
	require.False(t, check.IfNil(ingress))
	require.False(t, ingress.ready(setup))
	require.NoError(t, BindNativeInitialSupplyIngress(container, setup, ingress))
	got, err = NativeInitialSupplyIngressOf(container, setup)
	require.NoError(t, err)
	require.Same(t, ingress, got)
	require.ErrorIs(t, BindNativeInitialSupplyIngress(container, setup, ingress), errSupplyAccounting)
	got, err = NativeInitialSupplyIngressOf(container, setup)
	require.NoError(t, err)
	require.Same(t, ingress, got)
	require.False(t, ingress.ready(setup))

	badPosition, err := NewNativeDirectPositionContext(setup, nil)
	require.ErrorIs(t, err, errSetupLocalState)
	require.True(t, check.IfNil(badPosition))
	position, err := NewNativeDirectPositionContext(setup, holder)
	require.NoError(t, err)
	require.False(t, check.IfNil(position))
	require.Same(t, setup, position.setup)
	require.Same(t, holder, position.holder)
	require.Nil(t, position.bounds)
	after, afterJournal := qualSP224State(t, n.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
}
