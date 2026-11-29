package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// EXAMINATION (asked by the coordinator, 29 November 2026; a new file beside
// SP2-33's, nothing of that row's files changed): what the readiness of a
// registered token does on shards whose native ESDTSetBurnRoleForAll and
// ESDTUnSetBurnRoleForAll functions are NOT active — the state of a shard
// before ESDTMetadataContinuousCleanupEnableEpoch, since both functions are
// active under SendAlwaysFlag, which reads that epoch. In SP2-33's readiness
// world each shard's two functions are replaced by the same native functions
// with an activity that answers false; everything else is the world's.
func TestQualSP233ReadinessWithTheBurnRoleFunctionsInactiveOnTheShards(t *testing.T) {
	w := sp233New(t, true)
	inactive := func() bool { return false }
	for _, s := range w.shards {
		for name, set := range map[string]bool{vmcommon.BuiltInFunctionESDTSetBurnRoleForAll: true, vmcommon.BuiltInFunctionESDTUnSetBurnRoleForAll: false} {
			native, err := nativeBuiltins.NewESDTGlobalSettingsFunc(s.store, &marshal.GogoProtoMarshalizer{}, set, name, inactive)
			require.NoError(t, err)
			require.False(t, native.IsActive())
			require.NoError(t, s.builtIns.Replace(name, native))
			installed, err := s.builtIns.Get(name)
			require.NoError(t, err)
			require.False(t, installed.IsActive(), "the shard's %s is not active", name)
		}
	}
	// RESULT: the protected legs do not depend on that activity. The admin
	// effect destination takes the function from the shard's container by
	// name and calls it directly (adminEffectDestination.go, ApplyNative);
	// the native function does not consult its own activity when called.
	// Every leg applies, every shard's item is the family's type with
	// burn-for-all clear, and the token becomes ready.
	typeLegs, unsetLegs := w.open(core.SemiFungibleESDT)
	for shard := uint32(0); shard < 3; shard++ {
		w.apply(shard, typeLegs[shard])
		w.apply(shard, unsetLegs[shard])
		require.Equal(t, []byte{0, burnReadinessTypeByte[core.SemiFungibleESDT]}, w.item(shard), "shard %d", shard)
	}
	for shard := uint32(0); shard < 3; shard++ {
		w.acknowledge(shard)
	}
	require.NoError(t, w.readiness.Verify([]byte(sp232Token)))
	// SCOPE: this is the readiness world of process/drwa, whose shard
	// containers hold the native functions themselves. That is also what a
	// shard node holds at this head: BurnForAllAbsence.BindBuiltinFunctions,
	// which would wrap the same names, is called by no product code (its own
	// comment calls the guard "UNWIRED"). The run is not on a factory-built
	// node.
}
