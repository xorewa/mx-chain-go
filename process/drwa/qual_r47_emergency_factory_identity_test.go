package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	vmBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

func TestR47EmergencyClassMatchesOnlyItsNativeFactory(t *testing.T) {
	w := f1EmergencyNew(t, core.MetachainShardId, nil, qualSP227Rosters(t))
	args := w.o.args
	owner, err := NewEmergencyHeadOwner(args)
	require.NoError(t, err)
	match := func() bool {
		return owner.MatchesNativeFactoryIdentity(args.Accounts, args.Marshaller, args.Hasher,
			args.Coordinator, args.RecordBytes)
	}
	require.True(t, match())
	require.False(t, owner.MatchesNativeFactoryIdentity(nil, args.Marshaller, args.Hasher,
		args.Coordinator, args.RecordBytes))
	require.False(t, owner.MatchesNativeFactoryIdentity(args.Accounts, args.Marshaller, args.Hasher,
		args.Coordinator, args.RecordBytes-1))
	owner.importer = w.n.imp
	require.False(t, match(), "an already registered head cannot become a second factory owner")
	owner.importer = nil
	owner.args.ScopedAuthority = nil
	require.False(t, match(), "later authorized history needs the selected scoped authority")
	owner.args.ScopedAuthority = &emergencyScopedAuthority{}
	require.False(t, match(), "an empty scoped authority is not an installed source")
}

func TestX58R50EmergencyShardFactoryIdentityRequiresReplicaAuthority(t *testing.T) {
	w := f1EmergencyNew(t, 1, &f1EmergencyEvidence{}, qualSP227Rosters(t))
	args := w.o.args
	owner, err := NewEmergencyHeadOwner(args)
	require.NoError(t, err)
	require.True(t, owner.MatchesNativeFactoryIdentity(args.Accounts, args.Marshaller, args.Hasher,
		args.Coordinator, args.RecordBytes))
	owner.args.ReplicaAuthority = nil
	require.False(t, owner.MatchesNativeFactoryIdentity(args.Accounts, args.Marshaller, args.Hasher,
		args.Coordinator, args.RecordBytes), "a shard without a selected replica proof source cannot be installed")
}

func TestR47EmergencyCarrierNameRequiresConditionalInstallation(t *testing.T) {
	builtIns := vmBuiltins.NewBuiltInFunctionContainer()
	require.NotContains(t, MetachainCarrierFunctionNames(), EmergencyHeadCarrierFunction,
		"the unselected baseline carrier list is unchanged")
	_, err := builtIns.Get(EmergencyHeadCarrierFunction)
	require.Error(t, err)
	require.NoError(t, InstallEmergencyMetachainCarrierName(builtIns))
	_, err = builtIns.Get(EmergencyHeadCarrierFunction)
	require.NoError(t, err)
	require.Error(t, InstallEmergencyMetachainCarrierName(builtIns), "one registration on this node")
}

func TestR47EmergencyOutcomePreservesOrdinaryCarrierRegistration(t *testing.T) {
	f := qualSP225NewMeta(t, true)
	refuse := func(*vmcommon.ContractCallInput) (uint64, error) { return 0, ErrEmergencyHead }
	require.ErrorIs(t, f.owner.SetCarrierOutcome(EmergencyHeadCarrierFunction, refuse), ErrInvalidRegistryRegistration)
	require.ErrorIs(t, f.owner.SetConditionalEmergencyCarrierOutcome(nil), ErrInvalidRegistryRegistration)
	require.NoError(t, f.owner.SetConditionalEmergencyCarrierOutcome(refuse))
	require.ErrorIs(t, f.owner.SetConditionalEmergencyCarrierOutcome(refuse), ErrInvalidRegistryRegistration)
}
