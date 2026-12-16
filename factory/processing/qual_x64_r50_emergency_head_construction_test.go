package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/drwa"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// This source only constructs a class whose policy and replica verifier deny
// every emergency effect. It cannot admit a transition.
type x64R50RefusingHeadSource struct {
	missing bool
	called  int
}

func (s *x64R50RefusingHeadSource) IsInterfaceNil() bool { return s == nil }
func (s *x64R50RefusingHeadSource) EmergencyHead(_ *config.DRWAInitialProgrammeStartup, args drwa.ArgsEmergencyHeadOwner) (*drwa.EmergencyHeadOwner, error) {
	s.called++
	if s.missing {
		return nil, nil
	}
	args.Domain = []byte("TEST-ONLY refusing emergency construction")
	args.Policy = &r47SyntheticEmergencyPolicy{}
	args.ReplicaAuthority = &x64R50RefusingReplica{}
	return drwa.NewEmergencyHeadOwner(args)
}
func (*x64R50RefusingHeadSource) EmergencyShardCarrier(*drwa.EmergencyHeadOwner) (vmcommon.BuiltinFunction, error) {
	return nil, drwa.ErrEmergencyHead
}
func (*x64R50RefusingHeadSource) EmergencyNativeCaller(*drwa.EmergencyHeadOwner, *drwa.SetupOperations, *drwa.CarrierFunding) (DRWAEmergencyNativeRoutes, error) {
	return DRWAEmergencyNativeRoutes{}, drwa.ErrEmergencyHead
}

func TestQualX64R50EmergencyHeadConstructionBindsOnlyExactRefusingClass(t *testing.T) {
	node := newF2NativeHolderPolicyFactory(t)
	pcf := node.pcf
	root, err := node.store.RootHash()
	require.NoError(t, err)
	journal := node.store.JournalLen()

	// A source that does not supply a class cannot publish a head writer.
	source := &x64R50RefusingHeadSource{missing: true}
	pcf.drwaEmergencySources = source
	require.ErrorIs(t, pcf.buildDRWAEmergencyHead(), drwa.ErrEmergencyHead)
	require.Nil(t, pcf.drwaEmergencyHeadOwner)
	require.Equal(t, 1, source.called)

	source.missing = false
	require.NoError(t, pcf.buildDRWAEmergencyHead())
	class := pcf.drwaEmergencyHeadOwner
	require.NotNil(t, class)
	require.Equal(t, 2, source.called)
	require.NoError(t, pcf.buildDRWAEmergencyHead(), "the same native class is reused")
	require.Same(t, class, pcf.drwaEmergencyHeadOwner)
	require.Equal(t, 2, source.called, "reuse cannot silently replace the class")

	pcf.drwaInitialProgrammeStartup.Limits.RecordBytes--
	require.ErrorIs(t, pcf.buildDRWAEmergencyHead(), drwa.ErrEmergencyHead,
		"a changed native bound cannot reuse an older class")
	require.Same(t, class, pcf.drwaEmergencyHeadOwner)
	pcf.drwaInitialProgrammeStartup.Limits.RecordBytes++

	after, err := node.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, node.store.JournalLen(), "construction has no state effect")
}
