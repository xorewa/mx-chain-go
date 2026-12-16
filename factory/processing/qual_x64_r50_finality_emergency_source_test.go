package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// A source with no authenticated head cannot install an emergency class into
// the real finality importer. The same factory must still construct when no
// emergency source was selected at all.
func TestQualX64R50FinalityImportRefusesMissingEmergencyHead(t *testing.T) {
	genesis, _ := qualSP238HGenesis(t)
	w := qualSP238HLeaseNew(t, genesis)
	pcf := w.node.pcf
	root, err := w.node.user.RootHash()
	require.NoError(t, err)
	journal := w.node.user.JournalLen()
	owner, err := pcf.newDRWAFinalityImport(w.node.user, &processMocks.HeaderValidatorMock{})
	require.NoError(t, err)
	require.NotNil(t, owner)

	pcf.drwaEmergencySources = &x64R50MissingEmergencyHead{}
	pcf.drwaFinalityImport = nil
	owner, err = pcf.newDRWAFinalityImport(w.node.user, &processMocks.HeaderValidatorMock{})
	require.ErrorIs(t, err, drwa.ErrEmergencyHead)
	require.Nil(t, owner)
	require.Nil(t, pcf.drwaFinalityImport)
	after, err := w.node.user.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, w.node.user.JournalLen())

	pcf.drwaEmergencySources = nil
	pcf.drwaEmergencyHeadOwner = &drwa.EmergencyHeadOwner{}
	owner, err = pcf.newDRWAFinalityImport(w.node.user, &processMocks.HeaderValidatorMock{})
	require.ErrorIs(t, err, drwa.ErrEmergencyHead, "a detached emergency writer has no native factory identity")
	require.Nil(t, owner)
	require.Nil(t, pcf.drwaFinalityImport)
	after, err = w.node.user.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, w.node.user.JournalLen())

	pcf.drwaEmergencyHeadOwner = nil
	pcf.drwaInitialProgrammeStartup = nil
	owner, err = pcf.newDRWAFinalityImport(w.node.user, &processMocks.HeaderValidatorMock{})
	require.NoError(t, err, "an ordinary factory without programme startup has no importer")
	require.Nil(t, owner)
	after, err = w.node.user.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, w.node.user.JournalLen())
}

// This test-only class uses the real shard factory dependencies, but both
// policy and replica authority refuse every effect. Construction may bind
// this exact class once; it does not admit an emergency transition.
func TestQualX64R50FinalityImportBindsExactRefusingEmergencyClass(t *testing.T) {
	node := newF2NativeHolderPolicyFactory(t)
	pcf := node.pcf
	root, err := node.store.RootHash()
	require.NoError(t, err)
	journal := node.store.JournalLen()
	class, err := drwa.NewEmergencyHeadOwner(drwa.ArgsEmergencyHeadOwner{
		Accounts: node.store, Marshaller: pcf.coreData.InternalMarshalizer(),
		Hasher: pcf.coreData.Hasher(), Coordinator: pcf.bootstrapComponents.ShardCoordinator(),
		RecordBytes: pcf.drwaInitialProgrammeStartup.Limits.RecordBytes,
		Domain:      []byte("TEST-ONLY refusing emergency class"), Policy: &r47SyntheticEmergencyPolicy{},
		ReplicaAuthority: &x64R50RefusingReplica{},
	})
	require.NoError(t, err)
	pcf.drwaEmergencyHeadOwner = class
	importer, err := pcf.newDRWAFinalityImport(node.store, &processMocks.HeaderValidatorMock{})
	require.NoError(t, err)
	require.NotNil(t, importer)
	require.Same(t, importer, pcf.drwaFinalityImport)
	require.ErrorIs(t, class.BindFinalityImport(importer.(*drwa.FinalityImport)), drwa.ErrEmergencyHead,
		"the exact class cannot be bound to a second importer")
	after, err := node.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, node.store.JournalLen())
}

type x64R50RefusingReplica struct{}

func (*x64R50RefusingReplica) IsInterfaceNil() bool { return false }
func (*x64R50RefusingReplica) VerifyEmergencyReplica(drwa.EmergencyHead, string, uint64, []byte, []byte) error {
	return drwa.ErrEmergencyHead
}

type x64R50MissingEmergencyHead struct{}

func (*x64R50MissingEmergencyHead) IsInterfaceNil() bool { return false }
func (*x64R50MissingEmergencyHead) EmergencyHead(*config.DRWAInitialProgrammeStartup, drwa.ArgsEmergencyHeadOwner) (*drwa.EmergencyHeadOwner, error) {
	return nil, drwa.ErrEmergencyHead
}
func (*x64R50MissingEmergencyHead) EmergencyShardCarrier(*drwa.EmergencyHeadOwner) (vmcommon.BuiltinFunction, error) {
	return nil, drwa.ErrEmergencyHead
}
func (*x64R50MissingEmergencyHead) EmergencyNativeCaller(*drwa.EmergencyHeadOwner, *drwa.SetupOperations, *drwa.CarrierFunding) (DRWAEmergencyNativeRoutes, error) {
	return DRWAEmergencyNativeRoutes{}, drwa.ErrEmergencyHead
}
