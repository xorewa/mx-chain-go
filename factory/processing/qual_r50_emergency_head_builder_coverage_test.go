package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
)

// This shard fixture can satisfy the existing factory identity contract with
// a refusing replica verifier. It installs no ingress, proof or public route.
type r50ShardHeadSource struct {
	*r47SyntheticNativeCaller
	mode string
}

type r50RefusingReplicaAuthority struct{}

func (*r50RefusingReplicaAuthority) IsInterfaceNil() bool { return false }
func (*r50RefusingReplicaAuthority) VerifyEmergencyReplica(drwa.EmergencyHead, string, uint64, []byte, []byte) error {
	return drwa.ErrEmergencyHead
}

func (s *r50ShardHeadSource) EmergencyHead(_ *config.DRWAInitialProgrammeStartup, args drwa.ArgsEmergencyHeadOwner) (*drwa.EmergencyHeadOwner, error) {
	switch s.mode {
	case "error":
		return nil, drwa.ErrEmergencyHead
	case "nil":
		return nil, nil
	case "foreign":
		return &drwa.EmergencyHeadOwner{}, nil
	}
	args.Domain = []byte("TEST ONLY refusing shard emergency class")
	args.Policy = &r47SyntheticEmergencyPolicy{}
	args.ReplicaAuthority = &r50RefusingReplicaAuthority{}
	return drwa.NewEmergencyHeadOwner(args)
}

func TestR50FactoryEmergencyHeadBuilderSelectsOnlyNativeShardOwner(t *testing.T) {
	n := qualSP238SShardNode(t, true)
	pcf := n.pcf
	root, err := n.store.RootHash()
	require.NoError(t, err)
	journal := n.store.JournalLen()
	source := &r50ShardHeadSource{r47SyntheticNativeCaller: &r47SyntheticNativeCaller{}}
	pcf.drwaEmergencySources = source
	require.NoError(t, pcf.buildDRWAEmergencyHead())
	selected := pcf.drwaEmergencyHeadOwner
	require.NotNil(t, selected)
	require.True(t, selected.MatchesNativeFactoryIdentity(pcf.state.AccountsAdapter(),
		pcf.coreData.InternalMarshalizer(), pcf.coreData.Hasher(), pcf.bootstrapComponents.ShardCoordinator(),
		pcf.drwaInitialProgrammeStartup.Limits.RecordBytes))
	require.NoError(t, pcf.buildDRWAEmergencyHead(), "same native owner is reused")
	pcf.drwaEmergencyHeadOwner = &drwa.EmergencyHeadOwner{}
	require.ErrorIs(t, pcf.buildDRWAEmergencyHead(), drwa.ErrEmergencyHead, "foreign cached owner refuses")
	pcf.drwaEmergencyHeadOwner = nil
	for _, mode := range []string{"error", "nil", "foreign"} {
		source.mode = mode
		require.ErrorIs(t, pcf.buildDRWAEmergencyHead(), drwa.ErrEmergencyHead, mode)
		require.Nil(t, pcf.drwaEmergencyHeadOwner)
	}
	pcf.drwaEmergencySources = nil
	require.NoError(t, pcf.buildDRWAEmergencyHead(), "nil X57 source leaves the class absent")
	require.Nil(t, pcf.drwaEmergencyHeadOwner)
	after, err := n.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, n.store.JournalLen())
}

func TestR50FactoryEmergencyHeadBuilderRejectsOrdinaryNode(t *testing.T) {
	n := qualSP238SShardNode(t, false)
	n.pcf.drwaEmergencySources = &r50ShardHeadSource{r47SyntheticNativeCaller: &r47SyntheticNativeCaller{}}
	require.ErrorIs(t, n.pcf.buildDRWAEmergencyHead(), drwa.ErrEmergencyHead)
	require.Nil(t, n.pcf.drwaEmergencyHeadOwner)
}
