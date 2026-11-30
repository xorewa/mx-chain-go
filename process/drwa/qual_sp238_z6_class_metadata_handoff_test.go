package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/config"
)

func TestQualSP238Z6ClonedClassMetadataGenesisReadback(t *testing.T) {
	// Reuse the existing synthetic class fixture, never an admitted registry.
	expected := sp238TestClasses()
	startup := &config.DRWAInitialProgrammeStartup{Minimum: *sp238Minimum(sp238TestClasses())}
	selected := startup.Clone()
	// An independent local copy may be reordered without changing the selected input.
	startup.Minimum.ActionClasses[0], startup.Minimum.ActionClasses[1] =
		startup.Minimum.ActionClasses[1], startup.Minimum.ActionClasses[0]
	require.Equal(t, expected, selected.Minimum.ActionClasses)

	db := qualGenesisAccounts(t, false)
	input, limits := qualStageAData(t)
	m, h := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	stage, err := PrepareInitialProgrammeGenesis(db, input, limits, &selected.Minimum, m, h, 17)
	require.NoError(t, err)
	boundary, err := NewRollbackContainment(db)
	require.NoError(t, err)
	err = boundary.Execute(func() (*vmcommon.VMOutput, error) { return nil, stage() })
	require.NoError(t, err)

	classes, err := CommittedActionClasses(db, m, h, 4096)
	require.NoError(t, err)
	require.Equal(t, expected, classes)
	root, err := db.Commit()
	require.NoError(t, err)
	require.NoError(t, db.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
	classes, err = CommittedActionClasses(db, m, h, 4096)
	require.NoError(t, err)
	require.Equal(t, expected, classes)
}
