package drwa

import (
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/stretchr/testify/require"
)

// An unpopulated detached view must not yield profile material. These are
// local unavailable-data cases only, with no profile or CEB installation.
func TestOrdinaryManifestProfileDataUnavailable(t *testing.T) {
	hash := blake2b.NewBlake2b()
	material := []byte("ordinary profile material")
	ref := LocalDependencyReference{Kind: []byte(cebManifestKind), ID: []byte("ordinary profile"),
		Version: []byte("version"), Hash: hash.Compute(string(material))}
	body := &cebBody{token: []byte("ordinary-data"), epoch: 1, manifest: ref}
	empty, err := readCurrentManifestProfileData(nil, body)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.Empty(t, empty.material)

	view := &currentLocalView{
		owner: &currentLocalDependencies{codec: &registrationRecords{hasher: hash}},
		token: body.token, epoch: body.epoch,
		materials: [][]byte{[]byte("detached pointer"), []byte("detached body")},
	}
	empty, err = readCurrentManifestProfileData(view, body)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.Empty(t, empty.material)
	// A reference can exist before its data has been supplied. No material
	// is returned until the original content is available to the reader.
	view.references = []currentLocalReference{{kind: ref.Kind, id: ref.ID, version: ref.Version, hash: ref.Hash}}
	view.materials = append(view.materials, nil)
	empty, err = readCurrentManifestProfileData(view, body)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.Empty(t, empty.material)
	require.Equal(t, ref.Hash, view.references[0].hash)
}

// A detached history projection cannot make an uncompleted operation
// terminal; this exercises ordinary unavailable data with no native state.
func TestOrdinaryReadinessHistoryProjectionUnavailable(t *testing.T) {
	const width = 32
	targets := binary.BigEndian.AppendUint32(nil, 0)
	commitment := make([]byte, width)
	commitment[0] = 1
	require.ErrorIs(t, verifyReadinessHistoryLegs(targets, commitment, width, 1, nil), ErrBurnForAllNotReady)
	funding := &CarrierFundingState{Legs: 1, Outcomes: make([]byte, 32)}
	require.ErrorIs(t, verifyReadinessHistoryLegs(targets, commitment, width, 1, funding), ErrBurnForAllNotReady)
	// A detached terminal summary without the observed leg outcome still
	// cannot be read as complete; no native history is written here.
	funding.Phase = CarrierTerminal
	require.ErrorIs(t, verifyReadinessHistoryLegs(targets, commitment, width, 1, funding), ErrBurnForAllNotReady)
}
