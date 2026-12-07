package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/stretchr/testify/require"
)

// Detached DATA projection only. No CEB is installed, no current plane,
// profile or authority is asserted, and no supply operation is invoked.
func TestQualF6OrdinarySupplyManifestDataProjection(t *testing.T) {
	hasher := blake2b.NewBlake2b()
	token := []byte("ordinary-data")
	manifest := []byte("ordinary opaque manifest material")
	reference := LocalDependencyReference{
		Kind: []byte(cebManifestKind), ID: []byte("ordinary identifier"),
		Version: []byte("ordinary version"), Hash: hasher.Compute(string(manifest)),
	}
	ceb := &cebBody{token: token, epoch: 1, manifest: reference}
	body := []byte("detached body fixture")
	cebHash := hasher.Compute(string(body))
	current := &currentLocalView{
		owner: &currentLocalDependencies{codec: &registrationRecords{hasher: hasher}},
		token: token, epoch: 1, hash: cebHash, body: body,
		references: []currentLocalReference{
			{kind: []byte("ordinary other material")},
			{kind: reference.Kind, id: reference.ID, version: reference.Version, hash: reference.Hash},
		},
		materials: [][]byte{[]byte("detached pointer fixture"), body, []byte("other data"), manifest},
	}
	view := lifecycleReadView{
		token: token, cebEpoch: 1, cebHash: cebHash,
		tokenType: uint32(core.Fungible), supplyOrigin: []byte("ordinary origin"),
		closurePlan: []byte("preserve-and-close"), lifecycle: "SETUP", activation: "Active",
	}
	control := HolderAppliedPlaneBinding{
		Token: token, CEBEpoch: 1, CEBHash: cebHash, NetworkDomain: []byte("ordinary domain"),
		DependencyHash: []byte("ordinary dependency"), Predecessor: []byte("ordinary predecessor"),
		PredecessorRoot: []byte("ordinary root"), ActivationState: "Active",
	}
	scope, digest := []byte("ordinary scope"), hasher.Compute("ordinary measurement digest")

	data, err := readNativeInitialSupplyProfileBinding(current, ceb, view, control, scope, digest)
	require.NoError(t, err)
	require.Equal(t, view, data.view)
	require.Equal(t, control, data.control)
	require.Equal(t, scope, data.scope)
	require.Equal(t, digest, data.digest)
	require.Equal(t, reference, data.manifestProfile.reference)
	require.Equal(t, manifest, data.manifestProfile.material)

	// The independent P3 selector receives its own copies, not references
	// that can change the source view or independently verified context.
	data.view.token[0] = 'X'
	data.view.supplyOrigin[0] = 'X'
	data.control.NetworkDomain[0] = 'X'
	data.control.CEBHash[0] ^= 1
	data.scope[0] = 'X'
	data.digest[0] ^= 1
	data.manifestProfile.reference.ID[0] = 'X'
	data.manifestProfile.material[0] = 'X'
	require.Equal(t, []byte("ordinary-data"), current.token)
	require.Equal(t, []byte("ordinary origin"), view.supplyOrigin)
	require.Equal(t, []byte("ordinary domain"), control.NetworkDomain)
	require.Equal(t, hasher.Compute(string(body)), current.hash)
	require.Equal(t, []byte("ordinary scope"), scope)
	require.Equal(t, hasher.Compute("ordinary measurement digest"), digest)
	require.Equal(t, []byte("ordinary identifier"), reference.ID)
	require.Equal(t, []byte("ordinary opaque manifest material"), manifest)
}

// Ordinary detached data API argument handling. No CEB is installed and no
// policy, current-state capability, transaction or supply path is invoked.
func TestQualF6OrdinarySupplyManifestDataArguments(t *testing.T) {
	token := []byte("ordinary-data")
	hasher := blake2b.NewBlake2b()
	digest := hasher.Compute("ordinary detached context")
	view := lifecycleReadView{token: token, cebEpoch: 1, cebHash: digest}
	control := HolderAppliedPlaneBinding{Token: token, CEBEpoch: 1, CEBHash: digest}

	// A caller without a detached source object has no data projection.
	data, err := readNativeInitialSupplyProfileBinding(nil, nil, view, control, nil, nil)
	require.ErrorIs(t, err, errSupplyAccounting)
	require.Equal(t, nativeInitialSupplyProfileBinding{}, data)

	// A detached identity alone is not an available body or material. The
	// underlying read-data API's existing error is preserved.
	current := &currentLocalView{
		owner: &currentLocalDependencies{codec: &registrationRecords{hasher: hasher}},
		token: token, epoch: view.cebEpoch, hash: digest,
	}
	data, err = readNativeInitialSupplyProfileBinding(current, nil, view, control, nil, nil)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.Equal(t, nativeInitialSupplyProfileBinding{}, data)
}
