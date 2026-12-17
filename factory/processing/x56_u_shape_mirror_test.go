package processing

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon/drwaBuilders"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Public U fixture only: no private roster key, signer or authorization
// signature is committed. The factory mirror generates its own test keys.
func x56UFinalInputs(t *testing.T) x70A1FinalPublic {
	t.Helper()
	var out x70A1FinalPublic
	out.G6 = x70A1PinnedBytes(t, "x56_u_initial_programme.bin", "a355d6175ca234b673cce3f1f91201c308d50a2ab5cef1777eb417c933c79336")
	out.Intent = x70A1PinnedBytes(t, "x56_u_intent_body.bin", "20d8101d0e9f8e3178b5a638ebcb8068c4c2bc2edc42a8489db82d8a9de30241")
	out.Creator = x70A1PinnedBytes(t, "x56_u_creator_body.bin", "e4e580b52fcb80e1d853e8624f86e88cf9da475fc1d05ae7c0f14579ef231dff")
	out.Decision = x70A1PinnedBytes(t, "x56_u_decision_body.bin", "81dd10e4026f7fb37e36671ee27ccf2e1ab90951d376b7eac5b207d7a4b0fb40")
	out.IntentFields, out.CreatorFields = x70A1Fields(t, out.Intent), x70A1Fields(t, out.Creator)
	out.DecisionFields = x70A1Fields(t, out.Decision)
	require.Len(t, out.IntentFields, 16)
	require.Len(t, out.CreatorFields, 6)
	require.Len(t, out.DecisionFields, 6)
	out.ProposedBodies = x70A1Fields(t, out.IntentFields[11])
	require.Len(t, out.ProposedBodies, 2)
	identityRaw := x70A1PinnedBytes(t, "x56_u_deployment_identity.bin", "31e146354f4236a5f08ba7e067f0e0d53f1d670bf601a58dd1039c1472ab0516")
	parts := x70A1Fields(t, identityRaw)
	require.Len(t, parts, 6)
	require.Len(t, parts[2], 4)
	pin := sha256.Sum256(identityRaw)
	var err error
	out.Identity, err = drwa.DecodeDeploymentIdentity(identityRaw, pin[:], parts[1], binary.BigEndian.Uint32(parts[2]),
		drwa.DeploymentIdentityBounds{Bytes: 4096, ChainIDBytes: 64, HeaderBytes: 2048},
		&marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b())
	require.NoError(t, err)
	flags := [10]byte{1: 1}
	out.CreationProfile = drwaBuilders.CreationProfile(out.Identity.Domain(), drwa.ReservedManagerAddress(),
		out.CreatorFields[1], flags)
	out.ProfileFields = x70A1Fields(t, out.CreationProfile)
	require.Len(t, out.ProfileFields, 14)
	profileHash := blake2b.NewBlake2b().Compute(string(out.CreationProfile))
	require.True(t, bytes.Equal(profileHash, out.CreatorFields[2]))
	require.True(t, bytes.Equal(profileHash, out.IntentFields[5]))
	return out
}

func x56UProposedMirror(t *testing.T, selected [][]byte, owner, programme []byte,
	admissionMembers, paMembers [][]byte, admissionRole, paRole []byte) ([][]byte, []byte) {
	t.Helper()
	proposed := make([][]byte, len(selected))
	var pa []byte
	for i, raw := range selected {
		fields := x70A1Fields(t, raw)
		require.Len(t, fields, 9)
		scope := x70A1Fields(t, fields[6])
		require.Len(t, scope, 3)
		var members [][]byte
		switch {
		case bytes.Equal(scope[0], admissionRole):
			members = admissionMembers
		case bytes.Equal(scope[0], paRole):
			members = paMembers
		default:
			t.Fatalf("unselected U proposed authority role %d", i)
		}
		proposed[i] = drwaBuilders.SetBody(fields[1], binary.BigEndian.Uint64(fields[2]), 3, members, scope[0], owner, programme)
		x70A1AssertSetShape(t, raw, proposed[i])
		if bytes.Equal(scope[0], paRole) {
			pa = proposed[i]
		}
	}
	require.NotEmpty(t, pa)
	return proposed, pa
}

func TestX56UPublicShapeFixture(t *testing.T) {
	final := x56UFinalInputs(t)
	limits, _, programme := x70A1ProfileFromExpected(t,
		"testdata/x56_u_measurement_profile.json", "c32d1795e2a77775003d683870672f51407285be08e1d0daa7e6ab4e1a1c1f39",
		"synthetic-sp2-03-programme-1")
	require.Equal(t, programme, x70A1Fields(t, final.G6)[2])
	require.Equal(t, 931, len(final.G6))
	require.Equal(t, 1, limits.Files)
}

func TestX56UExactShapeFourStepR2(t *testing.T) {
	for stop := 1; stop <= 4; stop++ {
		t.Run(string(rune('A'+stop-1)), func(t *testing.T) { x56URunMirrorMode(t, stop, false) })
	}
}

func TestX56UExactShapeUnderfundedRefuses(t *testing.T) {
	for stop := 1; stop <= 4; stop++ {
		t.Run(string(rune('A'+stop-1)), func(t *testing.T) { x56URunMirrorMode(t, stop, true) })
	}
}

// Maximum admitted roster work uses all five eligible signatures on the same
// U public fields and the installed source-to-metachain-to-callback route.
func TestX56UMaximumProofFourStepR2(t *testing.T) {
	for stop := 1; stop <= 4; stop++ {
		t.Run(string(rune('A'+stop-1)), func(t *testing.T) {
			x70A1RunMirrorSelected(t, true, stop, true, true, false, false, true)
		})
	}
}

// Each hostile case corrupts the final signature after all preceding state
// and proofs are valid, and checks that the native user root stays unchanged.
func TestX56ULateHostileFourStepR2(t *testing.T) {
	for stop := 1; stop <= 4; stop++ {
		t.Run(string(rune('A'+stop-1)), func(t *testing.T) {
			x70A1RunMirrorSelected(t, true, stop, true, true, false, true, true)
		})
	}
}

// The per-original ceiling is MaxGasLimitPerTx at epoch 2. Source argument
// caps are deliberately wider than the exact successful five-proof calls.
func TestX56UMaximumSourceWidthsFitEpoch2PerTx(t *testing.T) {
	limits, prices, _ := x70A1ProfileFromExpected(t,
		"testdata/x56_u_measurement_profile.json",
		"c32d1795e2a77775003d683870672f51407285be08e1d0daa7e6ab4e1a1c1f39",
		"synthetic-sp2-03-programme-1")
	require.Equal(t, 4096, limits.RecordBytes)
	for _, row := range []struct {
		name, function string
		args, bytes    int
		reserve        uint64
	}{
		{"01A", vm.DRWAProgrammeEnrolmentFunction, 4, 4 * limits.RecordBytes, prices["enrol"]},
		{"01B", vm.DRWAAdmissionDecisionFunction, 6, 6 * limits.RecordBytes, prices["admit"]},
		{"01C", vm.DRWABootstrapIntentFunction, 2, 2 * limits.RecordBytes, prices["intent"]},
		{"01D", vm.DRWARegistrationFunction, 3, 32 + 2*limits.RecordBytes, prices["register"]},
	} {
		t.Run(row.name, func(t *testing.T) {
			callBytes := len(row.function) + row.args + 2*row.bytes
			guarded := row.reserve + 100_000 + 1_500*uint64(callBytes)
			require.Less(t, guarded, uint64(600_000_000))
			t.Logf("X56_U_GUARDED_SOURCE step=%s call_bytes=%d gas_limit=%d cap=600000000", row.name, callBytes, guarded)
		})
	}
}

// The ordinary ESDT contract accepts at most a 20-byte name and 10-byte
// ticker; these are the widest mutable creation fields in U's fixed profile.
func TestX56UWidestNameTickerFiveProofRegistrationR2(t *testing.T) {
	x70A1RunMirrorSelected(t, true, 4, true, true, false, false, true, true)
}

func TestX56UWidestNameTickerLateRegistrationRefusalR2(t *testing.T) {
	x70A1RunMirrorSelected(t, true, 4, true, true, false, true, true, true)
}
