package processing

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/config"
)

// V1b: the only C7 source the node binary can construct
// (cmd/node/drwaC7Bundle.go:33: NewPinnedC7BundleSources with
// NewCurrentC7PhaseBoundVerifier) is never admitted, so no production node
// binds a C7 inception to the activation ingress:
//   - admitDRWAC7Sources (drwaC7Binding.go:25-46) calls VerifyC7Appointment,
//     which the CLI verifier refuses for the exact approved bundle (its
//     native and appointed readers are nil: drwaC7CurrentPhaseVerifier.go:119);
//     the processing factory's constructor then fails (processComponents.go:450).
//   - without admitted sources there is no inception owner: C7MetachainInception
//     refuses (drwaC7Bundle.go:347-350), so bindDRWAC7Metachain cannot bind one.
//   - the private-producer graph needs admitted sources too
//     (processComponents.go:453-456) and no production caller supplies it
//     (only NewNodeRunnerWithDRWAC7PrivateInputs, called with nil by main.go:166).
//
// With no sources, RequireNativeInception is false (drwaActivationIngress.go:90)
// and the activation skips the inception (activationIngress.go:237).
func TestQualV1bTheCLIsC7SourcesNeverBindAnActivationInception(t *testing.T) {
	raw, err := os.ReadFile("testdata/x57_c7_approved_joined_bundle.json")
	require.NoError(t, err)
	pin := sha256.Sum256(raw)
	sources, err := NewPinnedC7BundleSources(raw, pin, NewCurrentC7PhaseBoundVerifier())
	require.NoError(t, err)
	digest, err := hex.DecodeString(c7ApprovedSyntheticPayloadSHA)
	require.NoError(t, err)
	var record [32]byte
	copy(record[:], digest)
	startup := &config.DRWAInitialProgrammeStartup{RecordDigest: record}

	_, err = sources.C7MetachainInception(nil)
	require.ErrorIs(t, err, ErrC7BundleTrust, "no inception owner before admission")
	err = sources.VerifyC7Appointment(startup)
	require.ErrorIs(t, err, ErrC7BundleTrust, "the CLI's sources are never admitted")
	_, err = sources.C7MetachainInception(nil)
	require.ErrorIs(t, err, ErrC7BundleTrust, "and still no inception owner after the refused admission")
}
