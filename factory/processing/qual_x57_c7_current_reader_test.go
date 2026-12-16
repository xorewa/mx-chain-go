package processing

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/stretchr/testify/require"
)

type x57C7NativeReader struct {
	current *c7NativePhase
	err     error
}

func (r *x57C7NativeReader) ReadCurrentC7(*C7Bundle) (*c7NativePhase, error) {
	return r.current, r.err
}

type x57C7StatusReader struct {
	current *c7AppointedPhaseStatus
	err     error
	mutate  func(*C7Bundle)
}

func (r *x57C7StatusReader) ReadCurrentC7Status(bundle *C7Bundle) (*c7AppointedPhaseStatus, error) {
	if r.mutate != nil {
		r.mutate(bundle)
	}
	return r.current, r.err
}

// SYNTHETIC — localnet/in-process only; no authentic-source credit (entry 296).
// The old appointment and a pinned bundle cannot supply current custody.
func TestX57C7CurrentSelectorRefusesWithoutCurrentAuthority(t *testing.T) {
	raw, err := os.ReadFile("testdata/x57_c7_approved_joined_bundle.json")
	require.NoError(t, err)
	bundle, err := c7DecodeBundle(raw)
	require.NoError(t, err)
	var absentNative *c7NativeSetupCurrentReader
	_, err = absentNative.ReadCurrentC7(bundle)
	require.ErrorIs(t, err, ErrC7BundleTrust)
	_, err = (&c7NativeSetupCurrentReader{}).ReadCurrentC7(bundle)
	require.ErrorIs(t, err, ErrC7BundleTrust)
	verifier := NewCurrentC7PhaseBoundVerifier()
	require.NotNil(t, verifier)
	require.False(t, verifier.IsInterfaceNil())
	digest := sha256.Sum256(raw)
	var startupDigest [32]byte
	decoded, err := hex.DecodeString(c7ApprovedSyntheticPayloadSHA)
	require.NoError(t, err)
	copy(startupDigest[:], decoded)
	err = verifier.VerifyC7Bundle(bundle, C7BundleRawPin{Raw: raw, SHA256: digest},
		&config.DRWAInitialProgrammeStartup{RecordDigest: startupDigest})
	require.ErrorIs(t, err, ErrC7BundleTrust)
	require.ErrorContains(t, err, "current custody authority unavailable")
	_, err = verifier.C7MetachainInception(bundle, nil)
	require.ErrorIs(t, err, ErrC7BundleTrust)
	_, err = verifier.C7ShardEffectivity(bundle, 0, nil)
	require.ErrorIs(t, err, ErrC7BundleTrust)
}

// These synthetic component readers model separate installed native and
// appointed sources. The production CLI supplies neither until A2-011 and
// BA-031 bind an actual current status and fresh authority.
func TestX57C7CurrentSelectorJoinsIndependentPremises(t *testing.T) {
	raw, err := os.ReadFile("testdata/x57_c7_approved_joined_bundle.json")
	require.NoError(t, err)
	bundle, err := c7DecodeBundle(raw)
	require.NoError(t, err)
	bundlePin := sha256.Sum256(raw)
	digest, err := hex.DecodeString(c7ApprovedSyntheticPayloadSHA)
	require.NoError(t, err)
	var startupDigest [32]byte
	copy(startupDigest[:], digest)
	startup := &config.DRWAInitialProgrammeStartup{RecordDigest: startupDigest}
	supplier := ed25519.NewKeyFromSeed(sumX57C7Label([]byte("DRWA/C7-APPOINTMENT/SYNTHETIC-SUPPLIER/v1")))
	custodian := ed25519.NewKeyFromSeed(sumX57C7Label([]byte("DRWA/C7-18/SYNTHETIC-PUBLIC-KEYSETS/v1\x00R10\x00\x04")))
	header := sha256.Sum256([]byte("SYNTHETIC A2 component evaluated header"))
	cloneBinding := func() C7BundleBinding {
		b := bundle.CEB.Binding
		b.TokenID, b.IntentID, b.CEBHash = bytes.Clone(b.TokenID), bytes.Clone(b.IntentID), bytes.Clone(b.CEBHash)
		return b
	}
	native := &x57C7NativeReader{current: &c7NativePhase{binding: cloneBinding(),
		role: "Program Recovery Authority (PR)", memberKey: custodian.Public().(ed25519.PublicKey),
		memberIndex: 4, phase: "ADMISSION", headerHash: header[:], headerTime: 1000}}
	payload := c7PhaseStatusPayload{Tag: c7PhaseStatusTag, Binding: bundle.CEB.Binding,
		BundleSHA256: hex.EncodeToString(bundlePin[:]), RosterRole: native.current.role,
		MemberKey: native.current.memberKey, MemberIndex: native.current.memberIndex,
		Phase: native.current.phase, HeaderHash: header[:], ObservedAt: 1000,
		NotBefore: 900, NotAfter: 1100, Eligible: true, Available: true, Custody: true, NotRevoked: true,
		SupplierController:  bundle.Appointment.Supplier.ControllerID,
		CustodianController: bundle.Appointment.Custodian.ControllerID}
	makeStatus := func(p c7PhaseStatusPayload) *c7AppointedPhaseStatus {
		body, e := json.Marshal(p)
		require.NoError(t, e)
		wire, e := json.Marshal(c7PhaseStatusEnvelope{Payload: body,
			SupplierPublic: supplier.Public().(ed25519.PublicKey), CustodianPublic: custodian.Public().(ed25519.PublicKey),
			SupplierSignature: ed25519.Sign(supplier, body), CustodianSignature: ed25519.Sign(custodian, body)})
		require.NoError(t, e)
		return &c7AppointedPhaseStatus{raw: wire, pin: sha256.Sum256(wire), appointedBundlePin: bundlePin,
			maxBytes: 4096, maxLifetime: 200,
			supplierKey: supplier.Public().(ed25519.PublicKey), custodianKey: custodian.Public().(ed25519.PublicKey)}
	}
	appointed := &x57C7StatusReader{current: makeStatus(payload)}
	selected := &currentC7PhaseBoundVerifier{native: native, appointed: appointed}
	verify := func() error {
		return selected.VerifyC7Bundle(bundle, C7BundleRawPin{Raw: raw, SHA256: bundlePin}, startup)
	}
	require.NoError(t, verify())
	foreignStartup := *startup
	foreignStartup.RecordDigest[0] ^= 1
	require.ErrorContains(t, selected.VerifyC7Bundle(bundle,
		C7BundleRawPin{Raw: raw, SHA256: bundlePin}, &foreignStartup),
		"pinned bundle or startup mismatch")
	changedBundle := *bundle
	changedBundle.CEB.Binding.TokenID = bytes.Clone(bundle.CEB.Binding.TokenID)
	changedBundle.CEB.Binding.TokenID[0] ^= 1
	require.ErrorContains(t, selected.VerifyC7Bundle(&changedBundle,
		C7BundleRawPin{Raw: raw, SHA256: bundlePin}, startup),
		"noncanonical or changed bundle")
	noncanonical := append(bytes.Clone(raw), '\n')
	require.ErrorIs(t, selected.VerifyC7Bundle(bundle,
		C7BundleRawPin{Raw: noncanonical, SHA256: sha256.Sum256(noncanonical)}, startup), ErrC7BundleTrust)
	for name, change := range map[string]func(){
		"foreign native token":  func() { native.current.binding.TokenID = []byte("foreign") },
		"wrong native purpose":  func() { native.current.role = "another purpose" },
		"foreign native header": func() { native.current.headerHash = bytes.Repeat([]byte{7}, 32) },
		"wrong native index":    func() { native.current.memberIndex++ },
		"unappointed bundle":    func() { appointed.current.appointedBundlePin = sha256.Sum256([]byte("foreign")) },
		"revoked":               func() { p := payload; p.NotRevoked = false; appointed.current = makeStatus(p) },
		"expired":               func() { p := payload; p.NotAfter = 999; appointed.current = makeStatus(p) },
		"shared controller":     func() { p := payload; p.CustodianController = p.SupplierController; appointed.current = makeStatus(p) },
	} {
		t.Run(name, func(t *testing.T) {
			native.current = &c7NativePhase{binding: cloneBinding(),
				role: "Program Recovery Authority (PR)", memberKey: custodian.Public().(ed25519.PublicKey),
				memberIndex: 4, phase: "ADMISSION", headerHash: header[:], headerTime: 1000}
			appointed.current = makeStatus(payload)
			change()
			require.ErrorIs(t, verify(), ErrC7BundleTrust)
		})
	}
	native.current = nil
	require.ErrorIs(t, verify(), ErrC7BundleTrust)
	native.current = &c7NativePhase{binding: cloneBinding(), role: "Program Recovery Authority (PR)",
		memberKey: custodian.Public().(ed25519.PublicKey), memberIndex: 4,
		phase: "ADMISSION", headerHash: header[:], headerTime: 1000}
	appointed.current = nil
	require.ErrorIs(t, verify(), ErrC7BundleTrust)
	appointed.current = makeStatus(payload)
	appointed.mutate = func(b *C7Bundle) { b.CEB.Binding.TokenID = []byte("foreign-after-native-read") }
	require.ErrorIs(t, verify(), ErrC7BundleTrust)
	appointed.mutate = nil
}
