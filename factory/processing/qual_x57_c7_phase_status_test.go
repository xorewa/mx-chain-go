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

// SYNTHETIC — localnet/in-process only; no authentic-source credit (entry
// 296). Keys are derived in memory from the already ADMITted public labels;
// no signer material is stored. This is a component proof, not a fresh owner
// appointment or an OP04 current-status assertion.
func TestX57C7PhaseBoundStatusRejectsEveryChangedPremise(t *testing.T) {
	bundleRaw, err := os.ReadFile("testdata/x57_c7_approved_joined_bundle.json")
	require.NoError(t, err)
	bundle, err := c7DecodeBundle(bundleRaw)
	require.NoError(t, err)
	supplier := ed25519.NewKeyFromSeed(sumX57C7Label([]byte("DRWA/C7-APPOINTMENT/SYNTHETIC-SUPPLIER/v1")))
	custodian := ed25519.NewKeyFromSeed(sumX57C7Label([]byte("DRWA/C7-18/SYNTHETIC-PUBLIC-KEYSETS/v1\x00R10\x00\x04")))
	require.Equal(t, "b2d09360f28fcde307036780771737b6c8ebd35ac2e79ec06ed9bcd402d382e2", hex.EncodeToString(supplier.Public().(ed25519.PublicKey)))
	require.Equal(t, "d88cfa1a4c99209ac249fde64e4447adb59e6b43b9ee83d1350fdc6118fceb83", hex.EncodeToString(custodian.Public().(ed25519.PublicKey)))
	header := sha256.Sum256([]byte("SYNTHETIC Round49 component header"))
	expected := c7PhaseStatusExpectation{bundlePin: sha256.Sum256(bundleRaw), binding: bundle.CEB.Binding,
		phase: "ADMISSION", headerHash: header[:], headerTime: 1000, maxLifetime: 200,
		memberKey: custodian.Public().(ed25519.PublicKey), memberIndex: 4,
		supplierKey: supplier.Public().(ed25519.PublicKey), custodianKey: custodian.Public().(ed25519.PublicKey)}
	base := c7PhaseStatusPayload{Tag: c7PhaseStatusTag, Binding: bundle.CEB.Binding,
		BundleSHA256: hex.EncodeToString(expected.bundlePin[:]), RosterRole: "Program Recovery Authority (PR)",
		MemberKey: expected.memberKey, MemberIndex: 4, Phase: "ADMISSION", HeaderHash: header[:],
		ObservedAt: 1000, NotBefore: 900, NotAfter: 1100, Eligible: true, Available: true,
		Custody: true, NotRevoked: true,
		SupplierController:  bundle.Appointment.Supplier.ControllerID,
		CustodianController: bundle.Appointment.Custodian.ControllerID}
	sign := func(payload c7PhaseStatusPayload, supplierKey, custodianKey ed25519.PrivateKey) ([]byte, [32]byte) {
		body, e := json.Marshal(payload)
		require.NoError(t, e)
		envelope := c7PhaseStatusEnvelope{Payload: body,
			SupplierPublic: supplierKey.Public().(ed25519.PublicKey), CustodianPublic: custodianKey.Public().(ed25519.PublicKey),
			SupplierSignature: ed25519.Sign(supplierKey, body), CustodianSignature: ed25519.Sign(custodianKey, body)}
		raw, e := json.Marshal(envelope)
		require.NoError(t, e)
		return raw, sha256.Sum256(raw)
	}
	raw, pin := sign(base, supplier, custodian)
	require.NoError(t, verifyC7PhaseBoundStatus(raw, pin, bundle, expected, 4096))
	foreignBundle := *bundle
	foreignBundle.Kind = "foreign"
	require.ErrorIs(t, verifyC7PhaseBoundStatus(raw, pin, &foreignBundle, expected, 4096), ErrC7BundleTrust,
		"a signed status cannot bind a changed bundle")
	startupDigest, err := hex.DecodeString(c7ApprovedSyntheticPayloadSHA)
	require.NoError(t, err)
	var digest [32]byte
	copy(digest[:], startupDigest)
	selected := &expiredSyntheticC7AppointmentVerifier{phaseStatus: &c7PhaseStatusSelection{
		raw: raw, pin: pin, expected: expected, maxBytes: 4096}}
	err = selected.VerifyC7Bundle(bundle, C7BundleRawPin{Raw: bundleRaw, SHA256: expected.bundlePin},
		&config.DRWAInitialProgrammeStartup{RecordDigest: digest})
	require.ErrorIs(t, err, ErrC7BundleTrust)
	require.ErrorContains(t, err, "appointment process expired", "a valid new record cannot renew owner-303 authority")
	_, err = selected.C7MetachainInception(bundle, nil)
	require.ErrorIs(t, err, ErrC7BundleTrust)
	_, err = selected.C7ShardEffectivity(bundle, 0, nil)
	require.ErrorIs(t, err, ErrC7BundleTrust)
	for name, change := range map[string]func(*c7PhaseStatusPayload){
		"foreign token":          func(p *c7PhaseStatusPayload) { p.Binding.TokenID = []byte("TOKEN-foreign") },
		"foreign intent":         func(p *c7PhaseStatusPayload) { p.Binding.IntentID = bytes.Repeat([]byte{1}, len(p.Binding.IntentID)) },
		"foreign CEB":            func(p *c7PhaseStatusPayload) { p.Binding.CEBHash = bytes.Repeat([]byte{2}, len(p.Binding.CEBHash)) },
		"foreign bundle pin":     func(p *c7PhaseStatusPayload) { p.BundleSHA256 = hex.EncodeToString(bytes.Repeat([]byte{3}, 32)) },
		"wrong set":              func(p *c7PhaseStatusPayload) { p.Binding.RosterSetID = "foreign" },
		"wrong version":          func(p *c7PhaseStatusPayload) { p.Binding.RosterVersion++ },
		"wrong member":           func(p *c7PhaseStatusPayload) { p.MemberKey = bytes.Repeat([]byte{4}, 32) },
		"wrong index":            func(p *c7PhaseStatusPayload) { p.MemberIndex++ },
		"wrong role":             func(p *c7PhaseStatusPayload) { p.RosterRole = "foreign" },
		"wrong phase":            func(p *c7PhaseStatusPayload) { p.Phase = "START" },
		"foreign header":         func(p *c7PhaseStatusPayload) { p.HeaderHash = bytes.Repeat([]byte{5}, 32) },
		"stale":                  func(p *c7PhaseStatusPayload) { p.NotAfter = 999 },
		"future":                 func(p *c7PhaseStatusPayload) { p.NotBefore = 1001 },
		"wrong observation time": func(p *c7PhaseStatusPayload) { p.ObservedAt = 999 },
		"ineligible":             func(p *c7PhaseStatusPayload) { p.Eligible = false },
		"unavailable":            func(p *c7PhaseStatusPayload) { p.Available = false },
		"no custody":             func(p *c7PhaseStatusPayload) { p.Custody = false },
		"revoked":                func(p *c7PhaseStatusPayload) { p.NotRevoked = false },
		"shared controller":      func(p *c7PhaseStatusPayload) { p.CustodianController = p.SupplierController },
		"foreign controller":     func(p *c7PhaseStatusPayload) { p.SupplierController = "foreign" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := base
			changed.Binding.TokenID = bytes.Clone(base.Binding.TokenID)
			changed.Binding.IntentID = bytes.Clone(base.Binding.IntentID)
			changed.Binding.CEBHash = bytes.Clone(base.Binding.CEBHash)
			change(&changed)
			variant, variantPin := sign(changed, supplier, custodian)
			require.ErrorIs(t, verifyC7PhaseBoundStatus(variant, variantPin, bundle, expected, 4096), ErrC7BundleTrust)
		})
	}
	other := ed25519.NewKeyFromSeed(sumX57C7Label([]byte("SYNTHETIC other signer")))
	variant, variantPin := sign(base, other, custodian)
	require.ErrorIs(t, verifyC7PhaseBoundStatus(variant, variantPin, bundle, expected, 4096), ErrC7BundleTrust)
	variant, variantPin = sign(base, supplier, other)
	require.ErrorIs(t, verifyC7PhaseBoundStatus(variant, variantPin, bundle, expected, 4096), ErrC7BundleTrust)
	var signed c7PhaseStatusEnvelope
	require.NoError(t, json.Unmarshal(raw, &signed))
	signed.SupplierSignature = bytes.Clone(signed.SupplierSignature)
	signed.SupplierSignature[0] ^= 1
	badSupplierSignature, err := json.Marshal(signed)
	require.NoError(t, err)
	require.ErrorIs(t, verifyC7PhaseBoundStatus(badSupplierSignature, sha256.Sum256(badSupplierSignature), bundle, expected, 4096), ErrC7BundleTrust)
	require.NoError(t, json.Unmarshal(raw, &signed))
	signed.CustodianSignature = bytes.Clone(signed.CustodianSignature)
	signed.CustodianSignature[0] ^= 1
	badCustodianSignature, err := json.Marshal(signed)
	require.NoError(t, err)
	require.ErrorIs(t, verifyC7PhaseBoundStatus(badCustodianSignature, sha256.Sum256(badCustodianSignature), bundle, expected, 4096), ErrC7BundleTrust)
	variant = append(bytes.Clone(raw), '\n')
	require.ErrorIs(t, verifyC7PhaseBoundStatus(variant, sha256.Sum256(variant), bundle, expected, 4096), ErrC7BundleTrust)
	unknown := append(bytes.Clone(raw[:len(raw)-1]), []byte(`,"unknown":true}`)...)
	require.ErrorIs(t, verifyC7PhaseBoundStatus(unknown, sha256.Sum256(unknown), bundle, expected, 4096), ErrC7BundleTrust)
	var decoded c7PhaseStatusEnvelope
	require.NoError(t, json.Unmarshal(raw, &decoded))
	duplicate := append(bytes.Clone(raw[:len(raw)-1]), []byte(`,"payload":`+string(decoded.Payload)+`}`)...)
	require.ErrorIs(t, verifyC7PhaseBoundStatus(duplicate, sha256.Sum256(duplicate), bundle, expected, 4096), ErrC7BundleTrust)
	require.ErrorIs(t, verifyC7PhaseBoundStatus(raw, sha256.Sum256([]byte("wrong pin")), bundle, expected, 4096), ErrC7BundleTrust)
	malformedEnvelope := []byte("{")
	require.ErrorIs(t, verifyC7PhaseBoundStatus(malformedEnvelope, sha256.Sum256(malformedEnvelope), bundle, expected, 4096),
		ErrC7BundleTrust, "a pinned but malformed envelope is still refused")
	malformedPayload := []byte(`"wrong type"`)
	broken := c7PhaseStatusEnvelope{Payload: malformedPayload,
		SupplierPublic: supplier.Public().(ed25519.PublicKey), CustodianPublic: custodian.Public().(ed25519.PublicKey),
		SupplierSignature: ed25519.Sign(supplier, malformedPayload), CustodianSignature: ed25519.Sign(custodian, malformedPayload)}
	brokenRaw, err := json.Marshal(broken)
	require.NoError(t, err)
	require.ErrorIs(t, verifyC7PhaseBoundStatus(brokenRaw, sha256.Sum256(brokenRaw), bundle, expected, 4096),
		ErrC7BundleTrust, "authentic signatures cannot turn malformed payload into status")
	wrongNativeHeader := expected
	wrongNativeHeader.headerHash = bytes.Repeat([]byte{6}, 32)
	require.ErrorIs(t, verifyC7PhaseBoundStatus(raw, pin, bundle, wrongNativeHeader, 4096), ErrC7BundleTrust)
	stale := base
	stale.NotAfter = 999
	staleRaw, stalePin := sign(stale, supplier, custodian)
	selected.phaseStatus.raw, selected.phaseStatus.pin = staleRaw, stalePin
	err = selected.VerifyC7Bundle(bundle, C7BundleRawPin{Raw: bundleRaw, SHA256: expected.bundlePin},
		&config.DRWAInitialProgrammeStartup{RecordDigest: digest})
	require.ErrorIs(t, err, ErrC7BundleTrust)
	require.ErrorContains(t, err, "phase-bound C7 status mismatch")
}

func sumX57C7Label(label []byte) []byte {
	sum := sha256.Sum256(label)
	return sum[:]
}
