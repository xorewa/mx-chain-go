package processing

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/config"
	factoryCore "github.com/multiversx/mx-chain-go/factory/core"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
)

// SYNTHETIC-TEST only. The generated test key is not an appointment, a
// production trust anchor or evidence of a native CEB certificate.
type x39SignedClaim struct {
	Name      string `json:"name"`
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

func TestQualX39C7FactoryCallsConfiguredBundleProvider(t *testing.T) {
	const selected = "DRWAEnforcementEnableEpoch = 12\n[DRWASyntheticLifecycle]\n" +
		"ClassifiedSyntheticQualification = true\nRequireC7Inception = true\n" +
		"MaxCertificateValidityMilliseconds = 100\nActivationGas = 1\n" +
		"ActionTotalCapacity = 4\nActionOrdinaryCapacity = 2\nActionProtectedCapacity = 2\n"
	path := filepath.Join(t.TempDir(), "c7.toml")
	require.NoError(t, os.WriteFile(path, []byte(selected), 0600))
	candidate, err := factoryCore.NewDRWAConfigurationCandidateFromPinnedOverlay(
		qualS1EffectiveConfigs(t), path, sha256.Sum256([]byte(selected)), int64(len(selected)),
		factoryCore.DRWAConfigurationSupport{RelayedV3: true})
	require.NoError(t, err)
	node := qualSP238IngressNode(t, true)
	node.pcf.drwaConfigurationCandidate = candidate
	node.pcf.configureDRWASyntheticLifecycle()
	bundle, startup, _ := x39SyntheticBundle(t)
	bundle.Kind = "C7"
	node.pcf.drwaInitialProgrammeStartup.RecordDigest = startup.RecordDigest
	raw, _, err := BuildC7Bundle(bundle)
	require.NoError(t, err)
	sources, err := NewC7BundleSources(raw, nil)
	require.NoError(t, err)
	err = node.pcf.admitDRWAC7Sources(sources)
	require.ErrorIs(t, err, ErrC7BundleTrust)
	require.ErrorContains(t, err, "F09-16 appointment verification")
	require.Nil(t, node.pcf.drwaC7Sources)
}

type x39BundleVerifier struct {
	public   ed25519.PublicKey
	verified int
}

func (v *x39BundleVerifier) IsInterfaceNil() bool { return v == nil }

func (v *x39BundleVerifier) VerifyC7Bundle(b *C7Bundle, raw C7BundleRawPin, _ *config.DRWAInitialProgrammeStartup) error {
	if raw.SHA256 == [32]byte{} || sha256.Sum256(raw.Raw) != raw.SHA256 {
		return errors.New("SYNTHETIC-TEST exact raw pin refused")
	}
	cebHash := sha256.Sum256(b.CEB.Body.Data) // SYNTHETIC-TEST hash, not the native CEB algorithm
	if !bytes.Equal(b.CEB.Binding.CEBHash, cebHash[:]) {
		return errors.New("SYNTHETIC-TEST CEB hash refused")
	}
	for _, item := range []struct {
		name string
		a    C7BundleArtifact
	}{
		{"appointment", b.Appointment.Evidence}, {"activation", b.Activation.Evidence},
		{"ceb-body", b.CEB.Body}, {"ceb-certificates", b.CEB.Certificates},
		{"ceb-materials", b.CEB.Materials}, {"prepared", b.Inception.Prepared},
		{"recovery", b.Inception.Recovery}, {"funding", b.Funding.Evidence},
		{"root", b.Root.Evidence},
	} {
		var claim x39SignedClaim
		if json.Unmarshal(item.a.Data, &claim) != nil || claim.Name != item.name ||
			!ed25519.Verify(v.public, append([]byte(item.name+":"), claim.Payload...), claim.Signature) {
			return errors.New("SYNTHETIC-TEST signature refused")
		}
		v.verified++
	}
	return nil
}

func (*x39BundleVerifier) C7MetachainInception(*C7Bundle, *drwa.SetupOperations) (drwa.NativeSetupInceptionLeaseOwner, error) {
	return nil, drwa.ErrNativeC7Binding
}

func (*x39BundleVerifier) C7ShardEffectivity(*C7Bundle, uint32, state.AccountsAdapter) (drwa.RootEffectivityReader, error) {
	return nil, drwa.ErrRootEffectivity
}

func x39SyntheticBundle(t *testing.T) (C7Bundle, *config.DRWAInitialProgrammeStartup, *x39BundleVerifier) {
	t.Helper()
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	sign := func(name string) C7BundleArtifact {
		payload := []byte("SYNTHETIC-TEST/" + name)
		claim := x39SignedClaim{Name: name, Payload: payload,
			Signature: ed25519.Sign(private, append([]byte(name+":"), payload...))}
		raw, marshalErr := json.Marshal(claim)
		require.NoError(t, marshalErr)
		return C7BundleArtifact{Data: raw}
	}
	startupHash := sha256.Sum256([]byte("SYNTHETIC-TEST startup identity"))
	cebBody := sign("ceb-body")
	cebHash := sha256.Sum256(cebBody.Data)
	bind := C7BundleBinding{TokenID: []byte("SYNTHETIC-TEST token"), IntentID: []byte("SYNTHETIC-TEST intent"),
		CEBHash: cebHash[:], RosterSetID: "SYNTHETIC-TEST roster", RosterVersion: 7}
	bundle := C7Bundle{
		Kind: "SYNTHETIC-TEST", StartupSHA256: hex.EncodeToString(startupHash[:]),
		Appointment: C7BundleAppointment{RosterSetID: bind.RosterSetID, RosterVersion: bind.RosterVersion,
			Supplier: C7BundlePrincipal{SetID: "SYNTHETIC-TEST supplier set", SetVersion: 3,
				MemberID: "supplier", ControllerID: "supplier controller"},
			Custodian: C7BundlePrincipal{SetID: "SYNTHETIC-TEST custody set", SetVersion: 5,
				MemberID: "custodian", ControllerID: "custody controller"}, Evidence: sign("appointment")},
		Activation: C7BundleClaim{Binding: bind, Evidence: sign("activation")},
		CEB: C7BundleCEB{Binding: bind, Body: cebBody,
			Certificates: sign("ceb-certificates"), Materials: sign("ceb-materials")},
		Inception: C7BundleInception{Binding: bind, Prepared: sign("prepared"), Recovery: sign("recovery")},
		Funding:   C7BundleClaim{Binding: bind, Evidence: sign("funding")},
		Root:      C7BundleRoot{Binding: bind, SetID: "SYNTHETIC-TEST root set", SetVersion: 4, Evidence: sign("root")},
	}
	return bundle, &config.DRWAInitialProgrammeStartup{RecordDigest: startupHash}, &x39BundleVerifier{public: pub}
}

func TestQualX39C7BundleFailFirstAndSyntheticVerification(t *testing.T) {
	bundle, startup, verifier := x39SyntheticBundle(t)
	raw, digest, err := BuildC7Bundle(bundle)
	require.NoError(t, err)
	require.Equal(t, sha256.Sum256(raw), digest)

	_, err = NewC7BundleSources(nil, nil)
	require.ErrorIs(t, err, ErrC7Bundle)
	_, err = NewC7BundleSources(raw, verifier)
	require.ErrorContains(t, err, "synthetic test bundle prohibited in production")

	t.Run("forged signature with recomputed transport hash", func(t *testing.T) {
		forged := bundle
		forged.Funding.Evidence.Data = []byte(`{"name":"funding","payload":"Zm9yZ2Vk","signature":"Zm9yZ2Vk"}`)
		altered, _, buildErr := BuildC7Bundle(forged)
		require.NoError(t, buildErr)
		sources, sourceErr := newC7BundleSources(altered, verifier, true)
		require.NoError(t, sourceErr)
		require.ErrorIs(t, sources.VerifyC7Appointment(startup), ErrC7BundleTrust)
	})

	t.Run("wrong roster set", func(t *testing.T) {
		wrong := bundle
		wrong.Activation.Binding.RosterSetID = "SYNTHETIC-TEST other set"
		_, _, buildErr := BuildC7Bundle(wrong)
		require.ErrorContains(t, buildErr, "activation wrong token, CEB or set/version")
	})

	t.Run("shared controller", func(t *testing.T) {
		shared := bundle
		shared.Appointment.Custodian.ControllerID = shared.Appointment.Supplier.ControllerID
		_, _, buildErr := BuildC7Bundle(shared)
		require.ErrorContains(t, buildErr, "F09-16 roster or independent custody")
	})

	t.Run("valid synthetic transport and test signatures", func(t *testing.T) {
		verifier.verified = 0
		sources, sourceErr := newC7BundleSources(raw, verifier, true)
		require.NoError(t, sourceErr)
		require.NoError(t, sources.VerifyC7Appointment(startup))
		require.Equal(t, 9, verifier.verified)
		require.ErrorIs(t, func() error {
			_, e := sources.C7MetachainInception(nil)
			return e
		}(), drwa.ErrNativeC7Binding)
	})

	t.Run("production trust unavailable", func(t *testing.T) {
		realMarker := bundle
		realMarker.Kind = "C7"
		candidate, _, buildErr := BuildC7Bundle(realMarker)
		require.NoError(t, buildErr)
		sources, sourceErr := NewC7BundleSources(candidate, nil)
		require.NoError(t, sourceErr)
		require.ErrorIs(t, sources.VerifyC7Appointment(startup), ErrC7BundleTrust)
	})
}

func TestQualX39C7BundleTransportRefusals(t *testing.T) {
	bundle, startup, verifier := x39SyntheticBundle(t)
	valid, _, err := BuildC7Bundle(bundle)
	require.NoError(t, err)
	missingVersion := bytes.Replace(valid, []byte(`"roster_version":7,`), nil, 1)
	_, err = newC7BundleSources(missingVersion, verifier, true)
	require.ErrorContains(t, err, "missing set/version field appointment.roster_version")
	zero := bundle
	zero.Appointment.RosterVersion = 0
	zero.Appointment.Supplier.SetVersion = 0
	zero.Appointment.Custodian.SetVersion = 0
	zero.Activation.Binding.RosterVersion = 0
	zero.CEB.Binding.RosterVersion = 0
	zero.Inception.Binding.RosterVersion = 0
	zero.Funding.Binding.RosterVersion = 0
	zero.Root.Binding.RosterVersion = 0
	zero.Root.SetVersion = 0
	zeroRaw, _, err := BuildC7Bundle(zero)
	require.NoError(t, err)
	_, err = newC7BundleSources(zeroRaw, verifier, true)
	require.NoError(t, err)
	for _, raw := range [][]byte{[]byte(`{`), append(bytes.Clone(valid), []byte(` {}`)...)} {
		_, err = newC7BundleSources(raw, verifier, true)
		require.ErrorIs(t, err, ErrC7Bundle)
	}
	for _, tc := range []struct {
		name   string
		change func(*C7Bundle)
	}{
		{"kind", func(b *C7Bundle) { b.Kind = "unknown" }},
		{"startup", func(b *C7Bundle) { b.StartupSHA256 = "invalid" }},
		{"appointment", func(b *C7Bundle) { b.Appointment.Supplier.MemberID = b.Appointment.Custodian.MemberID }},
		{"ceb binding", func(b *C7Bundle) { b.CEB.Binding.TokenID = nil }},
		{"root set", func(b *C7Bundle) { b.Root.SetID = "" }},
		{"missing artifact", func(b *C7Bundle) { b.Root.Evidence.Data = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := bundle
			tc.change(&candidate)
			_, _, buildErr := BuildC7Bundle(candidate)
			require.ErrorIs(t, buildErr, ErrC7Bundle)
		})
	}
	corrupt := bytes.Clone(valid)
	var decoded C7Bundle
	require.NoError(t, json.Unmarshal(corrupt, &decoded))
	decoded.Root.Evidence.SHA256 = hex.EncodeToString(bytes.Repeat([]byte{0x42}, sha256.Size))
	corrupt, err = json.Marshal(decoded)
	require.NoError(t, err)
	_, err = newC7BundleSources(corrupt, verifier, true)
	require.ErrorContains(t, err, "root digest mismatch")

	sources, err := newC7BundleSources(valid, verifier, true)
	require.NoError(t, err)
	_, err = sources.C7MetachainInception(nil)
	require.ErrorIs(t, err, ErrC7BundleTrust)
	_, err = sources.C7ShardEffectivity(0, nil)
	require.ErrorIs(t, err, ErrC7BundleTrust)
	wrong := *startup
	wrong.RecordDigest = sha256.Sum256([]byte("different SYNTHETIC-TEST startup"))
	require.ErrorContains(t, sources.VerifyC7Appointment(&wrong), "startup identity mismatch")
	require.NoError(t, sources.VerifyC7Appointment(startup))
	_, err = sources.C7ShardEffectivity(0, nil)
	require.ErrorIs(t, err, drwa.ErrRootEffectivity)
}

func TestQualX39C7FactoryExactAdmittedRawPin(t *testing.T) {
	bundle, startup, verifier := x39SyntheticBundle(t)
	bundle.Kind = "C7"
	raw, pin, err := BuildC7Bundle(bundle)
	require.NoError(t, err)
	// A decoded JSON value can be unchanged while its admitted raw bytes differ.
	withNewline := append(bytes.Clone(raw), '\n')
	var first, second C7Bundle
	require.NoError(t, json.Unmarshal(raw, &first))
	require.NoError(t, json.Unmarshal(withNewline, &second))
	require.Equal(t, first, second)
	_, err = NewPinnedC7BundleSources(withNewline, pin, verifier)
	require.ErrorContains(t, err, "admitted raw bundle pin mismatch")
	_, err = NewPinnedC7BundleSources(raw, [32]byte{}, verifier)
	require.ErrorContains(t, err, "admitted raw bundle pin mismatch")

	unpinned, err := NewC7BundleSources(raw, verifier)
	require.NoError(t, err)
	require.ErrorIs(t, unpinned.VerifyC7Appointment(startup), ErrC7BundleTrust)

	pinned, err := NewPinnedC7BundleSources(raw, pin, verifier)
	require.NoError(t, err)
	require.ErrorIs(t, pinned.VerifyC7Appointment(nil), ErrC7Bundle)
	require.NoError(t, pinned.VerifyC7Appointment(startup)) // synthetic signatures only
	require.ErrorContains(t, pinned.VerifyC7Appointment(startup), "native bundle already bound for this run")
	provider := pinned.(*c7BundleSources)
	provider.raw = append(provider.raw, '\n') // same decoded value after verification
	require.ErrorContains(t, provider.VerifyC7Appointment(startup), "admitted raw bundle pin mismatch")
	_, err = provider.C7MetachainInception(nil)
	require.ErrorContains(t, err, "admitted raw bundle pin mismatch")
	_, err = provider.C7ShardEffectivity(0, nil)
	require.ErrorContains(t, err, "admitted raw bundle pin mismatch")
}
