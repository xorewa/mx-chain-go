package processing

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
)

// ErrC7Bundle is the transport refusal. A valid content digest is never an
// authority appointment or a substitute for native signature verification.
var ErrC7Bundle = errors.New("invalid sealed C7 input bundle")

// ErrC7BundleTrust is the refusal when no appointed native verifier can
// authenticate the bundle against canonical authority and custody state.
var ErrC7BundleTrust = errors.New("C7 native bundle trust source unavailable")

// C7BundleArtifact transports opaque native evidence. Its digest protects the
// envelope inside the outer pinned file; the native owner must authenticate
// signatures, purpose, scope and currentness inside Data.
type C7BundleArtifact struct {
	SHA256 string `json:"sha256"`
	Data   []byte `json:"data"`
}

type C7BundlePrincipal struct {
	SetID        string `json:"set_id"`
	SetVersion   uint64 `json:"set_version"`
	MemberID     string `json:"member_id"`
	ControllerID string `json:"controller_id"`
}

type C7BundleAppointment struct {
	RosterSetID   string            `json:"roster_set_id"`
	RosterVersion uint64            `json:"roster_version"`
	Supplier      C7BundlePrincipal `json:"supplier"`
	Custodian     C7BundlePrincipal `json:"custodian"`
	Evidence      C7BundleArtifact  `json:"evidence"`
}

// C7BundleBinding repeats the exact activation tuple and appointment reference
// on every independently authenticated native premise. Repetition is checked,
// not used to mint a token, authority set or CEB.
type C7BundleBinding struct {
	TokenID       []byte `json:"token_id"`
	IntentID      []byte `json:"intent_id"`
	CEBHash       []byte `json:"ceb_hash"`
	RosterSetID   string `json:"roster_set_id"`
	RosterVersion uint64 `json:"roster_version"`
}

type C7BundleClaim struct {
	Binding  C7BundleBinding  `json:"binding"`
	Evidence C7BundleArtifact `json:"evidence"`
}

type C7BundleCEB struct {
	Binding      C7BundleBinding  `json:"binding"`
	Body         C7BundleArtifact `json:"body"`
	Certificates C7BundleArtifact `json:"certificates"`
	Materials    C7BundleArtifact `json:"materials"`
}

type C7BundleInception struct {
	Binding  C7BundleBinding  `json:"binding"`
	Prepared C7BundleArtifact `json:"prepared"`
	Recovery C7BundleArtifact `json:"recovery"`
}

type C7BundleRoot struct {
	Binding    C7BundleBinding  `json:"binding"`
	SetID      string           `json:"set_id"`
	SetVersion uint64           `json:"set_version"`
	Evidence   C7BundleArtifact `json:"evidence"`
}

// C7Bundle is a local transport envelope, not a protocol record or authority
// format. SYNTHETIC-TEST is accepted by test-only construction and refused by
// the production constructor even if its content hashes and test signatures
// verify.
type C7Bundle struct {
	Kind          string              `json:"kind"`
	StartupSHA256 string              `json:"startup_sha256"`
	Appointment   C7BundleAppointment `json:"appointment"`
	Activation    C7BundleClaim       `json:"activation"`
	CEB           C7BundleCEB         `json:"ceb"`
	Inception     C7BundleInception   `json:"inception"`
	Funding       C7BundleClaim       `json:"funding"`
	Root          C7BundleRoot        `json:"root"`
}

// C7BundleRawPin carries the exact admitted file bytes to the future native
// verifier. SHA256 must be the independently configured pin, not a digest of
// JSON re-marshaled from the decoded bundle.
type C7BundleRawPin struct {
	Raw    []byte
	SHA256 [32]byte
}

// C7BundleVerifier is the separately appointed native authority/current-state
// owner. It must verify every artifact's signatures, set/version, scope,
// currentness, funding and rooted effectivity before returning any consumer.
// No verifier is selected by a bundle's own keys or by its SHA-256 pin.
type C7BundleVerifier interface {
	VerifyC7Bundle(*C7Bundle, C7BundleRawPin, *config.DRWAInitialProgrammeStartup) error
	C7MetachainInception(*C7Bundle, *drwa.SetupOperations) (drwa.NativeSetupInceptionLeaseOwner, error)
	C7ShardEffectivity(*C7Bundle, uint32, state.AccountsAdapter) (drwa.RootEffectivityReader, error)
	IsInterfaceNil() bool
}

type c7BundleSources struct {
	raw            []byte
	rawPin         [32]byte
	externalPin    bool
	verifier       C7BundleVerifier
	allowSynthetic bool
	verified       bool
}

func (s *c7BundleSources) IsInterfaceNil() bool { return s == nil }

func c7DecodeBundle(raw []byte) (*C7Bundle, error) {
	var bundle C7Bundle
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&bundle); err != nil {
		return nil, fmt.Errorf("%w: malformed JSON: %w", ErrC7Bundle, err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, fmt.Errorf("%w: trailing JSON", ErrC7Bundle)
	}
	if err := c7CheckStartupDigest(&bundle); err != nil {
		return nil, err
	}
	if err := c7RequireVersionFields(raw); err != nil {
		return nil, err
	}
	if err := c7ValidateBundle(&bundle); err != nil {
		return nil, err
	}
	return &bundle, nil
}

func c7RequireVersionFields(raw []byte) error {
	// The strict decoder above already validated JSON shape and numeric types.
	// Version zero is a lawful first authority set; a missing version is not.
	var document map[string]json.RawMessage
	_ = json.Unmarshal(raw, &document)
	for _, path := range [][]string{
		{"appointment", "roster_version"},
		{"appointment", "supplier", "set_version"},
		{"appointment", "custodian", "set_version"},
		{"activation", "binding", "roster_version"},
		{"ceb", "binding", "roster_version"},
		{"inception", "binding", "roster_version"},
		{"funding", "binding", "roster_version"},
		{"root", "binding", "roster_version"},
		{"root", "set_version"},
	} {
		fields := document
		for i, name := range path {
			value, found := fields[name]
			if !found || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
				return fmt.Errorf("%w: missing set/version field %s", ErrC7Bundle, strings.Join(path, "."))
			}
			if i+1 < len(path) {
				var nested map[string]json.RawMessage
				_ = json.Unmarshal(value, &nested)
				fields = nested
			}
		}
	}
	return nil
}

func c7CheckArtifact(name string, artifact C7BundleArtifact) error {
	if len(artifact.Data) == 0 || len(artifact.SHA256) != 64 {
		return fmt.Errorf("%w: %s missing data or digest", ErrC7Bundle, name)
	}
	digest := sha256.Sum256(artifact.Data)
	if hex.EncodeToString(digest[:]) != artifact.SHA256 {
		return fmt.Errorf("%w: %s digest mismatch", ErrC7Bundle, name)
	}
	return nil
}

func c7CheckStartupDigest(b *C7Bundle) error {
	startup, err := hex.DecodeString(b.StartupSHA256)
	if err != nil {
		return errors.Join(ErrC7Bundle, err)
	}
	if len(startup) != sha256.Size || bytes.Equal(startup, make([]byte, sha256.Size)) ||
		hex.EncodeToString(startup) != b.StartupSHA256 {
		return fmt.Errorf("%w: startup digest", ErrC7Bundle)
	}
	return nil
}

func c7ValidateBundle(b *C7Bundle) error {
	if b.Kind != "C7" && b.Kind != "SYNTHETIC-TEST" {
		return fmt.Errorf("%w: unsupported kind", ErrC7Bundle)
	}
	if err := c7CheckStartupDigest(b); err != nil {
		return err
	}
	a := b.Appointment
	if a.RosterSetID == "" || a.Supplier.SetID == "" || a.Custodian.SetID == "" ||
		a.Supplier.MemberID == "" || a.Custodian.MemberID == "" ||
		a.Supplier.ControllerID == "" || a.Custodian.ControllerID == "" ||
		a.Supplier.MemberID == a.Custodian.MemberID ||
		a.Supplier.ControllerID == a.Custodian.ControllerID {
		return fmt.Errorf("%w: F09-16 roster or independent custody", ErrC7Bundle)
	}
	want := b.CEB.Binding
	if len(want.TokenID) == 0 || len(want.IntentID) == 0 || len(want.CEBHash) != sha256.Size ||
		want.RosterSetID != a.RosterSetID || want.RosterVersion != a.RosterVersion {
		return fmt.Errorf("%w: CEB token/intent/roster binding", ErrC7Bundle)
	}
	// The native activation owner computes the CEB hash with its configured
	// hasher. SHA-256 here pins transport bytes only; do not substitute it for
	// that protocol hash.
	for _, item := range []struct {
		name string
		got  C7BundleBinding
	}{
		{"activation", b.Activation.Binding}, {"inception", b.Inception.Binding},
		{"funding", b.Funding.Binding}, {"root", b.Root.Binding},
	} {
		name, got := item.name, item.got
		if !bytes.Equal(got.TokenID, want.TokenID) || !bytes.Equal(got.IntentID, want.IntentID) ||
			!bytes.Equal(got.CEBHash, want.CEBHash) || got.RosterSetID != want.RosterSetID || got.RosterVersion != want.RosterVersion {
			return fmt.Errorf("%w: %s wrong token, CEB or set/version", ErrC7Bundle, name)
		}
	}
	if b.Root.SetID == "" {
		return fmt.Errorf("%w: rooted effectivity set/version", ErrC7Bundle)
	}
	for _, item := range []struct {
		name     string
		artifact C7BundleArtifact
	}{
		{"appointment", a.Evidence}, {"activation", b.Activation.Evidence},
		{"ceb body", b.CEB.Body}, {"ceb certificates", b.CEB.Certificates},
		{"ceb materials", b.CEB.Materials}, {"inception P07", b.Inception.Prepared},
		{"inception P11", b.Inception.Recovery}, {"funding", b.Funding.Evidence},
		{"root", b.Root.Evidence},
	} {
		if err := c7CheckArtifact(item.name, item.artifact); err != nil {
			return err
		}
	}
	return nil
}

// BuildC7Bundle packages already supplied evidence and calculates only content
// hashes. It does not sign, appoint, assert currentness or admit an operation.
func BuildC7Bundle(input C7Bundle) ([]byte, [32]byte, error) {
	for _, artifact := range []*C7BundleArtifact{
		&input.Appointment.Evidence, &input.Activation.Evidence, &input.CEB.Body,
		&input.CEB.Certificates, &input.CEB.Materials, &input.Inception.Prepared,
		&input.Inception.Recovery, &input.Funding.Evidence, &input.Root.Evidence,
	} {
		digest := sha256.Sum256(artifact.Data)
		artifact.SHA256 = hex.EncodeToString(digest[:])
	}
	if err := c7ValidateBundle(&input); err != nil {
		return nil, [32]byte{}, err
	}
	raw, err := json.Marshal(input)
	return raw, sha256.Sum256(raw), err
}

// NewC7BundleSources is an unpinned construction path. It cannot admit a
// production verifier. The configured CLI uses NewPinnedC7BundleSources.
func NewC7BundleSources(raw []byte, verifier C7BundleVerifier) (DRWAC7NativeSources, error) {
	return constructC7BundleSources(raw, [32]byte{}, verifier, false, false)
}

// NewPinnedC7BundleSources is the configured production caller's handoff.
// Its pin was verified against the original file before this constructor.
func NewPinnedC7BundleSources(raw []byte, pin [32]byte, verifier C7BundleVerifier) (DRWAC7NativeSources, error) {
	return constructC7BundleSources(raw, pin, verifier, false, true)
}

func newC7BundleSources(raw []byte, verifier C7BundleVerifier, allowSynthetic bool) (DRWAC7NativeSources, error) {
	return constructC7BundleSources(raw, sha256.Sum256(raw), verifier, allowSynthetic, false)
}

func constructC7BundleSources(raw []byte, pin [32]byte, verifier C7BundleVerifier, allowSynthetic, externalPin bool) (DRWAC7NativeSources, error) {
	if externalPin && (pin == [32]byte{} || sha256.Sum256(raw) != pin) {
		return nil, fmt.Errorf("%w: admitted raw bundle pin mismatch", ErrC7Bundle)
	}
	b, err := c7DecodeBundle(raw)
	if err != nil {
		return nil, err
	}
	if b.Kind == "SYNTHETIC-TEST" && !allowSynthetic {
		return nil, fmt.Errorf("%w: synthetic test bundle prohibited in production", ErrC7Bundle)
	}
	return &c7BundleSources{raw: bytes.Clone(raw), rawPin: pin, externalPin: externalPin,
		verifier: verifier, allowSynthetic: allowSynthetic}, nil
}

func (s *c7BundleSources) bundle() *C7Bundle {
	b, _ := c7DecodeBundle(s.raw) // construction checked these immutable bytes
	return b
}

func (s *c7BundleSources) pinnedBundle() (*C7Bundle, error) {
	if s == nil || s.rawPin == [32]byte{} || sha256.Sum256(s.raw) != s.rawPin {
		return nil, fmt.Errorf("%w: admitted raw bundle pin mismatch", ErrC7BundleTrust)
	}
	return s.bundle(), nil
}

func (s *c7BundleSources) VerifyC7Appointment(startup *config.DRWAInitialProgrammeStartup) error {
	if s == nil || startup == nil || startup.RecordDigest == [32]byte{} {
		return fmt.Errorf("%w: authenticated startup identity mismatch", ErrC7Bundle)
	}
	if check.IfNil(s.verifier) || (!s.externalPin && !s.allowSynthetic) {
		return ErrC7BundleTrust
	}
	bundle, err := s.pinnedBundle()
	if err != nil {
		return err
	}
	if bundle.StartupSHA256 != hex.EncodeToString(startup.RecordDigest[:]) {
		return fmt.Errorf("%w: authenticated startup identity mismatch", ErrC7Bundle)
	}
	if s.verified {
		return fmt.Errorf("%w: native bundle already bound for this run", ErrC7BundleTrust)
	}
	if err := s.verifier.VerifyC7Bundle(bundle, C7BundleRawPin{Raw: bytes.Clone(s.raw), SHA256: s.rawPin}, startup.Clone()); err != nil {
		return fmt.Errorf("%w: native appointment and evidence: %w", ErrC7BundleTrust, err)
	}
	s.verified = true
	return nil
}

func (s *c7BundleSources) C7MetachainInception(setup *drwa.SetupOperations) (drwa.NativeSetupInceptionLeaseOwner, error) {
	if s == nil || !s.verified || check.IfNil(s.verifier) {
		return nil, ErrC7BundleTrust
	}
	bundle, err := s.pinnedBundle()
	if err != nil {
		return nil, err
	}
	return s.verifier.C7MetachainInception(bundle, setup)
}

func (s *c7BundleSources) C7ShardEffectivity(shard uint32, accounts state.AccountsAdapter) (drwa.RootEffectivityReader, error) {
	if s == nil || !s.verified || check.IfNil(s.verifier) {
		return nil, ErrC7BundleTrust
	}
	bundle, err := s.pinnedBundle()
	if err != nil {
		return nil, err
	}
	return s.verifier.C7ShardEffectivity(bundle, shard, accounts)
}
