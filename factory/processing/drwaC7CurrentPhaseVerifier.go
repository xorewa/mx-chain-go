package processing

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
)

// The two readers have different owners. The native reader must use the
// installed current CEB, complete roster and evaluated header; the status
// reader must use a separately appointed supplier and custodian. Neither
// reader is selected by the bundle itself. No such phase-bound appointment
// or signed current record is installed on Round 51 (A2-011/BA-031).
type c7CurrentNativeReader interface {
	ReadCurrentC7(*C7Bundle) (*c7NativePhase, error)
}

// c7NativeSetupCurrentReader is the concrete native side of that boundary.
// Its inception, containment and header are the installed owners, while the
// member key must come from the independently appointed roster selection.
// R51 cannot construct this reader at startup: the A2 current source and
// same-token CEB/header are not yet available (A2-003/A2-011/BA-031).
type c7NativeSetupCurrentReader struct {
	inception *drwa.NativeSetupInception
	boundary  *drwa.RollbackContainment
	accounts  state.AccountsAdapter
	header    drwaBoundHeaderTimeSource
	memberKey []byte
	phase     string
}

func (r *c7NativeSetupCurrentReader) ReadCurrentC7(bundle *C7Bundle) (*c7NativePhase, error) {
	if r == nil || r.inception == nil || r.boundary == nil || r.accounts == nil ||
		r.header == nil || bundle == nil || len(r.memberKey) != ed25519.PublicKeySize ||
		(r.phase != "ADMISSION" && r.phase != "AUTHORIZATION" && r.phase != "START") {
		return nil, ErrC7BundleTrust
	}
	b := bundle.CEB.Binding
	observed, err := r.inception.ReadNativeC7CurrentPhase(r.boundary, r.accounts, r.header,
		b.TokenID, b.IntentID, b.CEBHash, []byte("Program Recovery Authority (PR)"),
		[]byte(b.RosterSetID), b.RosterVersion, r.memberKey)
	if err != nil || observed == nil || !bytes.Equal(observed.Token, b.TokenID) ||
		!bytes.Equal(observed.IntentID, b.IntentID) || !bytes.Equal(observed.CEBHash, b.CEBHash) {
		return nil, fmt.Errorf("%w: native C7 current phase unavailable", ErrC7BundleTrust)
	}
	b.TokenID, b.IntentID, b.CEBHash = bytes.Clone(b.TokenID), bytes.Clone(b.IntentID), bytes.Clone(b.CEBHash)
	return &c7NativePhase{binding: b, role: string(observed.Role), memberKey: observed.MemberKey,
		memberIndex: observed.MemberIndex, headerHash: observed.HeaderHash,
		headerTime: observed.HeaderTime, phase: r.phase}, nil
}

type c7AppointedStatusReader interface {
	ReadCurrentC7Status(*C7Bundle) (*c7AppointedPhaseStatus, error)
}

type c7NativePhase struct {
	binding     C7BundleBinding
	role        string
	memberKey   []byte
	memberIndex uint32
	phase       string
	headerHash  []byte
	headerTime  uint64
}

type c7AppointedPhaseStatus struct {
	raw, supplierKey, custodianKey []byte
	appointedBundlePin             [32]byte
	pin                            [32]byte
	maxBytes                       int
	maxLifetime                    uint64
}

// currentC7PhaseBoundVerifier is the OP04 production selection boundary.
// Its unselected readers refuse before any inception or effectivity owner is
// returned. The expired owner-303 document can still be checked as evidence,
// but cannot renew its one-process authority (entries 303/307).
type currentC7PhaseBoundVerifier struct {
	native    c7CurrentNativeReader
	appointed c7AppointedStatusReader
}

func NewCurrentC7PhaseBoundVerifier() C7BundleVerifier {
	return &currentC7PhaseBoundVerifier{}
}

func (v *currentC7PhaseBoundVerifier) IsInterfaceNil() bool { return v == nil }

func (v *currentC7PhaseBoundVerifier) VerifyC7Bundle(bundle *C7Bundle, raw C7BundleRawPin,
	startup *config.DRWAInitialProgrammeStartup) error {
	if v == nil || bundle == nil || bundle.Kind != "C7" || startup == nil || raw.SHA256 == [32]byte{} ||
		sha256.Sum256(raw.Raw) != raw.SHA256 ||
		bundle.StartupSHA256 != hex.EncodeToString(startup.RecordDigest[:]) {
		return fmt.Errorf("%w: pinned bundle or startup mismatch", ErrC7BundleTrust)
	}
	decoded, err := c7DecodeBundle(raw.Raw)
	if err != nil || !reflect.DeepEqual(decoded, bundle) {
		return fmt.Errorf("%w: noncanonical or changed bundle", ErrC7BundleTrust)
	}
	canonical, err := json.Marshal(bundle)
	if err != nil || !bytes.Equal(canonical, raw.Raw) {
		return fmt.Errorf("%w: noncanonical bundle bytes", ErrC7BundleTrust)
	}
	// Preserve the independently pinned owner-303 document check for that
	// exact bundle. A later bundle needs its own appointment, never this one.
	if hex.EncodeToString(raw.SHA256[:]) == c7ApprovedSyntheticRawSHA {
		if err = verifyExactApprovedC7AppointmentEvidence(bundle); err != nil {
			return err
		}
	}
	if v.native == nil || v.appointed == nil {
		return fmt.Errorf("%w: appointment process expired; current custody authority unavailable", ErrC7BundleTrust)
	}
	native, err := v.native.ReadCurrentC7(decoded)
	if err != nil || native == nil || !reflect.DeepEqual(native.binding, decoded.CEB.Binding) ||
		native.role != "Program Recovery Authority (PR)" ||
		len(native.memberKey) != ed25519.PublicKeySize || len(native.headerHash) != sha256.Size ||
		(native.phase != "ADMISSION" && native.phase != "AUTHORIZATION" && native.phase != "START") {
		return fmt.Errorf("%w: native current roster or evaluated header unavailable", ErrC7BundleTrust)
	}
	status, err := v.appointed.ReadCurrentC7Status(decoded)
	if err != nil || status == nil || len(status.supplierKey) != ed25519.PublicKeySize ||
		len(status.custodianKey) != ed25519.PublicKeySize ||
		status.appointedBundlePin != raw.SHA256 ||
		bytes.Equal(status.supplierKey, status.custodianKey) {
		return fmt.Errorf("%w: separately appointed current status unavailable", ErrC7BundleTrust)
	}
	if canonical, err = json.Marshal(decoded); err != nil || !bytes.Equal(canonical, raw.Raw) {
		return fmt.Errorf("%w: current source changed the pinned bundle", ErrC7BundleTrust)
	}
	return verifyC7PhaseBoundStatusWithAppointedPin(status.raw, status.pin, decoded,
		c7PhaseStatusExpectation{bundlePin: raw.SHA256, binding: native.binding,
			phase: native.phase, headerHash: native.headerHash, headerTime: native.headerTime,
			memberKey: native.memberKey, memberIndex: native.memberIndex,
			supplierKey: status.supplierKey, custodianKey: status.custodianKey,
			maxLifetime: status.maxLifetime}, status.maxBytes, status.appointedBundlePin)
}

func (v *currentC7PhaseBoundVerifier) C7MetachainInception(*C7Bundle,
	*drwa.SetupOperations) (drwa.NativeSetupInceptionLeaseOwner, error) {
	return nil, fmt.Errorf("%w: current inception owner unavailable", ErrC7BundleTrust)
}

func (v *currentC7PhaseBoundVerifier) C7ShardEffectivity(*C7Bundle, uint32,
	state.AccountsAdapter) (drwa.RootEffectivityReader, error) {
	return nil, fmt.Errorf("%w: current effectivity owner unavailable", ErrC7BundleTrust)
}
