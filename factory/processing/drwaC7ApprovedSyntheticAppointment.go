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

// These are the exact owner-303 public synthetic appointment evidence and
// owner-306 amended bundle pins. Owner-307's single approved process ended;
// these pins establish only what was signed, never current custody or a new
// process grant. SYNTHETIC — localnet/in-process only; no authentic-source
// credit (entry 296).
const (
	c7ApprovedSyntheticRawSHA      = "1617857824ab621322cc48db09460053a0f3acf8314d34741e7a4be5d6b1be9a"
	c7ApprovedSyntheticEvidenceSHA = "d1c217cbf66aeb0ec94dec296de8bf123ec033a2a826b000bf8d0aefe3dc7b64"
	c7ApprovedSyntheticPayloadSHA  = "af1f48c5d20bcc95cf380e812b751edee42bd938da40c80261959f8b1feddc67"
)

// expiredSyntheticC7AppointmentVerifier implements the production verifier
// boundary for the exact approved test appointment. It cannot return a
// positive result: the one-process appointment has expired and it contains no
// phase-bound current custody/revocation source. A future approval needs a
// separately reviewed source and a new implementation, not a switch here.
type expiredSyntheticC7AppointmentVerifier struct {
	phaseStatus *c7PhaseStatusSelection
}

func NewExpiredSyntheticC7AppointmentVerifier() C7BundleVerifier {
	return &expiredSyntheticC7AppointmentVerifier{}
}

func (v *expiredSyntheticC7AppointmentVerifier) IsInterfaceNil() bool { return v == nil }

func (v *expiredSyntheticC7AppointmentVerifier) VerifyC7Bundle(b *C7Bundle, raw C7BundleRawPin,
	startup *config.DRWAInitialProgrammeStartup) error {
	if v == nil || b == nil || startup == nil || hex.EncodeToString(raw.SHA256[:]) != c7ApprovedSyntheticRawSHA ||
		sha256.Sum256(raw.Raw) != raw.SHA256 {
		return fmt.Errorf("%w: exact amended bundle pin unavailable", ErrC7BundleTrust)
	}
	decoded, err := c7DecodeBundle(raw.Raw)
	if err != nil || !reflect.DeepEqual(decoded, b) ||
		hex.EncodeToString(startup.RecordDigest[:]) != c7ApprovedSyntheticPayloadSHA {
		return fmt.Errorf("%w: bundle or startup differs from appointed bytes", ErrC7BundleTrust)
	}
	if err = verifyExactApprovedC7AppointmentEvidence(b); err != nil {
		return err
	}
	if v.phaseStatus != nil {
		if err = verifyC7PhaseBoundStatus(v.phaseStatus.raw, v.phaseStatus.pin, b,
			v.phaseStatus.expected, v.phaseStatus.maxBytes); err != nil {
			return err
		}
	}
	return v.readCurrentC7CustodyStatus()
}

// The approved appointment has no live status or revocation monitor and
// expired at the end of the entry-307 process. In particular, a signed
// documentary payload must never be promoted to a current custody result.
func (v *expiredSyntheticC7AppointmentVerifier) readCurrentC7CustodyStatus() error {
	return fmt.Errorf("%w: appointment process expired; current custody authority unavailable", ErrC7BundleTrust)
}

func (v *expiredSyntheticC7AppointmentVerifier) C7MetachainInception(*C7Bundle,
	*drwa.SetupOperations) (drwa.NativeSetupInceptionLeaseOwner, error) {
	return nil, v.readCurrentC7CustodyStatus()
}

func (v *expiredSyntheticC7AppointmentVerifier) C7ShardEffectivity(*C7Bundle, uint32,
	state.AccountsAdapter) (drwa.RootEffectivityReader, error) {
	return nil, v.readCurrentC7CustodyStatus()
}

// verifyExactApprovedC7AppointmentEvidence checks the exact owner-approved
// public appointment independently of the outer raw-file pin. Its nil result
// means only that these documentary bytes and two distinct signatures are
// valid; it says nothing about current custody, a native CEB or permission.
func verifyExactApprovedC7AppointmentEvidence(b *C7Bundle) error {
	refuse := func() error {
		return fmt.Errorf("%w: approved synthetic appointment evidence mismatch", ErrC7BundleTrust)
	}
	if b == nil || b.Kind != "C7" || b.StartupSHA256 != c7ApprovedSyntheticPayloadSHA ||
		b.Appointment.RosterSetID != "SYNTHETIC-C7-P2-PR-SET-01" || b.Appointment.RosterVersion != 0 ||
		b.Appointment.Supplier.SetID != "SYNTHETIC-C7-SUPPLIER-SET-01" || b.Appointment.Supplier.SetVersion != 0 ||
		b.Appointment.Custodian.SetID != "SYNTHETIC-C7-CUSTODY-SET-01" || b.Appointment.Custodian.SetVersion != 0 ||
		b.Appointment.Supplier.MemberID != "SYNTHETIC-C7-ROSTER-SUPPLIER-01" ||
		b.Appointment.Custodian.MemberID != "SYNTHETIC-C7-CUSTODIAN-01" ||
		b.Appointment.Supplier.ControllerID != "SYNTHETIC-C7-ROSTER-CONTROLLER-01" ||
		b.Appointment.Custodian.ControllerID != "SYNTHETIC-C7-CUSTODY-CONTROLLER-01" ||
		len(b.Appointment.Evidence.Data) == 0 {
		return refuse()
	}
	evidence := b.Appointment.Evidence.Data
	evidenceSHA := sha256.Sum256(evidence)
	if hex.EncodeToString(evidenceSHA[:]) != c7ApprovedSyntheticEvidenceSHA {
		return refuse()
	}
	var dual struct {
		Payload            []byte `json:"payload"`
		SupplierPublic     []byte `json:"supplier_public"`
		CustodianPublic    []byte `json:"custodian_public"`
		SupplierSignature  []byte `json:"supplier_signature"`
		CustodianSignature []byte `json:"custodian_signature"`
	}
	if json.Unmarshal(evidence, &dual) != nil || len(dual.SupplierPublic) != ed25519.PublicKeySize ||
		len(dual.CustodianPublic) != ed25519.PublicKeySize || bytes.Equal(dual.SupplierPublic, dual.CustodianPublic) ||
		len(dual.SupplierSignature) != ed25519.SignatureSize || len(dual.CustodianSignature) != ed25519.SignatureSize {
		return refuse()
	}
	payloadSHA := sha256.Sum256(dual.Payload)
	if hex.EncodeToString(payloadSHA[:]) != c7ApprovedSyntheticPayloadSHA ||
		!ed25519.Verify(dual.SupplierPublic, dual.Payload, dual.SupplierSignature) ||
		!ed25519.Verify(dual.CustodianPublic, dual.Payload, dual.CustodianSignature) ||
		ed25519.Verify(dual.SupplierPublic, dual.Payload, dual.CustodianSignature) ||
		ed25519.Verify(dual.CustodianPublic, dual.Payload, dual.SupplierSignature) {
		return refuse()
	}
	var payload struct {
		Programme           string   `json:"programme"`
		Class               string   `json:"class"`
		Phase               string   `json:"phase"`
		RecheckPhases       []string `json:"recheck_phases"`
		RequestLabel        string   `json:"request_label"`
		RosterSetID         string   `json:"roster_set_id"`
		RosterVersion       uint64   `json:"roster_version"`
		SupplierName        string   `json:"supplier_name"`
		CustodianName       string   `json:"custodian_name"`
		SupplierController  string   `json:"supplier_controller"`
		CustodianController string   `json:"custodian_controller"`
		SupplierPublic      string   `json:"supplier_public"`
		CustodianPublic     string   `json:"custodian_public"`
		Member5Public       string   `json:"member_5_public"`
		Member5Index        uint32   `json:"member_5_zero_based_index"`
	}
	if json.Unmarshal(dual.Payload, &payload) != nil ||
		payload.Programme != "synthetic-sp2-03-programme-2" ||
		payload.Class != "RECOVER_PROGRAM_RECOVERY_AUTHORITY" || payload.Phase != "ADMISSION" ||
		!reflect.DeepEqual(payload.RecheckPhases, []string{"ADMISSION", "AUTHORIZATION", "START"}) ||
		payload.RequestLabel != "SYNTHETIC-C7-P2-PR-REQUEST-01" ||
		payload.RosterSetID != b.Appointment.RosterSetID || payload.RosterVersion != b.Appointment.RosterVersion ||
		payload.SupplierName != b.Appointment.Supplier.MemberID || payload.CustodianName != b.Appointment.Custodian.MemberID ||
		payload.SupplierController != b.Appointment.Supplier.ControllerID ||
		payload.CustodianController != b.Appointment.Custodian.ControllerID ||
		payload.SupplierPublic != hex.EncodeToString(dual.SupplierPublic) ||
		payload.CustodianPublic != hex.EncodeToString(dual.CustodianPublic) ||
		payload.Member5Public != payload.CustodianPublic || payload.Member5Index != 4 {
		return refuse()
	}
	return nil
}
