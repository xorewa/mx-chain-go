package processing

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"reflect"
)

// This wire is a SYNTHETIC localnet/in-process candidate for the separately
// appointed F09-16 supplier and custodian. It is not a native chain record,
// a current-status producer, an owner appointment or authentic-source credit
// (entry 296). The installed C7 verifier still refuses until those sources
// and the exact phase-bound authority are selected.
const c7PhaseStatusTag = "DRWA/C7-CURRENT-STATUS/SYNTHETIC/v1"

type c7PhaseStatusPayload struct {
	Tag                 string          `json:"tag"`
	Binding             C7BundleBinding `json:"binding"`
	BundleSHA256        string          `json:"bundle_sha256"`
	RosterRole          string          `json:"roster_role"`
	MemberKey           []byte          `json:"member_key"`
	MemberIndex         uint32          `json:"member_index"`
	Phase               string          `json:"phase"`
	HeaderHash          []byte          `json:"header_hash"`
	ObservedAt          uint64          `json:"observed_at"`
	NotBefore           uint64          `json:"not_before"`
	NotAfter            uint64          `json:"not_after"`
	Eligible            bool            `json:"eligible"`
	Available           bool            `json:"available"`
	Custody             bool            `json:"custody"`
	NotRevoked          bool            `json:"not_revoked"`
	SupplierController  string          `json:"supplier_controller"`
	CustodianController string          `json:"custodian_controller"`
}

type c7PhaseStatusEnvelope struct {
	Payload            json.RawMessage `json:"payload"`
	SupplierPublic     []byte          `json:"supplier_public"`
	CustodianPublic    []byte          `json:"custodian_public"`
	SupplierSignature  []byte          `json:"supplier_signature"`
	CustodianSignature []byte          `json:"custodian_signature"`
}

// The expectation must come from independently selected native current
// header/roster and owner-approved appointment inputs, never from the status
// record. No such complete producer is installed on the Round 49 content yet.
type c7PhaseStatusExpectation struct {
	bundlePin                 [32]byte
	binding                   C7BundleBinding
	phase                     string
	headerHash                []byte
	headerTime, maxLifetime   uint64
	memberKey                 []byte
	memberIndex               uint32
	supplierKey, custodianKey ed25519.PublicKey
}

// A status source must be pinned and derived from the same native evaluated
// context. No production constructor supplies this selection today. The
// existing owner-303 verifier remains fail-closed even when a component test
// supplies a structurally valid signed record: a fresh owner appointment is
// a separate prerequisite.
type c7PhaseStatusSelection struct {
	raw      []byte
	pin      [32]byte
	expected c7PhaseStatusExpectation
	maxBytes int
}

// verifyC7PhaseBoundStatus checks exact pinned canonical bytes, two separately
// appointed signatures, scope, evaluated context, finite window and every
// affirmative current-status assertion. A nil result is only a component
// check: the caller must establish that expectation came from the native
// current owner and that this record has fresh owner authority.
func verifyC7PhaseBoundStatus(raw []byte, pin [32]byte, bundle *C7Bundle,
	expected c7PhaseStatusExpectation, maxBytes int) error {
	// Retain the owner-303 component's exact one-process bundle guard.
	selected, _ := hex.DecodeString(c7ApprovedSyntheticRawSHA)
	var selectedPin [32]byte
	copy(selectedPin[:], selected)
	return verifyC7PhaseBoundStatusWithAppointedPin(raw, pin, bundle, expected, maxBytes, selectedPin)
}

// The new current selector supplies selectedPin only from its separately
// appointed status reader; the signed status cannot select its own bundle.
func verifyC7PhaseBoundStatusWithAppointedPin(raw []byte, pin [32]byte, bundle *C7Bundle,
	expected c7PhaseStatusExpectation, maxBytes int, selectedPin [32]byte) error {
	refuse := func() error { return fmt.Errorf("%w: phase-bound C7 status mismatch", ErrC7BundleTrust) }
	if bundle == nil || len(raw) == 0 || maxBytes <= 0 || len(raw) > maxBytes || pin == [32]byte{} ||
		sha256.Sum256(raw) != pin || expected.bundlePin == [32]byte{} ||
		selectedPin == [32]byte{} || expected.bundlePin != selectedPin ||
		expected.maxLifetime == 0 || len(expected.headerHash) != sha256.Size ||
		len(expected.memberKey) != ed25519.PublicKeySize ||
		len(expected.supplierKey) != ed25519.PublicKeySize ||
		len(expected.custodianKey) != ed25519.PublicKeySize ||
		bytes.Equal(expected.supplierKey, expected.custodianKey) {
		return refuse()
	}
	canonicalBundle, err := json.Marshal(bundle)
	if err != nil || sha256.Sum256(canonicalBundle) != expected.bundlePin {
		return refuse()
	}
	var envelope c7PhaseStatusEnvelope
	if json.Unmarshal(raw, &envelope) != nil {
		return refuse()
	}
	canonical, err := json.Marshal(envelope)
	if err != nil || !bytes.Equal(raw, canonical) ||
		!bytes.Equal(envelope.SupplierPublic, expected.supplierKey) ||
		!bytes.Equal(envelope.CustodianPublic, expected.custodianKey) ||
		len(envelope.SupplierSignature) != ed25519.SignatureSize ||
		len(envelope.CustodianSignature) != ed25519.SignatureSize ||
		!ed25519.Verify(expected.supplierKey, envelope.Payload, envelope.SupplierSignature) ||
		!ed25519.Verify(expected.custodianKey, envelope.Payload, envelope.CustodianSignature) {
		return refuse()
	}
	var payload c7PhaseStatusPayload
	if json.Unmarshal(envelope.Payload, &payload) != nil {
		return refuse()
	}
	canonical, err = json.Marshal(payload)
	if err != nil || !bytes.Equal(envelope.Payload, canonical) ||
		payload.Tag != c7PhaseStatusTag ||
		!reflect.DeepEqual(payload.Binding, expected.binding) ||
		!reflect.DeepEqual(payload.Binding, bundle.CEB.Binding) ||
		payload.BundleSHA256 != hex.EncodeToString(expected.bundlePin[:]) ||
		payload.RosterRole != "Program Recovery Authority (PR)" ||
		!bytes.Equal(payload.MemberKey, expected.memberKey) || payload.MemberIndex != expected.memberIndex ||
		payload.Phase != expected.phase ||
		(payload.Phase != "ADMISSION" && payload.Phase != "AUTHORIZATION" && payload.Phase != "START") ||
		!bytes.Equal(payload.HeaderHash, expected.headerHash) || payload.ObservedAt != expected.headerTime ||
		payload.NotBefore > payload.ObservedAt || payload.NotAfter < payload.ObservedAt ||
		payload.NotAfter == math.MaxUint64 || payload.NotAfter < payload.NotBefore ||
		payload.NotAfter-payload.NotBefore > expected.maxLifetime ||
		!payload.Eligible || !payload.Available || !payload.Custody || !payload.NotRevoked ||
		payload.SupplierController != bundle.Appointment.Supplier.ControllerID ||
		payload.CustodianController != bundle.Appointment.Custodian.ControllerID ||
		payload.SupplierController == payload.CustodianController {
		return refuse()
	}
	return nil
}
