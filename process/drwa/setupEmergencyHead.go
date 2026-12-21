package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core/check"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// CurrentEmergencyHead is a logical read result, not a record or wire form.
// Only the native owner may produce it after validating the exact current
// canonical-final head, including its version, restriction ID, authority
// binding, scope and mask under the persisted profile. MaskEmpty is an
// explicit observation of the decoded mask, not a default for missing data.
type CurrentEmergencyHead struct {
	Token, Subject []byte
	Scope          string
	Active         bool
	MaskEmpty      bool
}

// CurrentTokenEmergencyHeadReader belongs to the metachain's canonical
// emergency owner (SP2-54; A990, A4572-4640). It must not serve a cached,
// pending, caller-provided or historical head. Absence is nil or an error,
// never a synthesized inactive head. No physical format is selected here.
type CurrentTokenEmergencyHeadReader interface {
	CurrentTokenEmergencyHead(token []byte) (*CurrentEmergencyHead, error)
	IsInterfaceNil() bool
}

// SetupTokenEmergencyVerifier implements SetupEmergencyHead's mandatory
// OPEN predicate (A2501-2502, D72). It chooses no initial state, writer,
// update authority, mask encoding or finality mechanism.
type SetupTokenEmergencyVerifier struct {
	reader CurrentTokenEmergencyHeadReader
}

// NewSetupTokenEmergencyVerifier binds a required current-head reader.
func NewSetupTokenEmergencyVerifier(reader CurrentTokenEmergencyHeadReader) (*SetupTokenEmergencyVerifier, error) {
	if check.IfNil(reader) {
		return nil, ErrSetupTransition
	}
	return &SetupTokenEmergencyVerifier{reader: reader}, nil
}

// IsInterfaceNil reports whether there is a concrete verifier.
func (v *SetupTokenEmergencyVerifier) IsInterfaceNil() bool { return v == nil }

// VerifyTokenRestrictionInactive refuses unless an explicit inactive token head is established.
func (v *SetupTokenEmergencyVerifier) VerifyTokenRestrictionInactive(token []byte) error {
	if v == nil || check.IfNil(v.reader) || !vmcommon.ValidateToken(token) {
		return ErrSetupTransition
	}
	head, err := v.reader.CurrentTokenEmergencyHead(bytes.Clone(token))
	if err != nil || head == nil || head.Scope != "TOKEN" ||
		!bytes.Equal(head.Token, token) || !bytes.Equal(head.Subject, token) ||
		head.Active || !head.MaskEmpty {
		return keepNodeLocalFault(err, ErrSetupTransition)
	}
	return nil
}

var _ SetupEmergencyHead = (*SetupTokenEmergencyVerifier)(nil)
