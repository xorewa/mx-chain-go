package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core/check"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// SetupEmergencyInitializationAdmission is the SP2-54 owner's explicit
// authorization of a separate first-head initialization phase. It must
// establish that the canonical head has never existed and there is no
// pending successor. A nil observation or merely a missing key is not
// authorization to initialize. It binds the exact current SETUP generation.
type SetupEmergencyInitializationAdmission struct {
	Token, CEBHash, AuthorityVersion, Authorization        []byte
	CEBEpoch                                               uint64
	NeverEstablished, NoPendingSuccessor                   bool
	CurrentCEBAuthenticated, SETUPEntitlementAuthenticated bool
}

// SetupEmergencyFirstHeadSource authenticates the current signed CEB and the
// separate same-token SETUP entitlement. Its never-established assertion is
// corroborated by the native retained-history owner (Part A §4.11, Q12/Q12.1).
type SetupEmergencyFirstHeadSource interface {
	FirstTokenHeadAdmission(token []byte) (*SetupEmergencyInitializationAdmission, error)
	ChargeFirstTokenHead(token []byte, gas uint64) error
	IsInterfaceNil() bool
}

// SetupEmergencyInitializationOwner is the canonical head owner, not an
// alternative setup-owned head. Its writer must compare the admitted
// predecessor atomically inside the current native journal and refuse any
// existing head, including an inactive one, or any pending successor.
// The factory-selected head owner implements this interface; no default
// caller or authority is installed when the native source is absent.
type SetupEmergencyInitializationOwner interface {
	CurrentTokenEmergencyHeadReader
	FirstTokenHeadAdmission(token []byte) (*SetupEmergencyInitializationAdmission, error)
	InitializeFirstTokenHead(token []byte, epoch uint64, hash []byte) error
}

// SetupEmergencyInitializer follows the Q12/Q12.1 option B fallback: a separate initialization phase
// contract. The SP2-54 owner must install it in its authenticated native
// transition; this helper never supplies authority or fabricates a head.
type SetupEmergencyInitializer struct {
	owner SetupEmergencyInitializationOwner
}

func NewSetupEmergencyInitializer(owner SetupEmergencyInitializationOwner) (*SetupEmergencyInitializer, error) {
	if check.IfNil(owner) {
		return nil, ErrSetupTransition
	}
	return &SetupEmergencyInitializer{owner: owner}, nil
}

// Initialize runs only in the owner's native journal. Verify all inputs
// before requesting the atomic first-head write.
func (i *SetupEmergencyInitializer) Initialize(token []byte, epoch uint64, hash []byte) error {
	if i == nil || check.IfNil(i.owner) || !vmcommon.ValidateToken(token) || epoch != 1 || len(hash) == 0 {
		return ErrSetupTransition
	}
	admitted, err := i.owner.FirstTokenHeadAdmission(bytes.Clone(token))
	// The native EmergencyHeadOwner authenticates the signed CEB, SETUP
	// entitlement and authority in its admission and journal recheck.
	// This adapter verifies the common generation and empty predecessor.
	if err != nil || admitted == nil || !bytes.Equal(admitted.Token, token) ||
		admitted.CEBEpoch != epoch || !bytes.Equal(admitted.CEBHash, hash) ||
		!admitted.NeverEstablished || !admitted.NoPendingSuccessor {
		return keepNodeLocalFault(err, ErrSetupTransition)
	}
	current, err := i.owner.CurrentTokenEmergencyHead(bytes.Clone(token))
	if err != nil || current != nil {
		return keepNodeLocalFault(err, ErrSetupTransition)
	}
	return i.owner.InitializeFirstTokenHead(bytes.Clone(token), epoch, bytes.Clone(hash))
}
