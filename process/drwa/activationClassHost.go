package drwa

import (
	"bytes"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"

	"github.com/multiversx/mx-chain-go/config"
)

// activationClassHost is the governedActionHost of the governed-action
// records an activation writes into. Activation initializes the nonce
// counter of every token-subject class of the committed class list (Part A
// L2385: "initialize token/program GovernedActionState nonce counters for
// every v1 action class = 0"); this host admits exactly those
// initializations and nothing else. No class owner exists on a node yet: a
// proposal, an authorization, a start or a cleanup of any class is refused
// here, so these records can be given to activation without opening any
// governed action.
type activationClassHost struct {
	codec   *registrationRecords
	domain  []byte
	classes []config.DRWAActionClass
}

func newActivationClassHost(codec *registrationRecords, domain []byte, classes []config.DRWAActionClass) (*activationClassHost, error) {
	if codec == nil || len(domain) == 0 {
		return nil, errGovernedActionRecord
	}
	if _, err := encodeActionClasses(codec, classes); err != nil {
		return nil, err
	}
	return &activationClassHost{codec: codec, domain: bytes.Clone(domain), classes: append([]config.DRWAActionClass(nil), classes...)}, nil
}

// IsInterfaceNil returns true if there is no value under the interface.
func (h *activationClassHost) IsInterfaceNil() bool { return h == nil }

// Initialize admits the counter of a token-subject class of the list for
// exactly this token: identity must be {domain, {token kind, token}, class}.
func (h *activationClassHost) Initialize(identity, token []byte) error {
	if len(token) == 0 {
		return errGovernedActionRecord
	}
	subject, err := h.codec.frame([]byte{byte(governedSubjectToken)}, token)
	if err != nil {
		return errGovernedActionRecord
	}
	for _, class := range h.classes {
		if governedSubjectKind(class.SubjectKind) != governedSubjectToken {
			continue
		}
		expected, e := h.codec.frame(h.domain, subject, []byte(class.Name))
		if e == nil && bytes.Equal(expected, identity) {
			return nil
		}
	}
	return errGovernedActionRecord
}

// Proposal refuses: no class owner exists on this node.
func (h *activationClassHost) Proposal([]byte, uint64) (HeaderMilliseconds, HeaderMilliseconds, bool, error) {
	return 0, 0, false, errGovernedActionRecord
}

// Authorize refuses: no class owner exists on this node.
func (h *activationClassHost) Authorize(_, _, _, _ []byte) error { return errGovernedActionRecord }

// Start refuses: no class owner exists on this node.
func (h *activationClassHost) Start(_, _, _, _ []byte) (bool, HeaderMilliseconds, error) {
	return false, 0, errGovernedActionRecord
}

// ApplyStart refuses: no class owner exists on this node.
func (h *activationClassHost) ApplyStart(_, _, _ []byte, _ bool, _ HeaderMilliseconds) (*vmcommon.VMOutput, error) {
	return nil, errGovernedActionRecord
}

// Cleanup refuses: no class owner exists on this node.
func (h *activationClassHost) Cleanup(_, _ []byte, _, _ string, _ []byte) error {
	return errGovernedActionRecord
}
