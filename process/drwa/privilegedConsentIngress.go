package drwa

import (
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/state"
)

// ArgsPrivilegedConsentIngress belongs to the native execution owner. All
// experimental parameters are supplied explicitly; none is a production
// allocation. References and Epoch must come from the admitted local native
// context. The containment must be the original native candidate's owner.
// Construction does not install an endpoint, authenticate a transaction, or
// admit a programme, and does not create an independent persistence owner.
type ArgsPrivilegedConsentIngress struct {
	Accounts      state.AccountsAdapter
	Containment   *RollbackContainment
	Domain        []byte
	AddressLength int
	MaxFieldBytes int
	Reserved      [][]byte
	Epoch         func() uint32
	Gas           uint64
	References    PrivilegedConsentReferenceReader
}

// NewPrivilegedConsentIngress constructs the experimental ingress component
// for the owning native candidate. A standalone containment is insufficient
// here, even if it holds the same accounts. The native owner must bind this
// instance to its authenticated processing and commit boundary separately;
// the component cannot establish those facts by being constructed.
func NewPrivilegedConsentIngress(args ArgsPrivilegedConsentIngress) (*PrivilegedConsentCandidate, error) {
	if check.IfNil(args.Accounts) || args.Containment == nil {
		return nil, ErrPrivilegedConsent
	}
	if err := args.Containment.nativeOwns(args.Accounts); err != nil {
		return nil, err
	}
	return NewPrivilegedConsentCandidate(args.Accounts, args.Containment, args.Domain,
		args.AddressLength, args.MaxFieldBytes, args.Reserved, args.Epoch, args.Gas, args.References)
}

// checkConsentContainment ensures the account store is among the stores whose
// existing journal the supplied containment owns. Both the experimental and
// native constructors use this check; neither creates a second owner.
func checkConsentContainment(accounts state.AccountsAdapter, owner *RollbackContainment) error {
	owner.mut.Lock()
	defer owner.mut.Unlock()
	if err := owner.checkAvailable(); err != nil {
		return err
	}
	for _, store := range owner.stores {
		if store == accounts {
			return nil
		}
	}
	return ErrPrivilegedConsent
}
