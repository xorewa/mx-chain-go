package drwa

import (
	"bytes"
	"math/big"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// PB-02 is a programme admission contract, NOT a new native balance lock,
// transfer bit, claim ledger or emergency-restriction purpose. The candidate
// controls the entire origin of an already authorization-mediated token.
// Only its competent authority owners can provide these current observations;
// an account balance, missing ACK, clock or caller label is not proof.
type redemptionControlPhase uint8

const (
	redemptionIdle redemptionControlPhase = iota + 1
	redemptionDraining
	redemptionHeld
)

type redemptionControlAction uint8

const (
	redemptionApproveHolderOutbound redemptionControlAction = iota + 1
	redemptionApproveAdminOutbound
	redemptionStartDrain
	redemptionStartHold
	redemptionCollect
	redemptionPay
	redemptionBurn
	redemptionRelease
)

// The programme owner commits the accepted construction and cycle, including
// the exact scope, version, competent approvers and invalidation conditions.
// These are detached logical observations, not new storage/encoding.
type redemptionControlSubject struct {
	token, origin, cebHash, scope []byte
	epoch                         uint64
}

func (s redemptionControlSubject) detached() redemptionControlSubject {
	return redemptionControlSubject{bytes.Clone(s.token), bytes.Clone(s.origin), bytes.Clone(s.cebHash), bytes.Clone(s.scope), s.epoch}
}

type redemptionControlObservation struct {
	subject                              redemptionControlSubject
	acceptance, cycle, actionDigest      []byte
	phase                                redemptionControlPhase
	at, lastIssuedValidUntil             HeaderMilliseconds
	authorizationMediated                bool
	accepted, completeAuthorityInventory bool
	exclusiveDurableControl              bool
	// Fresh exact action identity: already acted-on or uncertain submissions
	// are reconciled under their original identity, never a new approval.
	actionFresh                       bool
	outboundIssuersStopped            bool
	pendingForward, pendingAdmin      uint64
	pendingOutcome, pendingSettlement uint64
	// One nonce's independently reconciled canonical observations; outgoing
	// amounts already debited are not included in pendingOutgoing a second time.
	nonce                           uint64
	settled, unfulfilled, fulfilled *big.Int
	pendingOutgoing                 *big.Int
	// Release requires separate whole-origin, all-nonce evidence. It cannot
	// be inferred from this nonce's balance or an ambiguous burn response.
	allClaimsBurned, canonicalCycleClosed bool
}

type redemptionControlRequest struct {
	action        redemptionControlAction
	nonce         uint64
	quantity      *big.Int
	digest, cycle []byte
}

func (r redemptionControlRequest) detached() redemptionControlRequest {
	r.digest, r.cycle = bytes.Clone(r.digest), bytes.Clone(r.cycle)
	if r.quantity != nil {
		r.quantity = new(big.Int).Set(r.quantity)
	}
	return r
}

func checkRedemptionControlSubject(codec *registrationRecords, expected redemptionControlSubject, at HeaderMilliseconds, got redemptionControlObservation) error {
	if codec == nil || !vmcommon.ValidateToken(expected.token) || len(expected.origin) != len(core.SystemAccountAddress) ||
		core.IsSmartContractAddress(expected.origin) || core.IsSystemAccountAddress(expected.origin) ||
		expected.epoch == 0 || len(expected.cebHash) != codec.hasher.Size() || len(expected.scope) == 0 || len(expected.scope) > codec.maxBytes ||
		!bytes.Equal(got.subject.token, expected.token) || !bytes.Equal(got.subject.origin, expected.origin) ||
		!bytes.Equal(got.subject.cebHash, expected.cebHash) || !bytes.Equal(got.subject.scope, expected.scope) ||
		got.subject.epoch != expected.epoch || got.at != at || !got.authorizationMediated || !got.accepted ||
		!got.completeAuthorityInventory || !got.exclusiveDurableControl || len(got.acceptance) != codec.hasher.Size() {
		return errSupplyAccounting
	}
	switch got.phase {
	case redemptionIdle:
		if len(got.cycle) != 0 || got.outboundIssuersStopped {
			return errSupplyAccounting
		}
	case redemptionDraining, redemptionHeld:
		if len(got.cycle) != codec.hasher.Size() || !got.outboundIssuersStopped {
			return errSupplyAccounting
		}
	default:
		return errSupplyAccounting
	}
	return nil
}

// All outstanding outbound grants and native effects are reconciled at the
// source owner's actual canonical boundary. Certificate validity is inclusive:
// the newest still-live issued certificate cannot be ignored at equality.
// No blanket age deadline or cancellation is applied to in-flight native work.
func redemptionDrained(o redemptionControlObservation) bool {
	return o.at > o.lastIssuedValidUntil && o.pendingForward == 0 && o.pendingAdmin == 0 && o.pendingOutcome == 0 && o.pendingSettlement == 0
}

// checkOpenRedemptionControl is evaluated *inside* the competent programme
// issuer's exclusive control transaction. The decision is not a reusable
// approval; the owner performs its exact approval/phase transition there.
// It never supplies ordinary native authorization or changes native state.
func checkOpenRedemptionControl(codec *registrationRecords, expected redemptionControlSubject, at HeaderMilliseconds,
	o redemptionControlObservation, request redemptionControlRequest, maxAmountBytes int) error {
	if err := checkRedemptionControlSubject(codec, expected, at, o); err != nil {
		return err
	}
	// Bind the approval to the exact existing body/intent and the cycle
	// selected by the competent owner, not just its action label.
	if !o.actionFresh || len(request.digest) != codec.hasher.Size() || !bytes.Equal(o.actionDigest, request.digest) ||
		(request.action != redemptionStartDrain && !bytes.Equal(o.cycle, request.cycle)) {
		return errSupplyAccounting
	}
	switch request.action {
	case redemptionApproveHolderOutbound, redemptionApproveAdminOutbound:
		// No NEW outgoing authorizations (including primary sales and admin
		// recovery) during drain/hold. Already admitted effects retain their
		// own outcome and refund contract; this is not a value-path veto.
		if o.phase == redemptionIdle && supplyIntegerFits(request.quantity, maxAmountBytes) && request.quantity.Sign() > 0 {
			return nil
		}
		return errSupplyAccounting
	case redemptionStartDrain:
		// Stop all new outgoing approvals in the same exclusive transaction
		// that installs the authoritative programme cycle and captures the
		// last-issued validity horizon. No collection is yet admitted.
		if o.phase == redemptionIdle && len(request.cycle) == codec.hasher.Size() {
			return nil
		}
		return errSupplyAccounting
	case redemptionStartHold:
		if o.phase == redemptionDraining && redemptionDrained(o) {
			return nil
		}
		return errSupplyAccounting
	case redemptionCollect, redemptionPay, redemptionBurn, redemptionRelease:
		if o.phase != redemptionHeld || !redemptionDrained(o) || o.nonce != request.nonce {
			return errSupplyAccounting
		}
	default:
		return errSupplyAccounting
	}
	exposure, err := measureOpenRedemptionExposure(o.settled, o.unfulfilled, o.fulfilled, o.pendingOutgoing, maxAmountBytes)
	if err != nil || exposure.shortfall.Sign() != 0 || o.pendingOutgoing.Sign() != 0 {
		return keepNodeLocalFault(err, errSupplyAccounting)
	}
	switch request.action {
	case redemptionRelease:
		// A zero per-nonce quantity is not whole-origin closure.
		if o.unfulfilled.Sign() == 0 && o.fulfilled.Sign() == 0 && o.allClaimsBurned && o.canonicalCycleClosed {
			return nil
		}
		return errSupplyAccounting
	case redemptionCollect, redemptionPay, redemptionBurn:
		if !supplyIntegerFits(request.quantity, maxAmountBytes) || request.quantity.Sign() == 0 || o.canonicalCycleClosed {
			return errSupplyAccounting
		}
		if request.action == redemptionPay && request.quantity.Cmp(o.unfulfilled) > 0 ||
			request.action == redemptionBurn && request.quantity.Cmp(o.fulfilled) > 0 {
			return errSupplyAccounting
		}
	}
	return nil
}

// The all-path controller is the competent programme approval owner, not a
// native API or a process-local lock. WithOriginControl must linearize the
// read, approved action, issuance/phase transition and durable recovery
// under the same programme version, including other issuer processes. It
// must invoke the callback once within that transaction and revert any
// effect on error. No default implementation can establish those facts.
type redemptionControlOwner interface {
	WithOriginControl(redemptionControlSubject, redemptionControlRequest, func(redemptionControlObservation) error) error
	IsInterfaceNil() bool
}

// heldRedemptionControlOwner is the unadmitted PB-02 disposition (entry 244).
// It is independent of issuer-local state and never calls an approval
// callback. Restart cannot turn the HOLD into an accepted programme cycle.
// This is not an implementation of an admitted external durable transaction,
// nor does it restrict independently governed ordinary native transfers.
type heldRedemptionControlOwner struct{}

var _ redemptionControlOwner = heldRedemptionControlOwner{}

func (heldRedemptionControlOwner) IsInterfaceNil() bool { return false }

func (heldRedemptionControlOwner) WithOriginControl(redemptionControlSubject, redemptionControlRequest, func(redemptionControlObservation) error) error {
	return errSupplyAccounting
}

// withOpenRedemptionApproval performs no native effects. The owner supplies
// the exact current request, including external finality/claim/identity
// predicates, and applies its own durable approval only after the check.
func withOpenRedemptionApproval(codec *registrationRecords, owner redemptionControlOwner, subject redemptionControlSubject,
	at HeaderMilliseconds, request redemptionControlRequest, maxAmountBytes int, approve func(redemptionControlRequest) error) error {
	if approve == nil {
		return errSupplyAccounting
	}
	if check.IfNil(owner) {
		return (heldRedemptionControlOwner{}).WithOriginControl(subject, request, nil)
	}
	subject = subject.detached()
	request = request.detached()
	called := false
	var result error
	err := owner.WithOriginControl(subject.detached(), request.detached(), func(o redemptionControlObservation) error {
		if called {
			result = errSupplyAccounting
			return result
		}
		called = true
		result = checkOpenRedemptionControl(codec, subject, at, o, request, maxAmountBytes)
		if result == nil {
			result = approve(request.detached())
		}
		return result
	})
	if err != nil {
		return err
	}
	if !called {
		return errSupplyAccounting
	}
	return result
}
