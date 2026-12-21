package drwa

import (
	"math/big"

	"github.com/multiversx/mx-chain-core-go/core/check"
)

// SP2-48 S06/S07 external transaction contract. This is an engineering
// construction for the six synthetic programmes, not a node ledger, issuer
// appointment, new native authority, or admission of PB-02.
type syntheticAttributionRevision struct {
	snapshot    claimAttributionSnapshot
	allocations []syntheticClaimAllocation
	association string
}

type syntheticControllerLimits struct {
	entries, amountBytes, revisions int
}

// The three selected issuer paths have individually authenticated inventory
// and reconciliation evidence. An explicitly evidenced absence is distinct
// from a missing reference. The competent external owner verifies these
// references; strings alone prove nothing.
type syntheticIssuerPathEvidence struct {
	inventory, grants, outcomes, settlement string
}

// A retained external canonical reconciliation, not a native outcome record.
// Quantity is the amount independently reconciled out of the original
// attributed interest. The remainder retains the original identity.
type syntheticReconciliationReceipt struct {
	original, evidence string
	quantity           *big.Int
	version            uint64
}
type syntheticProgrammeControlSnapshot struct {
	programme                            string
	version                              uint64
	primary, secondary, administrative   syntheticIssuerPathEvidence
	authorityInventory, allNonceExposure string
	holdings                             []syntheticHoldingsSnapshot
	history                              []syntheticAttributionRevision
	reconciliations                      []syntheticReconciliationReceipt
}

// All subjects, issuer paths and correction history share ONE durable
// programme transaction, including competing processes. The owner must
// atomically persist the complete successor or leave the prior state intact.
// It must not perform external payout or native effects in this callback.
type syntheticProgrammeControlOwner interface {
	WithSyntheticProgrammeControl(programme string, transition func(syntheticProgrammeControlSnapshot) (syntheticProgrammeControlSnapshot, error)) error
	IsInterfaceNil() bool
}

// Independent competent evidence supplier. Current verifies canonical
// inventory, all-nonce exposure, holdings and retained history together;
// Correction verifies the exact reviewed association and newly reconciled
// holdings, including lawful entitlement/purpose where applicable.
// Reservation verifies the exact external acquisition request. None of
// these methods is native PA/Supply approval or an admission decision.
type syntheticProgrammeControlVerifier interface {
	VerifySyntheticControlCurrent(syntheticProgrammeControlSnapshot) error
	VerifySyntheticControlCorrection(syntheticProgrammeControlSnapshot, syntheticProgrammeControlSnapshot) error
	VerifySyntheticControlReservation(syntheticProgrammeControlSnapshot, syntheticHoldingInterest) error
	VerifySyntheticControlReconciliation(syntheticProgrammeControlSnapshot, syntheticReconciliationReceipt) error
	IsInterfaceNil() bool
}

func cloneSyntheticControl(s syntheticProgrammeControlSnapshot) syntheticProgrammeControlSnapshot {
	s.holdings = append([]syntheticHoldingsSnapshot(nil), s.holdings...)
	for i := range s.holdings {
		holdings := &s.holdings[i]
		if holdings.canonicalSupply != nil {
			holdings.canonicalSupply = new(big.Int).Set(holdings.canonicalSupply)
		}
		holdings.interests = append([]syntheticHoldingInterest(nil), holdings.interests...)
		for j := range holdings.interests {
			if q := holdings.interests[j].quantity; q != nil {
				holdings.interests[j].quantity = new(big.Int).Set(q)
			}
		}
	}
	s.history = append([]syntheticAttributionRevision(nil), s.history...)
	for i := range s.history {
		r := &s.history[i]
		r.snapshot.entries = append([]claimAttributionEntry(nil), r.snapshot.entries...)
		for j := range r.snapshot.entries {
			if q := r.snapshot.entries[j].quantity; q != nil {
				r.snapshot.entries[j].quantity = new(big.Int).Set(q)
			}
		}
		r.allocations = append([]syntheticClaimAllocation(nil), r.allocations...)
		for j := range r.allocations {
			if q := r.allocations[j].quantity; q != nil {
				r.allocations[j].quantity = new(big.Int).Set(q)
			}
		}
	}
	s.reconciliations = append([]syntheticReconciliationReceipt(nil), s.reconciliations...)
	for i := range s.reconciliations {
		if q := s.reconciliations[i].quantity; q != nil {
			s.reconciliations[i].quantity = new(big.Int).Set(q)
		}
	}
	return s
}

func validateSyntheticControl(s syntheticProgrammeControlSnapshot, l syntheticControllerLimits) error {
	if _, err := syntheticTerminalDesignFor(s.programme); err != nil || s.version == 0 || l.entries <= 0 || l.revisions <= 0 || l.amountBytes <= 0 ||
		len(s.holdings) == 0 || len(s.holdings) > l.entries || len(s.history) > l.revisions || len(s.reconciliations) > l.revisions ||
		s.authorityInventory == "" || s.allNonceExposure == "" {
		return keepNodeLocalFault(err, errSupplyAccounting)
	}
	for _, p := range []syntheticIssuerPathEvidence{s.primary, s.secondary, s.administrative} {
		if p.inventory == "" || p.grants == "" || p.outcomes == "" || p.settlement == "" {
			return errSupplyAccounting
		}
	}
	seenSubjects := make(map[string]bool, len(s.holdings))
	seenInterests := make(map[string]bool)
	for _, h := range s.holdings {
		if h.programme != s.programme || h.recordVersion != s.version || seenSubjects[h.subject] ||
			h.policyVersion != s.holdings[0].policyVersion || h.supplyVersion != s.holdings[0].supplyVersion || h.at != s.holdings[0].at {
			return errSupplyAccounting
		}
		at := syntheticHoldingsCoordinate{h.programme, h.subject, h.policyVersion, h.recordVersion, h.supplyVersion, h.at}
		total, _ := assessSyntheticHoldings(at, h, l.entries, l.amountBytes)
		// Existing excess is a valid retained observation; it does not
		// permit acquisition. Missing or inconsistent records return nil.
		if total == nil || h.canonicalSupply.Cmp(s.holdings[0].canonicalSupply) != 0 {
			return errSupplyAccounting
		}
		seenSubjects[h.subject] = true
		for _, interest := range h.interests {
			if seenInterests[interest.identity] || len(seenInterests) >= l.entries {
				return errSupplyAccounting
			}
			seenInterests[interest.identity] = true
		}
	}
	seenAssociations := make(map[string]bool, len(s.history))
	for i, r := range s.history {
		if r.snapshot.programme != s.programme || r.association == "" || seenAssociations[r.association] ||
			validateSyntheticClaimAllocations(r.snapshot, r.allocations, l.entries, l.amountBytes) != nil {
			return errSupplyAccounting
		}
		seenAssociations[r.association] = true
		if i == 0 {
			if r.snapshot.predecessor != 0 {
				return errSupplyAccounting
			}
			continue
		}
		prior := s.history[i-1]
		if validateSyntheticAllocationCorrection(prior.snapshot, r.snapshot, prior.allocations, r.allocations, l.entries, l.amountBytes) != nil {
			return errSupplyAccounting
		}
	}
	seenReceipts := make(map[string]bool, len(s.reconciliations))
	var priorVersion uint64
	for _, receipt := range s.reconciliations {
		if receipt.original == "" || receipt.evidence == "" || seenReceipts[receipt.evidence] || receipt.version <= priorVersion || receipt.version > s.version ||
			!supplyIntegerFits(receipt.quantity, l.amountBytes) || receipt.quantity.Sign() == 0 {
			return errSupplyAccounting
		}
		seenReceipts[receipt.evidence] = true
		priorVersion = receipt.version
	}
	return nil
}

// Use a single programme-wide transactional boundary for either correction
// or capacity reservation. A callback is not evidence of durable commit;
// success requires the external owner's transaction to return success too.
func withSyntheticProgrammeControl(owner syntheticProgrammeControlOwner, verifier syntheticProgrammeControlVerifier, programme string, version uint64, l syntheticControllerLimits, transition func(syntheticProgrammeControlSnapshot) (syntheticProgrammeControlSnapshot, error)) error {
	if check.IfNil(owner) || check.IfNil(verifier) || transition == nil {
		return errSupplyAccounting
	}
	called := false
	var result error
	err := owner.WithSyntheticProgrammeControl(programme, func(current syntheticProgrammeControlSnapshot) (syntheticProgrammeControlSnapshot, error) {
		if called {
			result = errSupplyAccounting
			return syntheticProgrammeControlSnapshot{}, result
		}
		called = true
		if current.programme != programme || current.version != version || version == ^uint64(0) || validateSyntheticControl(current, l) != nil {
			result = errSupplyAccounting
			return syntheticProgrammeControlSnapshot{}, result
		}
		current = cloneSyntheticControl(current)
		if result = verifier.VerifySyntheticControlCurrent(cloneSyntheticControl(current)); result != nil {
			return syntheticProgrammeControlSnapshot{}, result
		}
		next, e := transition(current)
		if e != nil {
			result = e
			return syntheticProgrammeControlSnapshot{}, result
		}
		if next.programme != programme || next.version != version+1 || validateSyntheticControl(next, l) != nil {
			result = errSupplyAccounting
			return syntheticProgrammeControlSnapshot{}, result
		}
		return cloneSyntheticControl(next), nil
	})
	if err != nil {
		return err
	}
	if !called {
		return errSupplyAccounting
	}
	return result
}

func reserveSyntheticProgrammeAcquisition(owner syntheticProgrammeControlOwner, verifier syntheticProgrammeControlVerifier, programme string, version uint64, l syntheticControllerLimits, request syntheticHoldingInterest) error {
	if check.IfNil(verifier) || !supplyIntegerFits(request.quantity, l.amountBytes) || request.quantity.Sign() == 0 {
		return errSupplyAccounting
	}
	request.quantity = new(big.Int).Set(request.quantity)
	return withSyntheticProgrammeControl(owner, verifier, programme, version, l, func(current syntheticProgrammeControlSnapshot) (syntheticProgrammeControlSnapshot, error) {
		next := cloneSyntheticControl(current)
		for _, receipt := range current.reconciliations {
			if receipt.original == request.identity {
				return syntheticProgrammeControlSnapshot{}, errSupplyAccounting
			}
		}
		found := false
		for i, h := range next.holdings {
			if h.subject == request.subject {
				found = true
				at := syntheticHoldingsCoordinate{h.programme, h.subject, h.policyVersion, h.recordVersion, h.supplyVersion, h.at}
				if _, err := assessSyntheticHoldings(at, h, l.entries, l.amountBytes); err != nil {
					return syntheticProgrammeControlSnapshot{}, err
				}
				h.interests = append(h.interests, syntheticHoldingInterest{request.identity, request.subject, new(big.Int).Set(request.quantity)})
				if _, err := assessSyntheticHoldings(at, h, l.entries, l.amountBytes); err != nil {
					return syntheticProgrammeControlSnapshot{}, err
				}
				next.holdings[i] = h
			}
			next.holdings[i].recordVersion++
		}
		if !found {
			return syntheticProgrammeControlSnapshot{}, errSupplyAccounting
		}
		if err := verifier.VerifySyntheticControlReservation(cloneSyntheticControl(current), syntheticHoldingInterest{request.identity, request.subject, new(big.Int).Set(request.quantity)}); err != nil {
			return syntheticProgrammeControlSnapshot{}, err
		}
		next.version++
		return next, nil
	})
}

// An attribution-only change cannot create new capacity by discarding an
// original interest, changing its amount or changing the supply denominator.
// Actual canonical quantity/status changes require separate reconciliation.
func syntheticCorrectionHoldingsConserved(before, after syntheticProgrammeControlSnapshot) bool {
	if len(before.holdings) == 0 || len(after.holdings) == 0 {
		return false
	}
	b, a := before.holdings[0], after.holdings[0]
	if b.policyVersion != a.policyVersion || b.supplyVersion != a.supplyVersion || b.at != a.at || b.canonicalSupply.Cmp(a.canonicalSupply) != 0 {
		return false
	}
	remaining := make(map[string]*big.Int)
	for _, h := range before.holdings {
		for _, e := range h.interests {
			remaining[e.identity] = e.quantity
		}
	}
	for _, h := range after.holdings {
		for _, e := range h.interests {
			q, ok := remaining[e.identity]
			if !ok || q.Cmp(e.quantity) != 0 {
				return false
			}
			delete(remaining, e.identity)
		}
	}
	return len(remaining) == 0
}

// Extend rather than overwrite retained history. The corrected complete
// attributed holdings are supplied by the competent records owner and
// independently verified against the exact old and new snapshots. Unresolved
// corrections never erase original effects, release capacity or authorize.
func correctSyntheticProgrammeAttribution(owner syntheticProgrammeControlOwner, verifier syntheticProgrammeControlVerifier, programme string, version uint64, l syntheticControllerLimits, revision syntheticAttributionRevision, holdings []syntheticHoldingsSnapshot) error {
	return withSyntheticProgrammeControl(owner, verifier, programme, version, l, func(current syntheticProgrammeControlSnapshot) (syntheticProgrammeControlSnapshot, error) {
		if len(current.history) == 0 || len(current.history) >= l.revisions {
			return syntheticProgrammeControlSnapshot{}, errSupplyAccounting
		}
		next := cloneSyntheticControl(current)
		next.history = append(next.history, revision)
		next.holdings = holdings
		next.version++
		if validateSyntheticControl(next, l) != nil || !syntheticCorrectionHoldingsConserved(current, next) {
			return syntheticProgrammeControlSnapshot{}, errSupplyAccounting
		}
		next = cloneSyntheticControl(next)
		if err := verifier.VerifySyntheticControlCorrection(cloneSyntheticControl(current), cloneSyntheticControl(next)); err != nil {
			return syntheticProgrammeControlSnapshot{}, err
		}
		return next, nil
	})
}

// Reconcile an exact partial/full canonical release inside the same programme
// transaction. Unknown, ambiguous or unauthenticated outcomes are NEVER
// successful observations; the independent supplier must establish both
// canonical outcome and attributed reconciliation. Retain the original
// receipt even when the full quantity leaves current aggregate holdings.
func reconcileSyntheticProgrammeInterest(owner syntheticProgrammeControlOwner, verifier syntheticProgrammeControlVerifier, programme string, version uint64, l syntheticControllerLimits, receipt syntheticReconciliationReceipt) error {
	if check.IfNil(verifier) || receipt.original == "" || receipt.evidence == "" || !supplyIntegerFits(receipt.quantity, l.amountBytes) || receipt.quantity.Sign() == 0 || receipt.version != 0 {
		return errSupplyAccounting
	}
	receipt.quantity = new(big.Int).Set(receipt.quantity)
	return withSyntheticProgrammeControl(owner, verifier, programme, version, l, func(current syntheticProgrammeControlSnapshot) (syntheticProgrammeControlSnapshot, error) {
		if len(current.reconciliations) >= l.revisions {
			return syntheticProgrammeControlSnapshot{}, errSupplyAccounting
		}
		next := cloneSyntheticControl(current)
		found := false
		for i, h := range next.holdings {
			for j, e := range h.interests {
				if e.identity != receipt.original {
					continue
				}
				if e.quantity.Cmp(receipt.quantity) < 0 {
					return syntheticProgrammeControlSnapshot{}, errSupplyAccounting
				}
				found = true
				remaining := new(big.Int).Sub(e.quantity, receipt.quantity)
				if remaining.Sign() == 0 {
					h.interests = append(h.interests[:j], h.interests[j+1:]...)
				} else {
					h.interests[j].quantity = remaining
				}
				break
			}
			h.recordVersion++
			next.holdings[i] = h
		}
		if !found {
			return syntheticProgrammeControlSnapshot{}, errSupplyAccounting
		}
		receipt.version = version + 1
		proof := receipt
		proof.quantity = new(big.Int).Set(receipt.quantity)
		if err := verifier.VerifySyntheticControlReconciliation(cloneSyntheticControl(current), proof); err != nil {
			return syntheticProgrammeControlSnapshot{}, err
		}
		next.reconciliations = append(next.reconciliations, receipt)
		next.version++
		return next, nil
	})
}
