package drwa

import (
	"github.com/multiversx/mx-chain-core-go/core/check"
	"math/big"
)

// S04: already reconciled beneficial interests, each original lot/effect
// counted once across linked wallets and custody. Pending outgoing stays
// attributed until canonical debit AND attributable reconciliation. This
// is neither an identity database nor a reservation/issuance controller.
type syntheticHoldingInterest struct {
	identity, subject string
	quantity          *big.Int
}

type syntheticHoldingsSnapshot struct {
	programme, subject                          string
	policyVersion, recordVersion, supplyVersion uint64
	at                                          HeaderMilliseconds
	canonicalSupply                             *big.Int
	interests                                   []syntheticHoldingInterest
	reconciled                                  bool
}

type syntheticHoldingsCoordinate struct {
	programme, subject                          string
	policyVersion, recordVersion, supplyVersion uint64
	at                                          HeaderMilliseconds
}

// An independent owner supplies the exact current coordinate at each
// assessment moment. Unknown/incoherent supply or attribution holds new
// acquisitions; it never changes rights, balance or existing obligations.
func assessSyntheticHoldings(expected syntheticHoldingsCoordinate, s syntheticHoldingsSnapshot, maxEntries, maxAmountBytes int) (*big.Int, error) {
	if _, err := syntheticTerminalDesignFor(expected.programme); err != nil ||
		expected.subject == "" || expected.policyVersion == 0 || expected.recordVersion == 0 || expected.supplyVersion == 0 ||
		expected != (syntheticHoldingsCoordinate{s.programme, s.subject, s.policyVersion, s.recordVersion, s.supplyVersion, s.at}) ||
		!s.reconciled || !supplyIntegerFits(s.canonicalSupply, maxAmountBytes) || s.canonicalSupply.Sign() == 0 ||
		maxEntries <= 0 || len(s.interests) > maxEntries {
		return nil, keepNodeLocalFault(err, errSupplyAccounting)
	}
	seen := make(map[string]bool, len(s.interests))
	total := new(big.Int)
	for _, e := range s.interests {
		if e.identity == "" || seen[e.identity] || e.subject != s.subject || !supplyIntegerFits(e.quantity, maxAmountBytes) || e.quantity.Sign() == 0 {
			return nil, errSupplyAccounting
		}
		seen[e.identity] = true
		total.Add(total, e.quantity)
	}
	if !supplyIntegerFits(total, maxAmountBytes) {
		return nil, errSupplyAccounting
	}
	if total.Cmp(big.NewInt(100)) > 0 || new(big.Int).Mul(big.NewInt(100), total).Cmp(new(big.Int).Mul(big.NewInt(20), s.canonicalSupply)) > 0 {
		return total, errSupplyAccounting
	}
	return total, nil
}

// At both authorization and earliest effect, use the canonical denominator
// (never anticipated issuance). For a proposed supply change also assess the
// anticipated post-effect denominator without granting additional capacity
// before canonical reconciliation.
func assessSyntheticSupplyHoldings(expected syntheticHoldingsCoordinate, s syntheticHoldingsSnapshot, proposedSupply *big.Int, maxEntries, maxAmountBytes int) error {
	if _, err := assessSyntheticHoldings(expected, s, maxEntries, maxAmountBytes); err != nil {
		return err
	}
	s.canonicalSupply = proposedSupply
	_, err := assessSyntheticHoldings(expected, s, maxEntries, maxAmountBytes)
	return err
}

// Resale uses the canonical original lot acquisition coordinate. A same-
// investor wallet move does not start a new lot. The actual lot/history
// observation is provided by the separate competent records owner.
func assessSyntheticResaleAge(at, acquired HeaderMilliseconds) error {
	if at < acquired || at-acquired < 60000 {
		return errSupplyAccounting
	}
	return nil
}

// The external programme controller owns the single durable read, reconcile,
// reserve and commit transaction shared by every issuer. The node provides
// neither a database nor a process-local substitute. An error must roll back
// the whole transaction; callback success alone is not durable acceptance.
type syntheticAggregateOwner interface {
	WithSyntheticHoldings(programme, subject string, assess func(syntheticHoldingsSnapshot) (syntheticHoldingsSnapshot, error)) error
	IsInterfaceNil() bool
}

// Reserve one detached acquisition interest within the external owner's
// transaction. It establishes no native authorization or PB-02 acceptance.
// The owner must bind expected to current authenticated evidence and retain
// the original reservation/effect ID until canonical reconciliation.
func reserveSyntheticAcquisition(owner syntheticAggregateOwner, expected syntheticHoldingsCoordinate, reservation syntheticHoldingInterest, maxEntries, maxAmountBytes int) error {
	if check.IfNil(owner) || maxEntries <= 0 || !supplyIntegerFits(reservation.quantity, maxAmountBytes) || reservation.quantity.Sign() == 0 {
		return errSupplyAccounting
	}
	reservation.quantity = new(big.Int).Set(reservation.quantity)
	called := false
	var result error
	err := owner.WithSyntheticHoldings(expected.programme, expected.subject, func(current syntheticHoldingsSnapshot) (syntheticHoldingsSnapshot, error) {
		if called {
			result = errSupplyAccounting
			return syntheticHoldingsSnapshot{}, result
		}
		called = true
		if _, result = assessSyntheticHoldings(expected, current, maxEntries, maxAmountBytes); result != nil {
			return syntheticHoldingsSnapshot{}, result
		}
		if len(current.interests) >= maxEntries || current.recordVersion == ^uint64(0) {
			result = errSupplyAccounting
			return syntheticHoldingsSnapshot{}, result
		}
		next := current
		next.interests = append(append([]syntheticHoldingInterest(nil), current.interests...), reservation)
		if _, result = assessSyntheticHoldings(expected, next, maxEntries, maxAmountBytes); result != nil {
			return syntheticHoldingsSnapshot{}, result
		}
		next.recordVersion++
		return next, nil
	})
	if err != nil {
		return err
	}
	if !called {
		return errSupplyAccounting
	}
	return result
}
