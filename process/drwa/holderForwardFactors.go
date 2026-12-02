package drwa

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

var (
	errForwardEligibilityFactor = errors.New("DRWA forward eligibility factor not established")
	errForwardComplianceFactor  = errors.New("DRWA forward financial-crime factor not established")
)

// These are logical observations, not persisted records or certificate
// bodies. The holder decision owner must establish their canonical-final
// provenance from the local holder's current heads. The expected coordinate
// comes independently from current CEB and holder profile state; headerMs
// comes from the execution header, not from a certificate or transaction.
type holderFactorIdentity struct {
	token, holder                []byte
	cebEpoch, holderControlEpoch uint64
}

type holderEligibilityFact struct {
	identity                      holderFactorIdentity
	canonicalFinal                bool
	mayHold, maySend, mayReceive  bool
	transferLocked, receiveLocked bool
	validFrom, validUntil         uint64
}

type holderFinancialCrimeFact struct {
	identity            holderFactorIdentity
	canonicalFinal      bool
	cleared             bool
	clearanceValidUntil uint64
}

func (i holderFactorIdentity) matches(expected holderFactorIdentity) bool {
	return vmcommon.ValidateToken(expected.token) && len(expected.holder) == len(core.SystemAccountAddress) &&
		expected.cebEpoch != 0 && bytes.Equal(i.token, expected.token) && bytes.Equal(i.holder, expected.holder) &&
		i.cebEpoch == expected.cebEpoch && i.holderControlEpoch == expected.holderControlEpoch
}

// checkForwardEligibilityWindow enforces the common CEB/control coordinate,
// canonical-final decision and inclusive C4 window (A1083-1091).
func checkForwardEligibilityWindow(expected holderFactorIdentity, headerMs uint64, fact *holderEligibilityFact) error {
	if fact == nil || !fact.canonicalFinal || !fact.identity.matches(expected) ||
		headerMs < fact.validFrom || headerMs > fact.validUntil {
		return errForwardEligibilityFactor
	}
	return nil
}

// checkGatedDirectSourceEligibility checks C2/C4 and conditional C1. A
// false sourceMustRemainEligible is an explicitly decoded CEB selection of
// the ordinary disposal rule; nil means the CEB policy was not resolved.
func checkGatedDirectSourceEligibility(expected holderFactorIdentity, headerMs uint64, sourceMustRemainEligible *bool,
	fact *holderEligibilityFact) error {
	if err := checkForwardEligibilityWindow(expected, headerMs, fact); err != nil {
		return err
	}
	if sourceMustRemainEligible == nil || !fact.maySend || fact.transferLocked ||
		(*sourceMustRemainEligible && !fact.mayHold) {
		return errForwardEligibilityFactor
	}
	return nil
}

// checkGatedDirectDestinationEligibility checks C1/C3/C4 at the actual
// credit locus. It does not implement the distinct terminal-sink waiver.
func checkGatedDirectDestinationEligibility(expected holderFactorIdentity, headerMs uint64, fact *holderEligibilityFact) error {
	if err := checkForwardEligibilityWindow(expected, headerMs, fact); err != nil {
		return err
	}
	if !fact.mayHold || !fact.mayReceive || fact.receiveLocked {
		return errForwardEligibilityFactor
	}
	return nil
}

// checkGatedDirectFinancialCrime checks D1 for one holder at its actual
// locus. Neither this nor the eligibility checks authorize an effect:
// A/B/D4/E1, native authentication, route shape, CEB capability, journal and
// settlement obligations remain independent. No ordinary ESDT dispatch is
// changed; there is no calling product route before the qualified owner.
func checkGatedDirectFinancialCrime(expected holderFactorIdentity, headerMs uint64, fact *holderFinancialCrimeFact) error {
	if fact == nil || !fact.canonicalFinal || !fact.identity.matches(expected) ||
		!fact.cleared || headerMs > fact.clearanceValidUntil {
		return errForwardComplianceFactor
	}
	return nil
}

// checkGatedDirectHolderPair is the read-only C/D subset of Q14/Q50.1 for
// a single gated-direct transfer. Both identities must have been selected
// from the same current CEB, with each holder's independently current control
// epoch. The canonical decision owner still supplies provenance; this
// conjunction does not establish A/B/D4/E1, the native prelude, or a price,
// and is not permission to dispatch or apply a native operation.
func checkGatedDirectHolderPair(source, destination holderFactorIdentity, headerMs uint64, sourceMustRemainEligible *bool,
	sourceEligibility, destinationEligibility *holderEligibilityFact, sourceCrime, destinationCrime *holderFinancialCrimeFact) error {
	if !bytes.Equal(source.token, destination.token) || source.cebEpoch != destination.cebEpoch {
		return errForwardEligibilityFactor
	}
	if err := checkGatedDirectSourceEligibility(source, headerMs, sourceMustRemainEligible, sourceEligibility); err != nil {
		return err
	}
	if err := checkGatedDirectFinancialCrime(source, headerMs, sourceCrime); err != nil {
		return err
	}
	if err := checkGatedDirectDestinationEligibility(destination, headerMs, destinationEligibility); err != nil {
		return err
	}
	return checkGatedDirectFinancialCrime(destination, headerMs, destinationCrime)
}
