package drwa

import (
	"math/big"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// SP2-48 S03/S05. Detached competent external record coordinates, not native
// claims or payment authorization. Versions and original obligation identity
// are independently authenticated by the external records owner.
type syntheticClaimBinding struct {
	programme, obligation, token, units, beneficiary, entitlement, operation string
	nonce, version                                                           uint64
	quantity                                                                 *big.Int
}

func (b syntheticClaimBinding) valid(maxAmountBytes int) bool {
	_, err := syntheticTerminalDesignFor(b.programme)
	return err == nil && vmcommon.ValidateToken([]byte(b.token)) && b.obligation != "" &&
		b.units != "" && b.beneficiary != "" && b.entitlement != "" && b.operation != "" &&
		b.version != 0 && supplyIntegerFits(b.quantity, maxAmountBytes) && b.quantity.Sign() > 0
}

func (b syntheticClaimBinding) matches(current syntheticClaimBinding, maxAmountBytes int) bool {
	return b.valid(maxAmountBytes) && current.valid(maxAmountBytes) &&
		b.programme == current.programme && b.obligation == current.obligation && b.token == current.token &&
		b.nonce == current.nonce && b.units == current.units && b.beneficiary == current.beneficiary &&
		b.entitlement == current.entitlement && b.operation == current.operation &&
		b.version == current.version && b.quantity.Cmp(current.quantity) == 0
}

type syntheticPaymentAssessment struct {
	method                                                                            string
	matched, canonical, undisputed, captured, receivingEvidence, reconciled, returned bool
	capturedAt                                                                        HeaderMilliseconds
}

func (a syntheticPaymentAssessment) final(at HeaderMilliseconds) bool {
	if !a.matched || !a.undisputed || a.returned {
		return false
	}
	switch a.method {
	case "S1":
		return a.canonical
	case "S2":
		return a.captured && a.reconciled && at >= a.capturedAt && at-a.capturedAt >= 60000
	case "S3":
		return a.receivingEvidence && a.reconciled
	default:
		return false
	}
}

// Exact full fulfilment only; default/noncash does not imply discharge.
// Payment and token outcomes are separate, authenticated external observations.
type syntheticClaimAssessment struct {
	binding                                            syntheticClaimBinding
	payment                                            syntheticPaymentAssessment
	fulfilled                                          *big.Int
	paymentEvidence                                    string
	independentlyReviewed, current, defaulted, noncash bool
}

func assessSyntheticClaim(expected syntheticClaimBinding, a syntheticClaimAssessment, at HeaderMilliseconds, maxAmountBytes int) error {
	if !a.current || !a.independentlyReviewed || a.defaulted || a.noncash || a.paymentEvidence == "" ||
		!a.binding.matches(expected, maxAmountBytes) || !a.payment.final(at) ||
		!supplyIntegerFits(a.fulfilled, maxAmountBytes) || a.fulfilled.Cmp(expected.quantity) != 0 {
		return errSupplyAccounting
	}
	return nil
}

// Only the exact S05 fixture may represent the separately evidenced absence
// of attached claims. Labels never supply authority; both independently
// verified evidence and review are required. No native admission is returned.
type syntheticClaimFreeAssessment struct {
	programme, unitSelection, evidence, recordsActor, approvalActor  string
	current, recordsVerified, independentlyReviewed, nativeAdmission bool
}

func assessSyntheticClaimFree(programme, units string, a syntheticClaimFreeAssessment) error {
	if _, err := syntheticTerminalDesignFor(programme); err != nil || a.programme != programme ||
		units != programme+"-claim-free-unit-selection" || a.unitSelection != units ||
		a.evidence != programme+"-claim-free-evidence" ||
		a.recordsActor != programme+"-function-3" || a.approvalActor != programme+"-function-5" ||
		!a.current || !a.recordsVerified || !a.independentlyReviewed || a.nativeAdmission {
		return keepNodeLocalFault(err, errSupplyAccounting)
	}
	return nil
}

// S03 exact settlement scope; amounts are bounded native integral quantities,
// not prices inferred by the node. The caller supplies the current externally
// reconciled version and separately authenticates payment and delivery records.
type syntheticSettlementBinding struct {
	programme, order, issuerOrSeller, buyerOrBeneficiary, token string
	asset, network, currency, payer, payee, cancellationTerms   string
	nonce, version                                              uint64
	expiry, asOf                                                HeaderMilliseconds
	quantity, amount                                            *big.Int
}

func (b syntheticSettlementBinding) valid(maxAmountBytes int) bool {
	_, err := syntheticTerminalDesignFor(b.programme)
	return err == nil && vmcommon.ValidateToken([]byte(b.token)) &&
		b.order != "" && b.issuerOrSeller != "" && b.buyerOrBeneficiary != "" && b.asset != "" &&
		b.network != "" && b.currency != "" && b.payer != "" && b.payee != "" && b.cancellationTerms != "" &&
		b.version != 0 && b.asOf <= b.expiry && supplyIntegerFits(b.quantity, maxAmountBytes) && b.quantity.Sign() > 0 &&
		supplyIntegerFits(b.amount, maxAmountBytes) && b.amount.Sign() > 0
}

func (b syntheticSettlementBinding) matches(expected syntheticSettlementBinding, maxAmountBytes int) bool {
	if !b.valid(maxAmountBytes) || !expected.valid(maxAmountBytes) ||
		b.quantity.Cmp(expected.quantity) != 0 || b.amount.Cmp(expected.amount) != 0 {
		return false
	}
	b.quantity, b.amount, expected.quantity, expected.amount = nil, nil, nil, nil
	return b == expected
}

type syntheticDeliveryAssessment struct {
	binding                                                                                  syntheticSettlementBinding
	payment                                                                                  syntheticPaymentAssessment
	currentPermissions, lawfulSigner, exactNativeAuthorization, reconciledBeforeContinuation bool
	priorSubmissionPossible, unmatchedOrDuplicate                                            bool
}

// This is a consistency check on supplied external evidence, not a native
// route or a submission controller. Positive admission remains closed.
func assessSyntheticDelivery(expected syntheticSettlementBinding, a syntheticDeliveryAssessment, at HeaderMilliseconds, maxAmountBytes int) error {
	if !a.binding.matches(expected, maxAmountBytes) || at < expected.asOf || at > expected.expiry ||
		!a.payment.final(at) || !a.currentPermissions || !a.lawfulSigner || !a.exactNativeAuthorization ||
		!a.reconciledBeforeContinuation || a.priorSubmissionPossible || a.unmatchedOrDuplicate {
		return errSupplyAccounting
	}
	return nil
}

type syntheticRefundAssessment struct {
	binding                                                                             syntheticSettlementBinding
	destination, asset, currency                                                        string
	originalPayerAuthenticated, paymentReconciled, deliveryRejected, noSubmissionProved bool
	allAuthorizationsExtinguished, independentApproval, fundingRetained                 bool
}

// Expiry/timeout alone does not establish non-submission. The original
// settlement record remains bound even after expiry. No refund is performed.
func assessSyntheticRefund(expected syntheticSettlementBinding, a syntheticRefundAssessment, maxAmountBytes int) error {
	if !a.binding.matches(expected, maxAmountBytes) || a.destination != expected.payer ||
		a.asset != expected.asset || a.currency != expected.currency || !a.originalPayerAuthenticated ||
		!a.paymentReconciled || (!a.deliveryRejected && !a.noSubmissionProved) ||
		!a.allAuthorizationsExtinguished || !a.independentApproval || !a.fundingRetained {
		return errSupplyAccounting
	}
	return nil
}

// Every independently determined claim allocation must be covered; one
// beneficiary's excess payment cannot discharge another. The expected list
// comes from the complete competent attached-claim determination.
func assessSyntheticClaimSet(expected []syntheticClaimBinding, observed []syntheticClaimAssessment, at HeaderMilliseconds, maxEntries, maxAmountBytes int) error {
	if len(expected) == 0 || len(expected) != len(observed) || len(expected) > maxEntries {
		return errSupplyAccounting
	}
	type allocationKey struct{ programme, obligation, units, beneficiary string }
	key := func(b syntheticClaimBinding) allocationKey {
		return allocationKey{b.programme, b.obligation, b.units, b.beneficiary}
	}
	index := make(map[allocationKey]syntheticClaimBinding, len(expected))
	for _, b := range expected {
		k := key(b)
		if _, ok := index[k]; ok || !b.valid(maxAmountBytes) || b.programme != expected[0].programme ||
			b.token != expected[0].token || b.nonce != expected[0].nonce {
			return errSupplyAccounting
		}
		index[k] = b
	}
	for _, a := range observed {
		k := key(a.binding)
		b, ok := index[k]
		if !ok || assessSyntheticClaim(b, a, at, maxAmountBytes) != nil {
			return errSupplyAccounting
		}
		delete(index, k)
	}
	return nil
}

// Selected S03 exceptional settlement outcomes. These are retained external
// obligations, not commands, native refunds, automatic reissue or a supply
// mutation. Canonical burn state is provided separately from payment evidence.
type syntheticSettlementContinuation struct {
	binding                                                                    syntheticSettlementBinding
	paymentEvidenceCurrent, canonicalBurnEvidenceCurrent                       bool
	paymentReversed, terminalPaymentFailed, methodFinalPaid, canonicallyBurned bool
}
type syntheticSettlementObligations struct {
	retainFunding, outstandingClaim, reconcileBurn, preventDuplicatePayoutOrResale, escalateIncident bool
}

func assessSyntheticSettlementContinuation(expected syntheticSettlementBinding, a syntheticSettlementContinuation, maxAmountBytes int) (syntheticSettlementObligations, error) {
	if !a.binding.matches(expected, maxAmountBytes) || !a.paymentEvidenceCurrent || !a.canonicalBurnEvidenceCurrent {
		return syntheticSettlementObligations{}, errSupplyAccounting
	}
	switch {
	case a.canonicallyBurned && a.paymentReversed:
		// Exceptional reversal is a funded SPV liability and an independently
		// reconciled incident, never reversal of the canonical token history.
		return syntheticSettlementObligations{retainFunding: true, escalateIncident: true}, nil
	case !a.canonicallyBurned && a.terminalPaymentFailed && !a.methodFinalPaid:
		return syntheticSettlementObligations{retainFunding: true, outstandingClaim: true}, nil
	case !a.canonicallyBurned && a.methodFinalPaid && !a.paymentReversed && !a.terminalPaymentFailed:
		return syntheticSettlementObligations{retainFunding: true, reconcileBurn: true, preventDuplicatePayoutOrResale: true}, nil
	default:
		return syntheticSettlementObligations{}, errSupplyAccounting
	}
}
