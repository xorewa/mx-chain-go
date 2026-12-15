// Package uq08oracle checks the case-specific observations required by
// SQ-16–SQ-18. It never constructs a transaction, authorizes a fault or
// treats an API status as canonical evidence by itself.
package uq08oracle

import (
	"errors"
	"regexp"
)

// The independent case selection supplies Expected only after its own review.
// The evidence producer supplies Observed from canonical and persisted reads.
// Keeping them separate prevents the readback from choosing its own answer.
type Expected struct {
	Case               string `json:"case"`
	Variant            string `json:"variant"`
	OperationHash      string `json:"operation_hash"`
	EffectLegHash      string `json:"effect_leg_hash"`
	SelectionSHA256    string `json:"selection_sha256"`
	Phase              string `json:"phase"`
	ValueOwner         string `json:"value_owner"`
	GasPayer           string `json:"gas_payer"`
	ReturnBeneficiary  string `json:"return_beneficiary"`
	Boundary           string `json:"boundary"`
	SourceDebits       uint32 `json:"source_debits"`
	DestinationCredits uint32 `json:"destination_credits"`
	SourceReturns      uint32 `json:"source_returns"`
	GasRefunds         uint32 `json:"gas_refunds"`
	ExecutionObserved  bool   `json:"execution_observed"`
	FinalityObserved   bool   `json:"finality_observed"`
}

type Observed struct {
	OperationHash           string `json:"operation_hash"`
	EffectLegHash           string `json:"effect_leg_hash"`
	CanonicalSource         bool   `json:"canonical_source"`
	CanonicalDestination    bool   `json:"canonical_destination"`
	CanonicalMetachain      bool   `json:"canonical_metachain"`
	SourceHeaderHash        string `json:"source_header_hash"`
	DestinationHeaderHash   string `json:"destination_header_hash"`
	MetachainHeaderHash     string `json:"metachain_header_hash"`
	Phase                   string `json:"phase"`
	ValueOwner              string `json:"value_owner"`
	GasPayer                string `json:"gas_payer"`
	ReturnBeneficiary       string `json:"return_beneficiary"`
	SourceDebits            uint32 `json:"source_debits"`
	DestinationCredits      uint32 `json:"destination_credits"`
	SourceReturns           uint32 `json:"source_returns"`
	GasRefunds              uint32 `json:"gas_refunds"`
	SecondMutation          bool   `json:"second_mutation"`
	CarrierHash             string `json:"carrier_hash"`
	CarrierOperationHash    string `json:"carrier_operation_hash"`
	CarrierLegHash          string `json:"carrier_leg_hash"`
	ObligationHash          string `json:"obligation_hash"`
	ObligationOperationHash string `json:"obligation_operation_hash"`
	ObligationLegHash       string `json:"obligation_leg_hash"`
	TerminalEvidenceHash    string `json:"terminal_evidence_hash"`
	TerminalOperationHash   string `json:"terminal_operation_hash"`
	TerminalLegHash         string `json:"terminal_leg_hash"`
	ReplayBarrier           bool   `json:"replay_barrier"`
	PrerequisitesRestored   bool   `json:"prerequisites_restored"`
	FundedContinuation      bool   `json:"funded_continuation"`
	ExecutionObserved       bool   `json:"execution_observed"`
	FinalityObserved        bool   `json:"finality_observed"`
	Resumed                 bool   `json:"resumed"`
}

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

var boundaries = map[string]bool{
	"source-debit": true, "outcome-creation": true, "export": true,
	"destination-application": true, "source-receipt-or-refund": true,
	"completion": true, "replay-persistence": true,
}

var interruptionVariants = map[string]bool{
	"metachain-interruption": true, "shard-interruption": true,
	"backlog": true, "duplicate-delivery": true, "reordered-delivery": true,
	"supported-reorganisation": true, "supported-reassignment": true,
}

func validate(e Expected, o Observed) error {
	if !hex64.MatchString(e.OperationHash) || !hex64.MatchString(e.EffectLegHash) ||
		!hex64.MatchString(e.SelectionSHA256) || o.OperationHash != e.OperationHash ||
		o.EffectLegHash != e.EffectLegHash {
		return errors.New("unbound operation or case selection")
	}
	if !o.CanonicalSource || !o.CanonicalDestination || !o.CanonicalMetachain {
		return errors.New("three-shard canonical evidence incomplete")
	}
	if !hex64.MatchString(o.SourceHeaderHash) || !hex64.MatchString(o.DestinationHeaderHash) ||
		!hex64.MatchString(o.MetachainHeaderHash) {
		return errors.New("canonical header identities missing")
	}
	if e.Phase == "" || e.ValueOwner == "" || e.GasPayer == "" ||
		e.ReturnBeneficiary == "" || o.Phase != e.Phase ||
		o.ValueOwner != e.ValueOwner || o.GasPayer != e.GasPayer ||
		o.ReturnBeneficiary != e.ReturnBeneficiary {
		return errors.New("phase or value/gas ownership differs from independent case")
	}
	if o.SourceDebits != e.SourceDebits || o.DestinationCredits != e.DestinationCredits ||
		o.SourceReturns != e.SourceReturns || o.GasRefunds != e.GasRefunds || o.SecondMutation {
		return errors.New("debit, credit, return, refund or mutation differs from independent case")
	}
	if e.SourceDebits > 1 || e.DestinationCredits > 1 || e.SourceReturns > 1 ||
		e.GasRefunds > 1 || (e.DestinationCredits == 1 && e.SourceReturns == 1) {
		return errors.New("independent case permits a second per-leg mutation")
	}
	return nil
}

// VerifySQ16 requires retained correlated carrier/obligation or terminal
// proof, and funded progress after declared prerequisites have returned.
// A local process stop does not stand for a deterministic all-validator error.
func VerifySQ16(e Expected, o Observed) error {
	if e.Case != "SQ-16" || !boundaries[e.Boundary] {
		return errors.New("SQ-16 boundary selection missing")
	}
	if err := validate(e, o); err != nil {
		return err
	}
	if o.ObligationHash == "" && o.TerminalEvidenceHash == "" {
		return errors.New("lost obligation and no terminal evidence")
	}
	if o.ObligationHash != "" && (!hex64.MatchString(o.CarrierHash) ||
		!hex64.MatchString(o.ObligationHash) ||
		o.CarrierOperationHash != e.OperationHash || o.ObligationOperationHash != e.OperationHash ||
		o.CarrierLegHash != e.EffectLegHash || o.ObligationLegHash != e.EffectLegHash) {
		return errors.New("uncorrelated carrier or obligation")
	}
	if o.TerminalEvidenceHash != "" && (!hex64.MatchString(o.TerminalEvidenceHash) ||
		o.TerminalOperationHash != e.OperationHash || o.TerminalLegHash != e.EffectLegHash) {
		return errors.New("invalid terminal evidence identity")
	}
	if !o.ReplayBarrier {
		return errors.New("replay barrier absent")
	}
	if o.PrerequisitesRestored && !o.FundedContinuation {
		return errors.New("funded supported continuation absent")
	}
	return nil
}

// VerifySQ18 checks the original operation across interruption and replay.
// Execution and finality remain separate observations, including during lag.
func VerifySQ18(e Expected, o Observed) error {
	if e.Case != "SQ-18" || !interruptionVariants[e.Variant] {
		return errors.New("SQ-18 interruption variant missing")
	}
	if err := validate(e, o); err != nil {
		return err
	}
	if !o.ReplayBarrier {
		return errors.New("replay barrier absent")
	}
	if o.ExecutionObserved != e.ExecutionObserved || o.FinalityObserved != e.FinalityObserved {
		return errors.New("execution or finality differs from phase-specific case")
	}
	if o.PrerequisitesRestored && !o.Resumed {
		return errors.New("supported resumption absent")
	}
	if o.ObligationHash == "" && o.TerminalEvidenceHash == "" {
		return errors.New("pending obligation or terminal evidence absent")
	}
	if o.ObligationHash != "" && (!hex64.MatchString(o.ObligationHash) ||
		o.ObligationOperationHash != e.OperationHash || o.ObligationLegHash != e.EffectLegHash) {
		return errors.New("uncorrelated pending obligation")
	}
	if o.TerminalEvidenceHash != "" && (!hex64.MatchString(o.TerminalEvidenceHash) ||
		o.TerminalOperationHash != e.OperationHash || o.TerminalLegHash != e.EffectLegHash) {
		return errors.New("uncorrelated terminal evidence")
	}
	return nil
}
