package uq08oracle

import (
	"strings"
	"testing"
)

func h(s string) string { return strings.Repeat(s, 64) }

func casePair(which string) (Expected, Observed) {
	e := Expected{Case: which, Variant: "metachain-interruption", OperationHash: h("1"), EffectLegHash: h("8"),
		SelectionSHA256: h("2"), Phase: "source-executed", ValueOwner: "source-effect",
		GasPayer: "payer-a", ReturnBeneficiary: "beneficiary-a", Boundary: "export",
		SourceDebits: 1, ExecutionObserved: true, FinalityObserved: false}
	o := Observed{OperationHash: e.OperationHash, EffectLegHash: e.EffectLegHash, CanonicalSource: true,
		CanonicalDestination: true, CanonicalMetachain: true,
		SourceHeaderHash: h("3"), DestinationHeaderHash: h("4"), MetachainHeaderHash: h("5"),
		Phase: e.Phase, ValueOwner: e.ValueOwner, GasPayer: e.GasPayer,
		ReturnBeneficiary: e.ReturnBeneficiary, SourceDebits: 1,
		CarrierHash: h("6"), CarrierOperationHash: e.OperationHash, CarrierLegHash: e.EffectLegHash,
		ObligationHash: h("7"), ObligationOperationHash: e.OperationHash, ObligationLegHash: e.EffectLegHash,
		ReplayBarrier: true, PrerequisitesRestored: true, FundedContinuation: true,
		ExecutionObserved: true, Resumed: true}
	return e, o
}

func TestSQ16CaseOracle(t *testing.T) {
	e, o := casePair("SQ-16")
	if err := VerifySQ16(e, o); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*Observed){
		"lost obligation":      func(o *Observed) { o.ObligationHash = "" },
		"foreign carrier":      func(o *Observed) { o.CarrierOperationHash = h("9") },
		"foreign leg":          func(o *Observed) { o.ObligationLegHash = h("9") },
		"duplicate debit":      func(o *Observed) { o.SourceDebits = 2 },
		"credit and return":    func(o *Observed) { o.DestinationCredits, o.SourceReturns = 1, 1 },
		"second refund":        func(o *Observed) { o.GasRefunds = 2 },
		"replay lost":          func(o *Observed) { o.ReplayBarrier = false },
		"unfunded restoration": func(o *Observed) { o.FundedContinuation = false },
		"wrong phase":          func(o *Observed) { o.Phase = "completed" },
		"wrong owner":          func(o *Observed) { o.ValueOwner = "destination" },
		"no metachain head":    func(o *Observed) { o.MetachainHeaderHash = "" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			bad := o
			mutate(&bad)
			if err := VerifySQ16(e, bad); err == nil {
				t.Fatal("corrupt case passed")
			}
		})
	}
	badSelection := e
	badSelection.SelectionSHA256 = "unreviewed"
	if err := VerifySQ16(badSelection, o); err == nil {
		t.Fatal("unbound selection accepted")
	}
	badExpected := e
	badExpected.SourceDebits = 2
	o.SourceDebits = 2
	if err := VerifySQ16(badExpected, o); err == nil {
		t.Fatal("reviewed case cannot permit second debit")
	}
	o.SourceDebits = 1
	badBoundary := e
	badBoundary.Boundary = "submission-timer"
	if err := VerifySQ16(badBoundary, o); err == nil {
		t.Fatal("timer substituted for boundary")
	}
	missingHead := o
	missingHead.CanonicalMetachain = false
	if err := VerifySQ16(e, missingHead); err == nil {
		t.Fatal("unconfirmed head accepted")
	}
	badTerminal := o
	badTerminal.ObligationHash, badTerminal.CarrierHash = "", ""
	badTerminal.TerminalEvidenceHash, badTerminal.TerminalOperationHash = h("a"), h("f")
	badTerminal.TerminalLegHash = e.EffectLegHash
	if err := VerifySQ16(e, badTerminal); err == nil {
		t.Fatal("foreign terminal accepted")
	}
	terminal := o
	terminal.ObligationHash, terminal.CarrierHash = "", ""
	terminal.TerminalEvidenceHash, terminal.TerminalOperationHash = h("a"), e.OperationHash
	terminal.TerminalLegHash = e.EffectLegHash
	if err := VerifySQ16(e, terminal); err != nil {
		t.Fatal(err)
	}
}

func TestSQ18CaseOracle(t *testing.T) {
	e, o := casePair("SQ-18")
	for variant := range interruptionVariants {
		t.Run(variant, func(t *testing.T) {
			e.Variant = variant
			if err := VerifySQ18(e, o); err != nil {
				t.Fatal(err)
			}
		})
	}
	cases := map[string]func(*Observed){
		"final without execution": func(o *Observed) { o.ExecutionObserved = false; o.FinalityObserved = true },
		"duplicate result":        func(o *Observed) { o.DestinationCredits = 2 },
		"replay lost":             func(o *Observed) { o.ReplayBarrier = false },
		"no resumption":           func(o *Observed) { o.Resumed = false },
		"no obligation":           func(o *Observed) { o.ObligationHash = "" },
		"foreign obligation":      func(o *Observed) { o.ObligationOperationHash = h("f") },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			bad := o
			mutate(&bad)
			if err := VerifySQ18(e, bad); err == nil {
				t.Fatal("corrupt case passed")
			}
		})
	}
	lag := o
	lag.FinalityObserved = false
	if err := VerifySQ18(e, lag); err != nil {
		t.Fatal(err)
	}
	badVariant := e
	badVariant.Variant = "resubmission"
	if err := VerifySQ18(badVariant, o); err == nil {
		t.Fatal("API resubmission substituted for delivery")
	}
	badFinality := o
	badFinality.FinalityObserved = true
	if err := VerifySQ18(e, badFinality); err == nil {
		t.Fatal("wrong phase finality accepted")
	}
	badTerminal := o
	badTerminal.ObligationHash = ""
	badTerminal.TerminalEvidenceHash, badTerminal.TerminalOperationHash = h("a"), h("f")
	badTerminal.TerminalLegHash = e.EffectLegHash
	if err := VerifySQ18(e, badTerminal); err == nil {
		t.Fatal("foreign terminal accepted")
	}
	// A source header may be final while destination execution is still
	// pending; the independent case specifies which observation is expected.
	sourceFinal := e
	sourceFinal.ExecutionObserved, sourceFinal.FinalityObserved = false, true
	pending := o
	pending.ExecutionObserved, pending.FinalityObserved = false, true
	if err := VerifySQ18(sourceFinal, pending); err != nil {
		t.Fatal(err)
	}
}
