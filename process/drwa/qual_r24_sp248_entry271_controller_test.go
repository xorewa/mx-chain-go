package drwa

import (
	"errors"
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

const qual271Programme = "synthetic-sp2-03-programme-1"

var qual271Limits = syntheticControllerLimits{entries: 10, amountBytes: 8, revisions: 5}

func qual271State() syntheticProgrammeControlSnapshot {
	path := func(name string) syntheticIssuerPathEvidence {
		return syntheticIssuerPathEvidence{"synthetic-" + name + "-inventory", "synthetic-" + name + "-grants", "synthetic-" + name + "-outcomes", "synthetic-" + name + "-settlement"}
	}
	holds := func(subject, id string, quantity int64) syntheticHoldingsSnapshot {
		return syntheticHoldingsSnapshot{programme: qual271Programme, subject: subject, policyVersion: 1, recordVersion: 1, supplyVersion: 1, at: 100,
			canonicalSupply: big.NewInt(400), reconciled: true, interests: []syntheticHoldingInterest{{id, subject, big.NewInt(quantity)}}}
	}
	history := syntheticAttributionRevision{snapshot: claimAttributionSnapshot{programme: qual271Programme, version: 1, entries: []claimAttributionEntry{
		{original: "synthetic-pending-claim", subject: "synthetic-A", token: "TEST-abcdef", lotAcquired: 1, quantity: big.NewInt(4), kind: attributionFulfilledNotBurned},
	}}, allocations: []syntheticClaimAllocation{{"synthetic-pending-claim", "synthetic-allocation-original", "synthetic-A", big.NewInt(4)}}, association: "synthetic-initial-independent-review"}
	return syntheticProgrammeControlSnapshot{programme: qual271Programme, version: 1, primary: path("primary"), secondary: path("secondary"), administrative: path("admin"),
		authorityInventory: "synthetic-independent-authority-inventory", allNonceExposure: "synthetic-independent-all-nonce-evidence", holdings: []syntheticHoldingsSnapshot{holds("synthetic-A", "synthetic-held-A", 65), holds("synthetic-B", "synthetic-held-B", 4)}, history: []syntheticAttributionRevision{history}}
}

// The verifier is a labelled supplier of independent expected inputs, never
// a native authority or assertion of actual coverage of all issuer routes.
type qual271Verifier struct{ failCurrent, failCorrection, failReservation, failReconciliation bool }

func (v *qual271Verifier) IsInterfaceNil() bool { return v == nil }
func (v *qual271Verifier) VerifySyntheticControlCurrent(s syntheticProgrammeControlSnapshot) error {
	expected := qual271State()
	if v.failCurrent || s.programme != expected.programme || s.primary != expected.primary || s.secondary != expected.secondary || s.administrative != expected.administrative ||
		s.authorityInventory != expected.authorityInventory || s.allNonceExposure != expected.allNonceExposure {
		return errSupplyAccounting
	}
	return nil
}
func (v *qual271Verifier) VerifySyntheticControlCorrection(before, after syntheticProgrammeControlSnapshot) error {
	if v.failCorrection || len(after.history) != len(before.history)+1 || after.history[len(after.history)-1].association != "synthetic-independent-correction-review" {
		return errSupplyAccounting
	}
	return nil
}
func (v *qual271Verifier) VerifySyntheticControlReservation(s syntheticProgrammeControlSnapshot, r syntheticHoldingInterest) error {
	if v.failReservation || s.programme != qual271Programme || r.identity == "" {
		return errSupplyAccounting
	}
	return nil
}

func (v *qual271Verifier) VerifySyntheticControlReconciliation(s syntheticProgrammeControlSnapshot, r syntheticReconciliationReceipt) error {
	if v.failReconciliation || s.programme != qual271Programme || r.evidence == "" {
		return errSupplyAccounting
	}
	return nil
}

type qual271MemoryOwner struct {
	state                   syntheticProgrammeControlSnapshot
	skip, twice, failCommit bool
}

func (o *qual271MemoryOwner) IsInterfaceNil() bool { return o == nil }
func (o *qual271MemoryOwner) WithSyntheticProgrammeControl(_ string, transition func(syntheticProgrammeControlSnapshot) (syntheticProgrammeControlSnapshot, error)) error {
	if o.skip {
		return nil
	}
	next, err := transition(o.state)
	if err != nil {
		return err
	}
	if o.twice {
		_, err = transition(o.state)
		return err
	}
	if o.failCommit {
		return errors.New("synthetic external commit failure")
	}
	o.state = next
	return nil
}

func qual271Correction(s syntheticProgrammeControlSnapshot) (syntheticAttributionRevision, []syntheticHoldingsSnapshot) {
	next := cloneSyntheticControl(s)
	last := next.history[len(next.history)-1]
	last.snapshot.predecessor, last.snapshot.version = last.snapshot.version, last.snapshot.version+1
	last.snapshot.entries[0].subject = "synthetic-B"
	last.allocations = []syntheticClaimAllocation{{"synthetic-pending-claim", "synthetic-allocation-corrected-A", "synthetic-A", big.NewInt(1)}, {"synthetic-pending-claim", "synthetic-allocation-corrected-B", "synthetic-B", big.NewInt(3)}}
	last.association = "synthetic-independent-correction-review"
	next.holdings[0].interests[0].subject = "synthetic-B"
	next.holdings[1].interests = append(next.holdings[1].interests, next.holdings[0].interests[0])
	next.holdings[0].interests = nil
	for i := range next.holdings {
		next.holdings[i].recordVersion++
	}
	return last, next.holdings
}

func TestQualR24SP248Entry271ControlStructure(t *testing.T) {
	validate := func(t *testing.T, s syntheticProgrammeControlSnapshot, l syntheticControllerLimits) error {
		t.Helper()
		var err error
		require.NotPanics(t, func() { err = validateSyntheticControl(s, l) }, "invalid control must refuse without panic")
		return err
	}
	require.NoError(t, validate(t, qual271State(), qual271Limits))
	for _, c := range []struct {
		name   string
		change func(*syntheticProgrammeControlSnapshot)
	}{
		{"unknown programme", func(s *syntheticProgrammeControlSnapshot) { s.programme = "unknown" }},
		{"zero version", func(s *syntheticProgrammeControlSnapshot) { s.version = 0 }},
		{"no holdings", func(s *syntheticProgrammeControlSnapshot) { s.holdings = nil }},
		{"no inventory", func(s *syntheticProgrammeControlSnapshot) { s.authorityInventory = "" }},
		{"no all nonce evidence", func(s *syntheticProgrammeControlSnapshot) { s.allNonceExposure = "" }},
		{"no primary inventory", func(s *syntheticProgrammeControlSnapshot) { s.primary.inventory = "" }},
		{"no secondary grants", func(s *syntheticProgrammeControlSnapshot) { s.secondary.grants = "" }},
		{"no admin outcomes", func(s *syntheticProgrammeControlSnapshot) { s.administrative.outcomes = "" }},
		{"no settlement", func(s *syntheticProgrammeControlSnapshot) { s.administrative.settlement = "" }},
		{"wrong holdings programme", func(s *syntheticProgrammeControlSnapshot) { s.holdings[1].programme = "other" }},
		{"stale holdings version", func(s *syntheticProgrammeControlSnapshot) { s.holdings[1].recordVersion++ }},
		{"duplicate subject", func(s *syntheticProgrammeControlSnapshot) {
			s.holdings[1].subject = s.holdings[0].subject
			s.holdings[1].interests[0].subject = s.holdings[0].subject
		}},
		{"wrong policy version", func(s *syntheticProgrammeControlSnapshot) { s.holdings[1].policyVersion++ }},
		{"wrong supply version", func(s *syntheticProgrammeControlSnapshot) { s.holdings[1].supplyVersion++ }},
		{"wrong as of", func(s *syntheticProgrammeControlSnapshot) { s.holdings[1].at++ }},
		{"wrong denominator", func(s *syntheticProgrammeControlSnapshot) { s.holdings[1].canonicalSupply = big.NewInt(401) }},
		{"unavailable denominator", func(s *syntheticProgrammeControlSnapshot) { s.holdings[0].canonicalSupply = nil }},
		{"unreconciled", func(s *syntheticProgrammeControlSnapshot) { s.holdings[1].reconciled = false }},
		{"duplicate original interest", func(s *syntheticProgrammeControlSnapshot) {
			s.holdings[1].interests[0].identity = s.holdings[0].interests[0].identity
		}},
		{"wrong history programme", func(s *syntheticProgrammeControlSnapshot) {
			s.history[0].snapshot.programme = "synthetic-sp2-03-programme-2"
		}},
		{"unreviewed", func(s *syntheticProgrammeControlSnapshot) { s.history[0].association = "" }},
		{"invalid allocation", func(s *syntheticProgrammeControlSnapshot) { s.history[0].allocations = nil }},
		{"missing genesis", func(s *syntheticProgrammeControlSnapshot) { s.history[0].snapshot.predecessor = 1 }},
		{"duplicate association", func(s *syntheticProgrammeControlSnapshot) {
			r, _ := qual271Correction(*s)
			r.association = s.history[0].association
			s.history = append(s.history, r)
		}},
		{"broken history", func(s *syntheticProgrammeControlSnapshot) {
			r, _ := qual271Correction(*s)
			r.snapshot.predecessor++
			s.history = append(s.history, r)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := qual271State()
			require.Len(t, s.holdings, 2)
			require.Len(t, s.holdings[0].interests, 1)
			require.Len(t, s.holdings[1].interests, 1)
			require.Len(t, s.history, 1)
			require.Len(t, s.history[0].snapshot.entries, 1)
			c.change(&s)
			require.ErrorIs(t, validate(t, s, qual271Limits), errSupplyAccounting)
		})
	}
	for _, l := range []syntheticControllerLimits{{0, 8, 5}, {10, 0, 5}, {10, 8, 0}, {1, 8, 5}} {
		require.ErrorIs(t, validate(t, qual271State(), l), errSupplyAccounting)
	}
	s := qual271State()
	l := qual271Limits
	l.entries = 2
	extra := syntheticHoldingInterest{"synthetic-extra", "synthetic-B", big.NewInt(1)}
	require.Len(t, s.holdings, 2)
	s.holdings[1].interests = append(s.holdings[1].interests, extra)
	require.ErrorIs(t, validate(t, s, l), errSupplyAccounting)
	s = qual271State()
	require.Len(t, s.holdings, 2)
	require.Len(t, s.holdings[0].interests, 1)
	s.holdings[0].interests[0].quantity = big.NewInt(101)
	require.NoError(t, validate(t, s, qual271Limits), "existing excess is retained, not capacity")
}

func TestQualR24SP248Entry271ControlTransaction(t *testing.T) {
	v := &qual271Verifier{}
	request := syntheticHoldingInterest{"synthetic-primary-reservation", "synthetic-A", big.NewInt(10)}
	for _, c := range []struct {
		name   string
		change func(*qual271MemoryOwner, *qual271Verifier, *syntheticHoldingInterest, *uint64)
	}{
		{"skip callback", func(o *qual271MemoryOwner, _ *qual271Verifier, _ *syntheticHoldingInterest, _ *uint64) { o.skip = true }},
		{"duplicate callback", func(o *qual271MemoryOwner, _ *qual271Verifier, _ *syntheticHoldingInterest, _ *uint64) {
			o.twice = true
		}},
		{"failed durable commit", func(o *qual271MemoryOwner, _ *qual271Verifier, _ *syntheticHoldingInterest, _ *uint64) {
			o.failCommit = true
		}},
		{"unavailable current evidence", func(_ *qual271MemoryOwner, v *qual271Verifier, _ *syntheticHoldingInterest, _ *uint64) {
			v.failCurrent = true
		}},
		{"unverified request", func(_ *qual271MemoryOwner, v *qual271Verifier, _ *syntheticHoldingInterest, _ *uint64) {
			v.failReservation = true
		}},
		{"stale version", func(_ *qual271MemoryOwner, _ *qual271Verifier, _ *syntheticHoldingInterest, n *uint64) { *n = 2 }},
		{"version exhaustion", func(o *qual271MemoryOwner, _ *qual271Verifier, _ *syntheticHoldingInterest, n *uint64) {
			*n = ^uint64(0)
			o.state.version = *n
			for i := range o.state.holdings {
				o.state.holdings[i].recordVersion = *n
			}
		}},
		{"unknown subject", func(_ *qual271MemoryOwner, _ *qual271Verifier, r *syntheticHoldingInterest, _ *uint64) {
			r.subject = "unknown"
		}},
		{"zero amount", func(_ *qual271MemoryOwner, _ *qual271Verifier, r *syntheticHoldingInterest, _ *uint64) {
			r.quantity = big.NewInt(0)
		}},
		{"existing excess", func(o *qual271MemoryOwner, _ *qual271Verifier, _ *syntheticHoldingInterest, _ *uint64) {
			o.state.holdings[0].interests[0].quantity = big.NewInt(81)
		}},
		{"new excess", func(_ *qual271MemoryOwner, _ *qual271Verifier, r *syntheticHoldingInterest, _ *uint64) {
			r.quantity = big.NewInt(16)
		}},
		{"other subject duplicate", func(_ *qual271MemoryOwner, _ *qual271Verifier, r *syntheticHoldingInterest, _ *uint64) {
			r.identity = "synthetic-held-B"
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			o := &qual271MemoryOwner{state: qual271State()}
			v := &qual271Verifier{}
			r := request
			n := uint64(1)
			c.change(o, v, &r, &n)
			before := cloneSyntheticControl(o.state)
			require.Error(t, reserveSyntheticProgrammeAcquisition(o, v, qual271Programme, n, qual271Limits, r))
			require.Equal(t, before, o.state)
		})
	}
	o := &qual271MemoryOwner{state: qual271State()}
	require.ErrorIs(t, reserveSyntheticProgrammeAcquisition(nil, v, qual271Programme, 1, qual271Limits, request), errSupplyAccounting)
	require.ErrorIs(t, reserveSyntheticProgrammeAcquisition(o, nil, qual271Programme, 1, qual271Limits, request), errSupplyAccounting)
	require.ErrorIs(t, withSyntheticProgrammeControl(o, v, qual271Programme, 1, qual271Limits, nil), errSupplyAccounting)
	require.ErrorIs(t, withSyntheticProgrammeControl(o, v, "other", 1, qual271Limits, func(s syntheticProgrammeControlSnapshot) (syntheticProgrammeControlSnapshot, error) {
		t.Fatal("wrong programme")
		return s, nil
	}), errSupplyAccounting)
	require.ErrorIs(t, withSyntheticProgrammeControl(o, v, qual271Programme, 1, qual271Limits, func(s syntheticProgrammeControlSnapshot) (syntheticProgrammeControlSnapshot, error) { return s, nil }), errSupplyAccounting)
	require.NoError(t, reserveSyntheticProgrammeAcquisition(o, v, qual271Programme, 1, qual271Limits, request))
	require.Equal(t, uint64(2), o.state.version)
	require.Equal(t, big.NewInt(10), o.state.holdings[0].interests[1].quantity)
	require.Equal(t, uint64(2), o.state.holdings[1].recordVersion)
	require.ErrorIs(t, reserveSyntheticProgrammeAcquisition(o, v, qual271Programme, 2, qual271Limits, request), errSupplyAccounting)
}

func TestQualR24SP248Entry271Correction(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(*qual271MemoryOwner, *qual271Verifier, *syntheticAttributionRevision, *[]syntheticHoldingsSnapshot, *syntheticControllerLimits)
	}{
		{"unavailable history", func(o *qual271MemoryOwner, _ *qual271Verifier, _ *syntheticAttributionRevision, _ *[]syntheticHoldingsSnapshot, _ *syntheticControllerLimits) {
			o.state.history = nil
		}},
		{"history full", func(_ *qual271MemoryOwner, _ *qual271Verifier, _ *syntheticAttributionRevision, _ *[]syntheticHoldingsSnapshot, l *syntheticControllerLimits) {
			l.revisions = 1
		}},
		{"missing review", func(_ *qual271MemoryOwner, _ *qual271Verifier, r *syntheticAttributionRevision, _ *[]syntheticHoldingsSnapshot, _ *syntheticControllerLimits) {
			r.association = ""
		}},
		{"unverified association", func(_ *qual271MemoryOwner, v *qual271Verifier, _ *syntheticAttributionRevision, _ *[]syntheticHoldingsSnapshot, _ *syntheticControllerLimits) {
			v.failCorrection = true
		}},
		{"lost interest", func(_ *qual271MemoryOwner, _ *qual271Verifier, _ *syntheticAttributionRevision, h *[]syntheticHoldingsSnapshot, _ *syntheticControllerLimits) {
			(*h)[1].interests = (*h)[1].interests[:1]
		}},
		{"changed original quantity", func(_ *qual271MemoryOwner, _ *qual271Verifier, _ *syntheticAttributionRevision, h *[]syntheticHoldingsSnapshot, _ *syntheticControllerLimits) {
			(*h)[1].interests[1].quantity = big.NewInt(64)
		}},
		{"changed denominator", func(_ *qual271MemoryOwner, _ *qual271Verifier, _ *syntheticAttributionRevision, h *[]syntheticHoldingsSnapshot, _ *syntheticControllerLimits) {
			for i := range *h {
				(*h)[i].canonicalSupply = big.NewInt(401)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			o := &qual271MemoryOwner{state: qual271State()}
			v := &qual271Verifier{}
			r, h := qual271Correction(o.state)
			l := qual271Limits
			c.change(o, v, &r, &h, &l)
			before := cloneSyntheticControl(o.state)
			require.Error(t, correctSyntheticProgrammeAttribution(o, v, qual271Programme, 1, l, r, h))
			require.Equal(t, before, o.state)
		})
	}
	o := &qual271MemoryOwner{state: qual271State()}
	v := &qual271Verifier{}
	before := cloneSyntheticControl(o.state)
	r, h := qual271Correction(o.state)
	require.NoError(t, correctSyntheticProgrammeAttribution(o, v, qual271Programme, 1, qual271Limits, r, h))
	require.Equal(t, before.history[0], o.state.history[0])
	require.Equal(t, r, o.state.history[1])
	require.Empty(t, o.state.holdings[0].interests)
	require.Equal(t, big.NewInt(65), o.state.holdings[1].interests[1].quantity)
	require.NoError(t, validateSyntheticControl(o.state, qual271Limits))
	require.False(t, syntheticCorrectionHoldingsConserved(syntheticProgrammeControlSnapshot{}, o.state))
	r.snapshot.entries[0].quantity.SetInt64(9)
	h[1].interests[1].quantity.SetInt64(9)
	require.Equal(t, big.NewInt(4), o.state.history[1].snapshot.entries[0].quantity)
	require.Equal(t, big.NewInt(65), o.state.holdings[1].interests[1].quantity)
}

func TestQualR24SP248Entry271CloneMissingObservation(t *testing.T) {
	s := qual271State()
	s.holdings[0].canonicalSupply = nil
	s.holdings[0].interests[0].quantity = nil
	s.history[0].snapshot.entries[0].quantity = nil
	s.history[0].allocations[0].quantity = nil
	cloned := cloneSyntheticControl(s)
	require.Equal(t, s, cloned)
	var err error
	require.NotPanics(t, func() { err = validateSyntheticControl(cloned, qual271Limits) }, "missing observations must refuse without panic")
	require.ErrorIs(t, err, errSupplyAccounting)
}

func TestQualR24SP248Entry271Reconciliation(t *testing.T) {
	const id = "synthetic-primary-reservation"
	o := &qual271MemoryOwner{state: qual271State()}
	v := &qual271Verifier{}
	require.NoError(t, reserveSyntheticProgrammeAcquisition(o, v, qual271Programme, 1, qual271Limits, syntheticHoldingInterest{id, "synthetic-A", big.NewInt(10)}))
	receipt := syntheticReconciliationReceipt{original: id, evidence: "synthetic-canonical-partial-release", quantity: big.NewInt(4)}
	for _, change := range []func(*syntheticReconciliationReceipt){
		func(r *syntheticReconciliationReceipt) { r.original = "" }, func(r *syntheticReconciliationReceipt) { r.evidence = "" },
		func(r *syntheticReconciliationReceipt) { r.quantity = big.NewInt(0) }, func(r *syntheticReconciliationReceipt) { r.quantity = big.NewInt(11) },
		func(r *syntheticReconciliationReceipt) { r.original = "unknown" }, func(r *syntheticReconciliationReceipt) { r.version = 1 },
	} {
		r := receipt
		change(&r)
		before := cloneSyntheticControl(o.state)
		require.ErrorIs(t, reconcileSyntheticProgrammeInterest(o, v, qual271Programme, 2, qual271Limits, r), errSupplyAccounting)
		require.Equal(t, before, o.state)
	}
	require.ErrorIs(t, reconcileSyntheticProgrammeInterest(o, nil, qual271Programme, 2, qual271Limits, receipt), errSupplyAccounting)
	v.failReconciliation = true
	before := cloneSyntheticControl(o.state)
	require.ErrorIs(t, reconcileSyntheticProgrammeInterest(o, v, qual271Programme, 2, qual271Limits, receipt), errSupplyAccounting)
	require.Equal(t, before, o.state)
	v.failReconciliation = false
	require.NoError(t, reconcileSyntheticProgrammeInterest(o, v, qual271Programme, 2, qual271Limits, receipt))
	require.Equal(t, id, o.state.holdings[0].interests[1].identity)
	require.Equal(t, big.NewInt(6), o.state.holdings[0].interests[1].quantity)
	require.Equal(t, uint64(3), o.state.reconciliations[0].version)
	require.ErrorIs(t, reconcileSyntheticProgrammeInterest(o, v, qual271Programme, 3, qual271Limits, receipt), errSupplyAccounting)
	l := qual271Limits
	l.revisions = 1
	final := syntheticReconciliationReceipt{original: id, evidence: "synthetic-canonical-final-release", quantity: big.NewInt(6)}
	require.ErrorIs(t, reconcileSyntheticProgrammeInterest(o, v, qual271Programme, 3, l, final), errSupplyAccounting)
	require.NoError(t, reconcileSyntheticProgrammeInterest(o, v, qual271Programme, 3, qual271Limits, final))
	require.Len(t, o.state.reconciliations, 2)
	require.Len(t, o.state.holdings[0].interests, 1)
	require.ErrorIs(t, reserveSyntheticProgrammeAcquisition(o, v, qual271Programme, 4, qual271Limits, syntheticHoldingInterest{id, "synthetic-B", big.NewInt(1)}), errSupplyAccounting)
	for _, change := range []func(*syntheticReconciliationReceipt){
		func(r *syntheticReconciliationReceipt) { r.original = "" }, func(r *syntheticReconciliationReceipt) { r.evidence = "" },
		func(r *syntheticReconciliationReceipt) { r.version = 0 }, func(r *syntheticReconciliationReceipt) { r.version = 5 },
		func(r *syntheticReconciliationReceipt) { r.quantity = nil }, func(r *syntheticReconciliationReceipt) { r.quantity = big.NewInt(0) },
	} {
		s := cloneSyntheticControl(o.state)
		change(&s.reconciliations[0])
		require.ErrorIs(t, validateSyntheticControl(s, qual271Limits), errSupplyAccounting)
	}
	s := cloneSyntheticControl(o.state)
	s.reconciliations[1].evidence = s.reconciliations[0].evidence
	require.ErrorIs(t, validateSyntheticControl(s, qual271Limits), errSupplyAccounting)
}

func TestQualR24SP248Entry271ControlAdditionalBounds(t *testing.T) {
	s := qual271State()
	r, _ := qual271Correction(s)
	s.history = append(s.history, r)
	l := qual271Limits
	l.revisions = 1
	require.ErrorIs(t, validateSyntheticControl(s, l), errSupplyAccounting)
	s = qual271State()
	s.version = 3
	for i := range s.holdings {
		s.holdings[i].recordVersion = 3
	}
	s.reconciliations = []syntheticReconciliationReceipt{
		{"synthetic-original", "synthetic-receipt-1", big.NewInt(1), 2},
		{"synthetic-original", "synthetic-receipt-2", big.NewInt(2), 3},
	}
	require.NoError(t, validateSyntheticControl(s, qual271Limits))
	require.ErrorIs(t, validateSyntheticControl(s, l), errSupplyAccounting)
	s.reconciliations[1].version = 2
	require.ErrorIs(t, validateSyntheticControl(s, qual271Limits), errSupplyAccounting)
	o := &qual271MemoryOwner{state: qual271State()}
	v := &qual271Verifier{}
	o.state.primary.inventory = ""
	require.ErrorIs(t, withSyntheticProgrammeControl(o, v, qual271Programme, 1, qual271Limits, func(s syntheticProgrammeControlSnapshot) (syntheticProgrammeControlSnapshot, error) {
		t.Fatal("invalid evidence reached transition")
		return s, nil
	}), errSupplyAccounting)
	o.state = qual271State()
	require.ErrorIs(t, withSyntheticProgrammeControl(o, v, qual271Programme, 1, qual271Limits, func(s syntheticProgrammeControlSnapshot) (syntheticProgrammeControlSnapshot, error) {
		s.version++
		s.programme = "synthetic-sp2-03-programme-2"
		for i := range s.holdings {
			s.holdings[i].recordVersion = s.version
			s.holdings[i].programme = s.programme
		}
		for i := range s.history {
			s.history[i].snapshot.programme = s.programme
		}
		return s, nil
	}), errSupplyAccounting)
}
