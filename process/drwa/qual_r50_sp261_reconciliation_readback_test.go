package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// TEST ONLY: explicit owning CEB class policy and canonical independently
// reconciled subject at its owning locus. This fixture does not write records,
// establish a real IRA appointment or exercise native recovery authority.
type qualR50D4Source struct {
	p                                 reconciliationRequirement
	a                                 reconciliationObservation
	pendingPolicy, pendingObservation bool
	reads                             int
}

func (s *qualR50D4Source) IsInterfaceNil() bool { return s == nil }
func (s *qualR50D4Source) ReadReconciliationRequirement(_ *HeaderTimeContext, _ reconciliationSubject) (reconciliationRequirement, error) {
	if s.pendingPolicy {
		return reconciliationRequirement{}, errors.New("TEST ONLY policy unavailable")
	}
	return s.p, nil
}
func (s *qualR50D4Source) ReadVerifiedReconciliation(_ *HeaderTimeContext, _ reconciliationRequirement) (reconciliationObservation, error) {
	s.reads++
	if s.pendingObservation {
		return reconciliationObservation{}, errors.New("TEST ONLY observation unavailable")
	}
	return s.a, nil
}

func qualR50D4Fixture(t *testing.T, locus uint32) (HeaderTimeSource, *qualUnboundHeaderTime, *qualR50D4Source) {
	t.Helper()
	store, codec := qualRemainingCodec(t)
	clock := qualHeaderTimeOwner(t)
	b := qualSP278Binding(1)
	subject := reconciliationSubject{token: b.Token, key: []byte("TEST ONLY subject key"),
		hash: codec.hasher.Compute("TEST ONLY canonical subject bytes"), cebHash: b.CEBHash,
		epoch: b.CEBEpoch, class: "TEST ONLY selected record class", locus: locus}
	p := reconciliationRequirement{subject: subject, required: true, authorityID: []byte("TEST ONLY independent set"),
		authorityVersion: 1, maxValidity: 10}
	a := reconciliationObservation{subject: subject, authorityID: p.authorityID,
		authorityVersion: 1, comparatorCommitment: codec.hasher.Compute("TEST ONLY independent comparator"),
		validFrom: 100, validUntil: 110, disposition: "RECONCILED"}
	return qualClockSource(clock, store), clock, &qualR50D4Source{p: p, a: a}
}

func TestQualR50SP261ReconciliationReadback(t *testing.T) {
	// Three independently supplied authoritative loci; no cross-locus writer
	// or capability is inferred from these observations.
	for _, locus := range []uint32{core.MetachainShardId, 0, 1} {
		clock, owner, s := qualR50D4Fixture(t, locus)
		// Existing final observation remains usable within its own lifetime.
		for _, at := range []uint64{100, 105, 110} {
			ctx := qualGovernedContext(t, owner, locus, at)
			require.NoError(t, readReconciliation(clock, ctx, s, s.p.subject))
		}
		ctx := qualGovernedContext(t, owner, locus, 111)
		require.ErrorIs(t, readReconciliation(clock, ctx, s, s.p.subject), errReconciliationReadback)
		// A lawful recovery and restored current observation are supplied at
		// the interface. This proves the consumer resumes; NOT the writer.
		s.p.authorityVersion = 2
		s.pendingObservation = true
		require.ErrorIs(t, readReconciliation(clock, ctx, s, s.p.subject), errReconciliationReadback)
		s.pendingObservation = false
		require.ErrorIs(t, readReconciliation(clock, ctx, s, s.p.subject), errReconciliationReadback)
		s.a.authorityVersion = 2
		s.a.validFrom, s.a.validUntil = 111, 121
		require.NoError(t, readReconciliation(clock, ctx, s, s.p.subject))
		// Authority version zero is valid in the approved set-version
		// convention; explicit same-coordinate validity is inclusive.
		s.p.authorityVersion, s.a.authorityVersion = 0, 0
		s.a.validFrom, s.a.validUntil = 111, 111
		require.NoError(t, readReconciliation(clock, ctx, s, s.p.subject))
		// A current explicit mapping not requiring D4 reads no comparator.
		s.p.required = false
		before := s.reads
		require.NoError(t, readReconciliation(clock, ctx, s, s.p.subject))
		require.Equal(t, before, s.reads)
	}
}

func TestQualR50SP261ReconciliationReadbackUnavailable(t *testing.T) {
	for _, name := range []string{"no source", "no policy", "missing authority", "no observation", "no comparator", "diverged", "inverted validity", "before validity", "no coordinate"} {
		t.Run(name, func(t *testing.T) {
			clock, owner, s := qualR50D4Fixture(t, 1)
			ctx := qualGovernedContext(t, owner, 1, 105)
			var source reconciliationReadbackSource = s
			switch name {
			case "no source":
				source = nil
			case "no policy":
				s.pendingPolicy = true
			case "missing authority":
				s.p.authorityID = nil
			case "no observation":
				s.pendingObservation = true
			case "no comparator":
				s.a.comparatorCommitment = nil
			case "diverged":
				s.a.disposition = "DIVERGED"
			case "inverted validity":
				s.a.validUntil = 99
			case "before validity":
				s.a.validFrom, s.a.validUntil = 106, 115
			case "no coordinate":
				ctx = nil
			}
			require.Error(t, readReconciliation(clock, ctx, source, s.p.subject))
		})
	}
}

// TEST ONLY authenticated original issuer-effectivity source. Its fixture
// keeps exact original positive bytes, subject and original valid interval;
// the current writer may change without changing those bytes.
type qualR50D4HistoricalSource struct {
	*qualR50D4Source
	original  reconciliationObservation
	available bool
	reads     int
}

func (s *qualR50D4HistoricalSource) VerifyRetainedReconciliationAuthority(_ *HeaderTimeContext, p reconciliationRequirement, a reconciliationObservation) error {
	s.reads++
	old := s.original
	if !s.available || !reconciliationSubjectEqual(old.subject, p.subject) || !reconciliationSubjectEqual(old.subject, a.subject) ||
		!bytes.Equal(old.authorityID, a.authorityID) || old.authorityVersion != a.authorityVersion ||
		!bytes.Equal(old.comparatorCommitment, a.comparatorCommitment) || old.validFrom != a.validFrom || old.validUntil != a.validUntil || old.disposition != a.disposition {
		return errReconciliationReadback
	}
	return nil
}

func TestQualR50SP261ReconciliationExistingPositiveContinuity(t *testing.T) {
	clock, owner, s := qualR50D4Fixture(t, 1)
	history := &qualR50D4HistoricalSource{qualR50D4Source: s, original: s.a, available: true}
	ctx := qualGovernedContext(t, owner, 1, 105)
	// Writer loss has no effect on the canonical already-authored record.
	require.NoError(t, readReconciliation(clock, ctx, history, s.p.subject))
	require.Zero(t, history.reads)
	// TEST ONLY lawful successor with an exact matching current subject;
	// historical owner verifies the old record, not a new authorization.
	s.p.authorityID = []byte("TEST ONLY lawfully effective successor set")
	s.p.authorityVersion = 2
	require.NoError(t, readReconciliation(clock, ctx, history, s.p.subject))
	require.Equal(t, 1, history.reads)
	require.Error(t, readReconciliation(clock, ctx, s, s.p.subject))
	history.available = false
	require.Error(t, readReconciliation(clock, ctx, history, s.p.subject))
	history.available = true
	atExpiry := qualGovernedContext(t, owner, 1, 110)
	require.NoError(t, readReconciliation(clock, atExpiry, history, s.p.subject))
	after := qualGovernedContext(t, owner, 1, 111)
	require.Error(t, readReconciliation(clock, after, history, s.p.subject))
	// Exact canonical new record from the independent restored writer.
	s.a.authorityVersion = s.p.authorityVersion
	s.a.authorityID = s.p.authorityID
	s.a.validFrom, s.a.validUntil = 111, 121
	require.NoError(t, readReconciliation(clock, after, history, s.p.subject))
}
