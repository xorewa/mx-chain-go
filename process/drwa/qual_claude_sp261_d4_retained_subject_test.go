package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TEST ONLY: retained final heads are planted through the existing private
// pending/final owner (stage, commit, promote, commit) with test host
// approval. They are component fixtures, never an authenticated authority,
// writer or canonical transport.
type claudeD4Retained struct {
	t     *testing.T
	store *qualNativeStore
	codec *registrationRecords
	host  *pendingFinalTestHost
	key   []byte
	last  []byte
	next  uint64
}

func newClaudeD4Retained(t *testing.T, store *qualNativeStore, codec *registrationRecords, subject reconciliationSubject) *claudeD4Retained {
	t.Helper()
	key, err := terminalReconciliationKey(codec, subject)
	require.NoError(t, err)
	return &claudeD4Retained{t: t, store: store, codec: codec, host: &pendingFinalTestHost{expected: map[string]bool{}}, key: key, next: 1}
}

func (r *claudeD4Retained) records() *pendingFinalRecords {
	r.t.Helper()
	boundary, err := NewRollbackContainment(r.store)
	require.NoError(r.t, err)
	return &pendingFinalRecords{codec: r.codec, boundary: boundary, host: r.host}
}

// plant installs body as the next retained final head under the subject key.
func (r *claudeD4Retained) plant(body []byte) {
	r.t.Helper()
	c := pendingFinalCandidate{key: r.key, version: r.next, predecessor: r.last, body: body,
		origin: r.codec.hasher.Compute(string(append([]byte("TEST ONLY retained origin "), byte(r.next))))}
	records := r.records()
	encoded, err := records.encode(c)
	require.NoError(r.t, err)
	r.host.expected[string(encoded)] = true
	require.NoError(r.t, records.stage(c))
	_, _, err = records.boundary.Commit()
	require.NoError(r.t, err)
	records = r.records()
	require.NoError(r.t, records.promote(c, []byte("unit-test witness")))
	_, _, err = records.boundary.Commit()
	require.NoError(r.t, err)
	final, digest, err := r.records().final(r.key)
	require.NoError(r.t, err)
	require.Equal(r.t, encoded, final)
	r.last, r.next = digest, r.next+1
}

func claudeD4Unchanged(t *testing.T, store *qualNativeStore, root []byte, journal int) {
	t.Helper()
	after, j := qualSP224State(t, store)
	require.Equal(t, root, after)
	require.Equal(t, journal, j)
}

// terminalReconciliationWriter.go:133-136: a retained final head whose body
// does not decode canonically refuses the write with the exact sentinel; it
// is never read as an absent or inapplicable prior.
func TestQualClaudeSP261D4WriterRefusesMalformedRetainedBody(t *testing.T) {
	store, roots, writer, a := qualR50D4WriterFixture(t, "")
	c := roots.codec
	retained := newClaudeD4Retained(t, store, c, a.subject)
	origin := c.hasher.Compute("TEST ONLY next observation")

	retained.plant([]byte("TEST ONLY malformed retained reconciliation body"))
	root, journal := qualSP224State(t, store)
	candidate, err := terminalReconciliationCandidate(retained.records(), writer.facts, a, origin, 106)
	require.ErrorIs(t, err, errReconciliationReadback)
	require.Equal(t, pendingFinalCandidate{}, candidate)
	claudeD4Unchanged(t, store, root, journal)

	// Same fixture, accepted control: a canonical non-applicable prior
	// (DIVERGED) under the same key admits the next version.
	diverged := a
	diverged.disposition = "DIVERGED"
	body, err := terminalReconciliationBody(c, diverged)
	require.NoError(t, err)
	retained.plant(body)
	root, journal = qualSP224State(t, store)
	candidate, err = terminalReconciliationCandidate(retained.records(), writer.facts, a, origin, 106)
	require.NoError(t, err)
	require.EqualValues(t, 3, candidate.version)
	require.Equal(t, retained.last, candidate.predecessor)
	want, err := terminalReconciliationBody(c, a)
	require.NoError(t, err)
	require.Equal(t, want, candidate.body)
	claudeD4Unchanged(t, store, root, journal)
}

// terminalReconciliationWriter.go:134: continuity protects only an applicable
// positive for the same subject. A retained RECONCILED body for another
// subject under the same key (here a superseded position hash) does not block
// the current subject's write; the same-subject positive does.
func TestQualClaudeSP261D4WriterContinuityIsSubjectScoped(t *testing.T) {
	store, roots, writer, a := qualR50D4WriterFixture(t, "")
	c := roots.codec
	retained := newClaudeD4Retained(t, store, c, a.subject)
	origin := c.hasher.Compute("TEST ONLY next observation")

	// Refusal control: the same-subject applicable positive is retained.
	same, err := terminalReconciliationBody(c, a)
	require.NoError(t, err)
	retained.plant(same)
	root, journal := qualSP224State(t, store)
	candidate, err := terminalReconciliationCandidate(retained.records(), writer.facts, a, origin, 106)
	require.ErrorIs(t, err, errReconciliationReadback)
	require.Equal(t, pendingFinalCandidate{}, candidate)
	claudeD4Unchanged(t, store, root, journal)

	other := a
	other.subject.hash = c.hasher.Compute("TEST ONLY superseded position record")
	require.False(t, reconciliationSubjectEqual(other.subject, a.subject))
	otherKey, err := terminalReconciliationKey(c, other.subject)
	require.NoError(t, err)
	require.Equal(t, retained.key, otherKey)
	body, err := terminalReconciliationBody(c, other)
	require.NoError(t, err)
	retained.plant(body)
	root, journal = qualSP224State(t, store)
	candidate, err = terminalReconciliationCandidate(retained.records(), writer.facts, a, origin, 106)
	require.NoError(t, err)
	require.EqualValues(t, 3, candidate.version)
	require.Equal(t, retained.last, candidate.predecessor)
	claudeD4Unchanged(t, store, root, journal)
}

// terminalReconciliationFinal.go:55-58: the final reader refuses a retained
// body whose decoded subject is not the requested subject, with the exact
// sentinel and no observation.
func TestQualClaudeSP261D4FinalReaderRefusesOtherSubjectBody(t *testing.T) {
	store, roots, _, a := qualR50D4WriterFixture(t, "")
	c := roots.codec
	retained := newClaudeD4Retained(t, store, c, a.subject)
	other := a
	other.subject.hash = c.hasher.Compute("TEST ONLY superseded position record")
	body, err := terminalReconciliationBody(c, other)
	require.NoError(t, err)
	retained.plant(body)

	root, journal := qualSP224State(t, store)
	got, err := readNativeTerminalReconciliationFinal(retained.records(), a.subject)
	require.ErrorIs(t, err, errReconciliationReadback)
	require.Equal(t, terminalReconciliationFinal{}, got)
	claudeD4Unchanged(t, store, root, journal)

	// Same fixture, accepted control: the record's own subject reads it.
	got, err = readNativeTerminalReconciliationFinal(retained.records(), other.subject)
	require.NoError(t, err)
	require.Equal(t, other, got.observation)
	require.EqualValues(t, 1, got.version)
	require.Equal(t, retained.last, got.commitment)
	claudeD4Unchanged(t, store, root, journal)
}
