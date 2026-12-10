package drwa

import (
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"testing"

	"github.com/stretchr/testify/require"
)

// These are isolated codec shape checks, never installed final records or
// evidence of an authenticated authority or transport.
func TestQualBaseSP261D4RecordShape(t *testing.T) {
	store, roots, _, original := qualR50D4WriterFixture(t, "")
	codec := roots.codec
	root, journal := qualSP224State(t, store)
	canonical, err := terminalReconciliationBody(codec, original)
	require.NoError(t, err)
	unchanged := func(t *testing.T) {
		t.Helper()
		after, j := qualSP224State(t, store)
		require.Equal(t, root, after)
		require.Equal(t, journal, j)
	}
	intact := func(t *testing.T) {
		t.Helper()
		got, err := decodeTerminalReconciliationObservation(codec, canonical)
		require.NoError(t, err)
		require.Equal(t, original, got)
		unchanged(t)
	}
	intact(t)
	for _, tc := range []struct {
		name        string
		field       int
		replacement func([]byte) []byte
	}{
		{"record tag", 0, func([]byte) []byte { return []byte("TEST ONLY unknown record type") }},
		{"epoch width", 5, overlongD4Field},
		{"locus width", 7, overlongD4Field},
		{"authority version width", 9, overlongD4Field},
		{"valid from width", 11, overlongD4Field},
		{"valid until width", 12, overlongD4Field},
		{"empty authority identifier", 8, func([]byte) []byte { return []byte{} }},
		{"comparator width", 10, overlongD4Field},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fields, err := codec.unframeBatch(true, canonical, 14)
			require.NoError(t, err)
			fields[tc.field] = tc.replacement(fields[tc.field])
			encoded, err := codec.frameBatch(true, fields...)
			require.NoError(t, err)
			roundTrip, err := codec.unframeBatch(true, encoded, 14)
			require.NoError(t, err)
			require.Equal(t, fields, roundTrip)
			got, err := decodeTerminalReconciliationObservation(codec, encoded)
			require.ErrorIs(t, err, errReconciliationReadback)
			require.Equal(t, reconciliationObservation{}, got)
			unchanged(t)
			intact(t)
		})
	}
}

func overlongD4Field(field []byte) []byte {
	return append(append([]byte(nil), field...), 0)
}

func TestQualBaseSP261D4InclusiveSingleInstant(t *testing.T) {
	store, roots, _, original := qualR50D4WriterFixture(t, "")
	root, journal := qualSP224State(t, store)
	original.validUntil = original.validFrom
	body, err := terminalReconciliationBody(roots.codec, original)
	require.NoError(t, err)
	got, err := decodeTerminalReconciliationObservation(roots.codec, body)
	require.NoError(t, err)
	require.Equal(t, original, got)
	after, j := qualSP224State(t, store)
	require.Equal(t, root, after)
	require.Equal(t, journal, j)
}

// A locally supplied DIVERGED observation is not an applicable positive.
// This uses the existing component fixture, not a lawful restored writer or
// canonical transport. Neither supplier is provided by this test.
func TestQualBaseSP261D4DivergedCanBeReplaced(t *testing.T) {
	store, roots, source, a := qualR50D4WriterFixture(t, "")
	c := roots.codec
	clock := qualHeaderTimeOwner(t)
	clockSource := qualClockSource(clock, store)
	host := &pendingFinalTestHost{expected: map[string]bool{}}
	key, err := terminalReconciliationKey(c, a.subject)
	require.NoError(t, err)
	a.disposition = "DIVERGED"
	body, err := terminalReconciliationBody(c, a)
	require.NoError(t, err)
	origin := c.hasher.Compute("TEST ONLY prior diverged observation")
	source.expected = pendingFinalCandidate{key: key, body: body, version: 1, origin: origin}
	boundary, err := NewRollbackContainment(store)
	require.NoError(t, err)
	records := &pendingFinalRecords{codec: c, boundary: boundary, host: host}
	raw, err := records.encode(source.expected)
	require.NoError(t, err)
	host.expected[string(raw)] = true
	ctx := qualGovernedContext(t, clock, 1, 105)
	require.NoError(t, boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		out, err := stageOwnedTerminalReconciliation(op, roots, clockSource, ctx, source, host, a, origin, []byte("TEST ONLY independently authorized observation"))
		return []*vmcommon.VMOutput{out}, err
	}))
	_, _, err = boundary.Commit()
	require.NoError(t, err)
	boundary, err = NewRollbackContainment(store)
	require.NoError(t, err)
	records.boundary = boundary
	require.NoError(t, records.promote(source.expected, []byte("unit-test witness")))
	_, _, err = boundary.Commit()
	require.NoError(t, err)
	prior, err := readNativeTerminalReconciliationFinal(records, a.subject)
	require.NoError(t, err)
	require.Equal(t, a, prior.observation)
	require.EqualValues(t, 1, prior.version)
	root, journal := qualSP224State(t, store)
	next := a
	next.disposition = "RECONCILED"
	nextOrigin := c.hasher.Compute("TEST ONLY next observation")
	candidate, err := terminalReconciliationCandidate(records, source.facts, next, nextOrigin, 106)
	require.NoError(t, err)
	require.EqualValues(t, 2, candidate.version)
	require.Equal(t, prior.commitment, candidate.predecessor)
	want, err := terminalReconciliationBody(c, next)
	require.NoError(t, err)
	require.Equal(t, want, candidate.body)
	after, j := qualSP224State(t, store)
	require.Equal(t, root, after)
	require.Equal(t, journal, j)
}
