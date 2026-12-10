package drwa

import (
	"bytes"
	"encoding/binary"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// TEST ONLY: the previously approved fixture supplies the independent historical
// effectivity premise. The observation itself is read from the actual native
// final head, never from the fixture's proposed replacement.
type baseD4NativeReadback struct {
	*qualR50D4HistoricalSource
	records *pendingFinalRecords
}

func (s *baseD4NativeReadback) ReadVerifiedReconciliation(_ *HeaderTimeContext, p reconciliationRequirement) (reconciliationObservation, error) {
	final, err := readNativeTerminalReconciliationFinal(s.records, p.subject)
	return final.observation, err
}

func TestQualBaseSP261D4ExistingPositiveNativeContinuity(t *testing.T) {
	store, roots, writer, original := qualR50D4WriterFixture(t, "")
	codec := roots.codec
	clock := qualHeaderTimeOwner(t)
	clockSource := qualClockSource(clock, store)
	host := &pendingFinalTestHost{expected: map[string]bool{}}
	key, err := terminalReconciliationKey(codec, original.subject)
	require.NoError(t, err)
	cert := []byte("TEST ONLY independently authorized observation")

	candidate := func(a reconciliationObservation, version uint64, predecessor []byte) pendingFinalCandidate {
		t.Helper()
		body, err := codec.frameBatch(true, []byte(terminalPositionReconciliationTag), a.subject.token, a.subject.key, a.subject.hash, a.subject.cebHash,
			certificateNumber(a.subject.epoch), []byte(a.subject.class), binary.BigEndian.AppendUint32(nil, a.subject.locus), a.authorityID,
			certificateNumber(a.authorityVersion), a.comparatorCommitment, certificateNumber(uint64(a.validFrom)), certificateNumber(uint64(a.validUntil)), []byte(a.disposition))
		require.NoError(t, err)
		return pendingFinalCandidate{key: key, body: body, version: version, predecessor: bytes.Clone(predecessor), origin: codec.hasher.Compute(string(binary.BigEndian.AppendUint64(nil, version)))}
	}
	newRecords := func() *pendingFinalRecords {
		t.Helper()
		boundary, err := NewRollbackContainment(store)
		require.NoError(t, err)
		return &pendingFinalRecords{codec: codec, boundary: boundary, host: host}
	}
	stage := func(records *pendingFinalRecords, at uint64, a reconciliationObservation, c pendingFinalCandidate) error {
		t.Helper()
		writer.expected = c
		encoded, err := records.encode(c)
		require.NoError(t, err)
		host.expected[string(encoded)] = true
		ctx := qualGovernedContext(t, clock, 1, at)
		return records.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			out, err := stageOwnedTerminalReconciliation(op, roots, clockSource, ctx, writer, host, a, c.origin, cert)
			return []*vmcommon.VMOutput{out}, err
		})
	}
	commit := func(records *pendingFinalRecords, c pendingFinalCandidate) {
		t.Helper()
		_, _, err := records.boundary.Commit()
		require.NoError(t, err)
		records.boundary = newRecords().boundary
		require.NoError(t, records.promote(c, []byte("unit-test witness")))
		_, _, err = records.boundary.Commit()
		require.NoError(t, err)
	}
	first := candidate(original, 1, nil)
	records := newRecords()
	require.NoError(t, stage(records, 105, original, first))
	commit(records, first)
	retained, err := readNativeTerminalReconciliationFinal(records, original.subject)
	require.NoError(t, err)
	require.Equal(t, original, retained.observation)
	require.EqualValues(t, 1, retained.version)

	readback := &baseD4NativeReadback{qualR50D4HistoricalSource: &qualR50D4HistoricalSource{
		qualR50D4Source: &qualR50D4Source{p: writer.facts.requirement}, original: retained.observation, available: true}, records: newRecords()}
	unchanged := func(root []byte, journal int) {
		t.Helper()
		after, j := qualSP224State(t, store)
		require.Equal(t, root, after)
		require.Equal(t, journal, j)
		got, err := readNativeTerminalReconciliationFinal(readback.records, original.subject)
		require.NoError(t, err)
		require.Equal(t, retained, got)
	}
	read := func(at uint64, want error) {
		t.Helper()
		root, journal := qualSP224State(t, store)
		err := readReconciliation(clockSource, qualGovernedContext(t, clock, 1, at), readback, original.subject)
		if want == nil {
			require.NoError(t, err)
		} else {
			require.ErrorIs(t, err, want)
		}
		unchanged(root, journal)
	}
	read(105, nil)
	// A lost writer cannot issue a new observation; its intact positive is
	// still available from the native final head. Loss is a supplied premise.
	writer.deny = true
	read(106, nil)
	writer.facts.requirement.authorityID = []byte("TEST ONLY successor IRA")
	writer.facts.requirement.authorityVersion = 2
	readback.p = writer.facts.requirement
	writer.deny = false
	read(107, nil)
	require.Positive(t, readback.reads)

	// A replacement may not shorten or overwrite an applicable positive
	// before its inclusive expiry. The ordinary owner fixture supplies the
	// exact candidate; no real authority or canonical transport is claimed.
	for _, tc := range []struct {
		name      string
		at, until uint64
	}{{"shorter", 107, 108}, {"overwrite at expiry", 110, 120}} {
		a := original
		a.authorityID, a.authorityVersion = writer.facts.requirement.authorityID, writer.facts.requirement.authorityVersion
		a.validFrom, a.validUntil = HeaderMilliseconds(tc.at), HeaderMilliseconds(tc.until)
		root, journal := qualSP224State(t, store)
		require.ErrorIs(t, stage(newRecords(), tc.at, a, candidate(a, 2, retained.commitment)), errReconciliationReadback, tc.name)
		unchanged(root, journal)
		read(tc.at, nil)
	}
	read(110, nil)
	read(111, errReconciliationReadback)
	// Intact control: after expiry a fresh current-writer record is accepted
	// through the same native stage/final component and replaces the old head.
	a := original
	a.authorityID, a.authorityVersion = writer.facts.requirement.authorityID, writer.facts.requirement.authorityVersion
	a.validFrom, a.validUntil = 111, 121
	next := candidate(a, 2, retained.commitment)
	records = newRecords()
	require.NoError(t, stage(records, 111, a, next))
	commit(records, next)
	got, err := readNativeTerminalReconciliationFinal(records, original.subject)
	require.NoError(t, err)
	require.Equal(t, a, got.observation)
	require.EqualValues(t, 2, got.version)
	require.Equal(t, retained.commitment, got.predecessor)
	require.NoError(t, readReconciliation(clockSource, qualGovernedContext(t, clock, 1, 111), readback, original.subject))
}

// Extraction preserves the existing decoder's exact error and both admitted
// disposition values; invalid local record data is never interpreted as a
// default or used as a replacement premise.
func TestQualBaseSP261D4ContinuityBodyDecoder(t *testing.T) {
	store, roots, _, original := qualR50D4WriterFixture(t, "")
	codec := roots.codec
	root, journal := qualSP224State(t, store)
	for _, disposition := range []string{"RECONCILED", "DIVERGED"} {
		a := original
		a.disposition = disposition
		body, err := terminalReconciliationBody(codec, a)
		require.NoError(t, err)
		got, err := decodeTerminalReconciliationObservation(codec, body)
		require.NoError(t, err)
		require.Equal(t, a, got)
	}
	for _, a := range []reconciliationObservation{
		{subject: original.subject, authorityID: original.authorityID, authorityVersion: original.authorityVersion, comparatorCommitment: original.comparatorCommitment, validFrom: 100, validUntil: 99, disposition: "RECONCILED"},
		{subject: original.subject, authorityID: original.authorityID, authorityVersion: original.authorityVersion, comparatorCommitment: original.comparatorCommitment, validFrom: 100, validUntil: 110, disposition: "unknown"},
	} {
		body, err := terminalReconciliationBody(codec, a)
		require.NoError(t, err)
		_, err = decodeTerminalReconciliationObservation(codec, body)
		require.ErrorIs(t, err, errReconciliationReadback)
		after, j := qualSP224State(t, store)
		require.Equal(t, root, after)
		require.Equal(t, journal, j)
	}
	_, err := decodeTerminalReconciliationObservation(codec, []byte("not a canonical record"))
	require.ErrorIs(t, err, errReconciliationReadback)
	after, j := qualSP224State(t, store)
	require.Equal(t, root, after)
	require.Equal(t, journal, j)
}
