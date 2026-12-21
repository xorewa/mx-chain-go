package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// TEST ONLY: current CEB/subject-class/plane/IRA authority and original
// certificate source. No actual appointment, canonical proof or runtime
// route is created. The pending/final state writer uses native AccountsDB.
type qualR50D4Writer struct {
	facts    terminalReconciliationWriterFacts
	expected pendingFinalCandidate
	deny     bool
	seen     int
}

func (s *qualR50D4Writer) IsInterfaceNil() bool { return s == nil }
func (s *qualR50D4Writer) ReadTerminalReconciliationWriterFacts(_ *HeaderTimeContext, token []byte) (terminalReconciliationWriterFacts, error) {
	if !bytes.Equal(token, s.facts.requirement.subject.token) {
		return terminalReconciliationWriterFacts{}, errReconciliationReadback
	}
	return s.facts, nil
}
func (s *qualR50D4Writer) AuthorizeTerminalReconciliation(_ *HeaderTimeContext, _ reconciliationRequirement, c pendingFinalCandidate, cert []byte) error {
	s.seen++
	if s.deny || !bytes.Equal(c.body, s.expected.body) || !bytes.Equal(c.key, s.expected.key) ||
		!bytes.Equal(c.predecessor, s.expected.predecessor) || c.version != s.expected.version ||
		!bytes.Equal(c.origin, s.expected.origin) || !bytes.Equal(cert, []byte("TEST ONLY independently authorized observation")) {
		return errReconciliationReadback
	}
	return nil
}

func qualR50D4WriterFixture(t *testing.T, missing string) (*qualNativeStore, *rootLeafRecords, *qualR50D4Writer, reconciliationObservation) {
	t.Helper()
	store, roots, _, _, head := qualR50LocalTerminalFixture(t, syntheticPreserveAndClose, 1, missing)
	head.lifecycle = "WIND_DOWN"
	c := roots.codec
	k, e := lifecycleSealKey(c, head.binding.Token)
	require.NoError(t, e)
	v, e := lifecycleSealRecord(c, head.binding.Token, head.binding.CEBEpoch, head.lifecycle)
	require.NoError(t, e)
	if missing != "lifecycle" {
		qualRecordPut(t, store, k, v)
	}
	_, e = store.Commit()
	require.NoError(t, e)
	key, e := roots.outerKey(positionTrackingPrefix, head.binding.Token)
	require.NoError(t, e)
	account, e := c.state.systemAccount()
	require.NoError(t, e)
	position, _, e := account.RetrieveValue(key)
	require.NoError(t, e)
	subject := reconciliationSubject{token: head.binding.Token, key: key, hash: c.hasher.Compute(string(position)), cebHash: head.binding.CEBHash,
		epoch: head.binding.CEBEpoch, class: "TEST ONLY selected local terminal position subject", locus: 1}
	p := reconciliationRequirement{subject: subject, required: true, authorityID: []byte("TEST ONLY independent IRA"), authorityVersion: 1, maxValidity: 10}
	a := reconciliationObservation{subject: subject, authorityID: p.authorityID, authorityVersion: 1, comparatorCommitment: c.hasher.Compute("TEST ONLY independent comparator"),
		validFrom: 100, validUntil: 110, disposition: "RECONCILED"}
	return store, roots, &qualR50D4Writer{facts: terminalReconciliationWriterFacts{head: head, requirement: p}}, a
}

func TestQualR50SP261TerminalReconciliationWriterNative(t *testing.T) {
	store, roots, source, a := qualR50D4WriterFixture(t, "")
	c := roots.codec
	clock := qualHeaderTimeOwner(t)
	clockSource := qualClockSource(clock, store)
	host := &pendingFinalTestHost{expected: map[string]bool{}}
	// Expected body is constructed independently at the test boundary. All
	// hashes/roles are test data. The actual native writer derives version
	// and previous hash from the retained final head, never a request field.
	key, e := c.frameBatch(true, []byte(terminalPositionReconciliationTag), a.subject.token, []byte(a.subject.class), a.subject.key)
	require.NoError(t, e)
	var predecessor []byte
	for index := uint64(1); index <= 2; index++ {
		at := uint64(105)
		if index == 2 {
			at = 111
			source.facts.requirement.authorityVersion = 2
			a.authorityVersion = 2
			a.validFrom, a.validUntil = 111, 121
		}
		ctx := qualGovernedContext(t, clock, 1, at)
		origin := c.hasher.Compute(string(binary.BigEndian.AppendUint64(nil, index)))
		body, e := c.frameBatch(true, []byte(terminalPositionReconciliationTag), a.subject.token, a.subject.key, a.subject.hash, a.subject.cebHash,
			certificateNumber(a.subject.epoch), []byte(a.subject.class), binary.BigEndian.AppendUint32(nil, 1), a.authorityID,
			certificateNumber(a.authorityVersion), a.comparatorCommitment, certificateNumber(uint64(a.validFrom)), certificateNumber(uint64(a.validUntil)), []byte(a.disposition))
		require.NoError(t, e)
		source.expected = pendingFinalCandidate{key: key, body: body, origin: origin, version: index, predecessor: predecessor}
		boundary, e := NewRollbackContainment(store)
		require.NoError(t, e)
		records := &pendingFinalRecords{codec: c, boundary: boundary, host: host}
		raw, e := records.encode(source.expected)
		require.NoError(t, e)
		host.expected[string(raw)] = true
		run := func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			out, e := stageOwnedTerminalReconciliation(op, roots, clockSource, ctx, source, host, a, origin, []byte("TEST ONLY independently authorized observation"))
			return []*vmcommon.VMOutput{out}, e
		}
		source.deny = true
		before, j := qualSP224State(t, store)
		require.Error(t, boundary.executeOwned(run))
		after, j2 := qualSP224State(t, store)
		require.Equal(t, before, after)
		require.Equal(t, j, j2)
		// Fresh native candidate after restoring the current supplied authority.
		source.deny = false
		require.NoError(t, boundary.executeOwned(run))
		_, _, e = boundary.Commit()
		require.NoError(t, e)
		pending, e := records.key("pending", key)
		require.NoError(t, e)
		p, e := records.read(pending)
		require.NoError(t, e)
		require.Equal(t, raw, p)
		// Pending material is not usable as a final observation.
		_, finalHash, e := records.final(key)
		require.NoError(t, e)
		require.Equal(t, predecessor, finalHash)
		observed, e := readNativeTerminalReconciliationFinal(records, a.subject)
		if index == 1 {
			require.Error(t, e, "first pending record is not final")
		} else {
			require.NoError(t, e)
			require.Equal(t, index-1, observed.version)
			require.Equal(t, predecessor, observed.commitment)
			require.Equal(t, uint64(1), observed.observation.authorityVersion)
		}
		// TEST ONLY canonical-result qualification seam, not real proof.
		boundary, e = NewRollbackContainment(store)
		require.NoError(t, e)
		records.boundary = boundary
		require.NoError(t, records.promote(source.expected, []byte("unit-test witness")))
		_, _, e = boundary.Commit()
		require.NoError(t, e)
		final, finalHash, e := records.final(key)
		require.NoError(t, e)
		require.Equal(t, raw, final)
		require.Equal(t, c.hasher.Compute(string(raw)), finalHash)
		observed, e = readNativeTerminalReconciliationFinal(records, a.subject)
		require.NoError(t, e)
		require.Equal(t, a, observed.observation)
		require.Equal(t, index, observed.version)
		require.True(t, bytes.Equal(predecessor, observed.predecessor), "exact predecessor bytes")
		require.Equal(t, origin, observed.origin)
		require.Equal(t, raw, observed.encoded)
		require.Equal(t, finalHash, observed.commitment)
		predecessor = finalHash
		if index == 2 {
			store = qualSP224Reopen(t, store)
			c, e = newRegistrationRecords(store, c.marshaller, c.hasher, c.maxBytes)
			require.NoError(t, e)
			records.codec = c
			restored, e := readNativeTerminalReconciliationFinal(records, a.subject)
			require.NoError(t, e)
			require.Equal(t, observed, restored)
			// Unavailable local storage and codec services, with the
			// original independently classified subject unchanged.
			fault, restore := sp238Faulted(store, errors.New("TEST ONLY native record unavailable"))
			_, e = readNativeTerminalReconciliationFinal(records, a.subject)
			require.NoError(t, e)
			reads, loads := fault.reads, fault.loads
			for n := 1; n <= reads; n++ {
				fault.reads, fault.loads, fault.failRead = 0, 0, n
				_, e = readNativeTerminalReconciliationFinal(records, a.subject)
				require.Error(t, e)
			}
			fault.failRead = 0
			for n := 1; n <= loads; n++ {
				fault.reads, fault.loads, fault.failLoad = 0, 0, n
				_, e = readNativeTerminalReconciliationFinal(records, a.subject)
				require.Error(t, e)
			}
			restore()
			// Round 57: a missing trie node keeps its node-local class.
			qualR57EveryPositionNodeLocal(t, store, func() error {
				_, e := readNativeTerminalReconciliationFinal(records, a.subject)
				return e
			}, "terminal reconciliation final")
			original := c.marshaller
			calls, fail := 0, 0
			c.marshaller = &marshallerMock.MarshalizerStub{
				MarshalCalled: func(v interface{}) ([]byte, error) {
					calls++
					if calls == fail {
						return nil, errors.New("TEST ONLY codec unavailable")
					}
					return original.Marshal(v)
				}, UnmarshalCalled: original.Unmarshal,
			}
			_, e = readNativeTerminalReconciliationFinal(records, a.subject)
			require.NoError(t, e)
			count := calls
			for n := 1; n <= count; n++ {
				calls, fail = 0, n
				_, e = readNativeTerminalReconciliationFinal(records, a.subject)
				require.Error(t, e)
			}
			c.marshaller = original
			_, e = readNativeTerminalReconciliationFinal(nil, a.subject)
			require.Error(t, e)
		}
	}
}

func TestQualR50SP261TerminalReconciliationWriterUnavailable(t *testing.T) {
	for _, missing := range []string{"membership", "lifecycle", "CEB", "CEB body", "activation", "position"} {
		_, r, s, _ := qualR50D4WriterFixture(t, missing)
		require.Error(t, readTerminalPositionSubject(r, s.facts, 1))
	}
	store, r, s, a := qualR50D4WriterFixture(t, "")
	require.NoError(t, readTerminalPositionSubject(r, s.facts, 1))
	require.Error(t, readTerminalPositionSubject(r, s.facts, 2))
	f := s.facts
	f.head.lifecycle = "WIND_DOWN_SEALED"
	require.Error(t, readTerminalPositionSubject(r, f, 1))
	f = s.facts
	f.requirement.subject.key = nil
	require.Error(t, readTerminalPositionSubject(r, f, 1))
	host := &pendingFinalTestHost{}
	b, e := NewRollbackContainment(store)
	require.NoError(t, e)
	rec := &pendingFinalRecords{codec: r.codec, boundary: b, host: host}
	origin := r.codec.hasher.Compute("TEST ONLY original operation")
	_, e = terminalReconciliationCandidate(rec, s.facts, a, origin, 111)
	require.Error(t, e)
	_, e = terminalReconciliationCandidate(rec, s.facts, a, origin, 105)
	require.NoError(t, e)
	_, e = stageOwnedTerminalReconciliation(nil, r, nil, nil, s, host, a, origin, nil)
	require.Error(t, e)
	// An unavailable original coordinate fails without a pending record.
	clock := qualHeaderTimeOwner(t)
	require.Error(t, b.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		out, e := stageOwnedTerminalReconciliation(op, r, qualClockSource(clock, store), nil, s, host, a, origin, []byte("TEST ONLY"))
		return []*vmcommon.VMOutput{out}, e
	}))
	// Error source never establishes current ownership.
	s.facts.requirement.subject.token = nil
	ctx := qualGovernedContext(t, clock, 1, 105)
	require.Error(t, b.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		out, e := stageOwnedTerminalReconciliation(op, r, qualClockSource(clock, store), ctx, s, host, a, origin, []byte("TEST ONLY"))
		return []*vmcommon.VMOutput{out}, e
	}))
}

// Record-capacity refusal is a local bounded-data check: the experiment
// never treats an unavailable native shape as a default record.
func TestQualR50SP261TerminalReconciliationWriterCapacity(t *testing.T) {
	store, roots, source, a := qualR50D4WriterFixture(t, "")
	c := roots.codec
	b, err := NewRollbackContainment(store)
	require.NoError(t, err)
	origin := c.hasher.Compute("TEST ONLY origin")
	host := &pendingFinalTestHost{}
	key, err := terminalReconciliationKey(c, a.subject)
	require.NoError(t, err)
	copyCodec := *c
	copyCodec.maxBytes = 16
	rec := &pendingFinalRecords{codec: &copyCodec, boundary: b, host: host}
	_, err = terminalReconciliationCandidate(rec, source.facts, a, origin, 105)
	require.Error(t, err)
	copyCodec.maxBytes = len(key) + 10
	_, err = terminalReconciliationCandidate(rec, source.facts, a, origin, 105)
	require.Error(t, err)
	// A retained final item whose record is unavailable cannot establish a
	// predecessor. The fixture's data is deliberately not a final envelope.
	rec.codec = c
	finalKey, err := rec.key("final", key)
	require.NoError(t, err)
	qualRecordPut(t, store, finalKey, []byte("TEST ONLY unavailable record"))
	_, err = terminalReconciliationCandidate(rec, source.facts, a, origin, 105)
	require.Error(t, err)
}

func TestQualR50SP261TerminalReconciliationWriterLocalScope(t *testing.T) {
	store, roots, source, a := qualR50D4WriterFixture(t, "")
	b, err := NewRollbackContainment(store)
	require.NoError(t, err)
	clock := qualHeaderTimeOwner(t)
	ctx := qualGovernedContext(t, clock, 1, 105)
	origin := roots.codec.hasher.Compute("TEST ONLY origin")
	host := &pendingFinalTestHost{}
	run := func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		out, e := stageOwnedTerminalReconciliation(op, roots, qualClockSource(clock, store), ctx, source, host,
			a, origin, []byte("TEST ONLY independently authorized observation"))
		return []*vmcommon.VMOutput{out}, e
	}
	original := source.facts.head
	source.facts.head.lifecycle = "WIND_DOWN_SEALED"
	require.Error(t, b.executeOwned(run))
	source.facts.head = original
	a.validUntil = 104
	require.Error(t, b.executeOwned(run))
	// Native CEB body interpretation is an independent fact from the
	// retained pointer. A different logical profile/semantics is unavailable.
	head := original
	head.semanticsHash = roots.codec.hasher.Compute("TEST ONLY different unselected semantics")
	account, err := roots.codec.state.systemAccount()
	require.NoError(t, err)
	require.Error(t, readTerminalCurrentCEB(roots.codec, account, head))
}
