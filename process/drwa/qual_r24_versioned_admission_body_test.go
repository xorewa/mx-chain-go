package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// The existing synthetic component fixture supplies only local decision
// bytes and native record reads. Nothing here installs a positive ingress,
// selects a new appointment, or proves canonical network history.
func TestQualR24VersionedAdmissionBodyCompatibility(t *testing.T) {
	w := qualSP231ReadmissionNew(t)
	s, d := w.f.records, w.d
	c, err := newRegistrationApprovalCodec(s.codec, registrationApprovalBounds{4096, 2048, 64, 64, 10, 100})
	require.NoError(t, err)
	scope, id, raw, err := s.readmissionIdentity(d)
	require.NoError(t, err)
	require.Equal(t, w.f.scope, scope)
	require.Equal(t, w.id(d), id)
	require.Equal(t, w.body(d), raw)
	got, gotScope, gotID, err := c.decodeVersionedAdmissionDecision(s, raw, d.owner, d.program, d.issuer)
	require.NoError(t, err)
	require.Equal(t, d, got)
	require.Equal(t, scope, gotScope)
	require.Equal(t, id, gotID)

	legacy, legacyScope, err := c.decodeScopedAdmissionDecision(s, w.f.body(), d.owner, d.program, d.issuer)
	require.NoError(t, err)
	require.Equal(t, w.f.d, legacy)
	require.Equal(t, scope, legacyScope)
	require.NoError(t, s.decodeEndedLegacyAdmission(w.f.body(), scope, d.issuer, w.f.id()))
	_, _, err = c.decodeScopedAdmissionDecision(s, raw, d.owner, d.program, d.issuer)
	require.Error(t, err)
	_, _, _, err = c.decodeVersionedAdmissionDecision(s, w.f.body(), d.owner, d.program, d.issuer)
	require.Error(t, err)
	_, _, _, err = c.decodeVersionedAdmissionDecision(s, raw, nil, d.program, d.issuer)
	require.Error(t, err)
	_, _, _, err = c.decodeVersionedAdmissionDecision(s, raw, d.owner, d.program, bytes.Repeat([]byte{8}, len(d.issuer)))
	require.Error(t, err)
	small := *c
	small.bounds.fieldBytes = 1
	_, _, _, err = small.decodeVersionedAdmissionDecision(s, raw, d.owner, d.program, d.issuer)
	require.Error(t, err)

	before, journal := qualSP224State(t, w.f.store)
	fields, err := s.codec.unframeBatch(true, raw, 9)
	require.NoError(t, err)
	// These are detached data-decoder refusal inputs, never submitted to
	// an authorization or native mutation path.
	for _, item := range []struct {
		index int
		value []byte
	}{
		{0, []byte("unsupported version")},
		{1, []byte("unavailable scope")},
		{2, nil},
		{3, nil}, {4, nil}, {8, nil},
		{3, make([]byte, 8)}, {4, make([]byte, 8)},
		{5, nil}, {6, nil}, {7, nil},
	} {
		f := append([][]byte(nil), fields...)
		f[item.index] = item.value
		_, _, e := s.decodeReadmissionBody(qualRecordFrame(f...), scope, d.issuer)
		require.ErrorIs(t, e, errScopedAdmission)
	}
	for _, otherScope := range [][]byte{[]byte("unavailable"), qualRecordFrame([]byte("other domain"), d.owner, d.program)} {
		f := append([][]byte(nil), fields...)
		f[1] = otherScope
		_, _, e := s.decodeReadmissionBody(qualRecordFrame(f...), otherScope, d.issuer)
		require.ErrorIs(t, e, errScopedAdmission)
	}
	// The old opaque legacy version is not a generation. An unavailable
	// legacy record, missing field, or unrelated identity cannot migrate.
	legacyFields, err := s.codec.unframeBatch(true, w.f.body(), 6)
	require.NoError(t, err)
	for _, item := range []struct {
		index int
		value []byte
	}{
		{0, nil}, {1, nil}, {2, nil}, {3, nil}, {4, nil}, {5, nil},
	} {
		f := append([][]byte(nil), legacyFields...)
		f[item.index] = item.value
		require.ErrorIs(t, s.decodeEndedLegacyAdmission(qualRecordFrame(f...), scope, d.issuer, w.f.id()), errScopedAdmission)
	}
	require.ErrorIs(t, s.decodeEndedLegacyAdmission(w.f.body(), scope, d.issuer, id), errScopedAdmission)
	for _, otherScope := range [][]byte{[]byte("unavailable"), qualRecordFrame([]byte("other domain"), d.owner, d.program)} {
		f := append([][]byte(nil), legacyFields...)
		f[0] = otherScope
		require.ErrorIs(t, s.decodeEndedLegacyAdmission(qualRecordFrame(f...), otherScope, d.issuer, w.f.id()), errScopedAdmission)
	}
	after, afterJournal := qualSP224State(t, w.f.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
}

func TestQualR24VersionedRetainedAdmissionData(t *testing.T) {
	w := qualSP231ReadmissionNew(t)
	s, d := w.f.records, w.d
	scope, id, raw, err := s.readmissionIdentity(d)
	require.NoError(t, err)
	a, err := s.codec.state.systemAccount()
	require.NoError(t, err)
	_, _, err = s.readRetainedReadmission(a, scope, d.issuer, id)
	require.ErrorIs(t, err, errScopedAdmission)
	_, _, err = s.readRetainedReadmission(a, scope, d.issuer, nil)
	require.ErrorIs(t, err, errScopedAdmission)
	require.NoError(t, w.execute(d, d.issuer, w.evidence(d, scopedReadmissionPurpose), true))
	// The existing component owner retains the exact bytes, not a legacy
	// reinterpretation. The read itself is never an admission permission.
	a, err = s.codec.state.systemAccount()
	require.NoError(t, err)
	before, journal := qualSP224State(t, w.f.store)
	got, stored, err := s.readRetainedReadmission(a, scope, d.issuer, id)
	require.NoError(t, err)
	require.Equal(t, d, got)
	require.Equal(t, raw, stored)
	stored[0] ^= 1
	got.commitment[0] ^= 1
	_, stored, err = s.readRetainedReadmission(a, scope, d.issuer, id)
	require.NoError(t, err)
	require.Equal(t, raw, stored)
	require.Equal(t, sp238Withdrawn, sp238Standing(t, w.f, d.issuer))
	require.Equal(t, w.f.body(), sp238Tombstone(t, w.f, w.f.d))
	// Native read fault is propagated, with no alternate store/legacy fallback.
	cause := errors.New("immutable retained record unavailable")
	fault := &qualSP231ReadFaultStore{AccountsAdapter: w.f.store, key: s.key("decisionV1", id), readAt: 1, err: cause}
	account, err := fault.GetExistingAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	_, _, err = s.readRetainedReadmission(account.(state.UserAccountHandler), scope, d.issuer, id)
	require.ErrorIs(t, err, cause)
	// Inconsistent retained metadata must not be reported as an exact
	// historical predecessor. This is a detached read-only storage view,
	// not a write to native state or a request for admission.
	headKey, err := s.readmissionHeadKey(scope, d.issuer)
	require.NoError(t, err)
	view := &qualR24ReadmissionMetadataView{
		UserAccountHandler: a, key: headKey,
		body: s.encodeReadmissionHead(scopedReadmissionHead{d.generation, d.ordinal + 1, id, false}),
	}
	_, _, err = s.readmissionPredecessor(view, scope, d.issuer, id)
	require.ErrorIs(t, err, errScopedAdmission)
	after, afterJournal := qualSP224State(t, w.f.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
}

type qualR24ReadmissionMetadataView struct {
	state.UserAccountHandler
	key, body []byte
}

func (v *qualR24ReadmissionMetadataView) RetrieveValue(key []byte) ([]byte, uint32, error) {
	if bytes.Equal(v.key, key) {
		return bytes.Clone(v.body), 0, nil
	}
	return v.UserAccountHandler.RetrieveValue(key)
}

// This is a re-runnable native component retention measurement, not a tariff,
// full ingress resource profile, or live re-admission proof.
func TestQualR24VersionedRetentionMeasurement(t *testing.T) {
	w := qualSP231ReadmissionNew(t)
	s, d := w.f.records, w.d
	scope, id, body, err := s.readmissionIdentity(d)
	require.NoError(t, err)
	headKey, err := s.readmissionHeadKey(scope, d.issuer)
	require.NoError(t, err)
	_, epoch, err := scopedAdmissionTime(w.f.context)
	require.NoError(t, err)
	read := func() ([]byte, uint64) {
		a, e := s.codec.state.systemAccount()
		require.NoError(t, e)
		budget, e := s.retainedBudget(a, epoch)
		require.NoError(t, e)
		_, exempt, e := s.exemptWrites(a, epoch)
		require.NoError(t, e)
		return bytes.Clone(budget), exempt
	}
	before, exemptBefore := read()
	evidence := w.evidence(d, scopedReadmissionPurpose)
	rootBefore, journalBefore := qualSP224State(t, w.f.store)
	require.NoError(t, w.execute(d, d.issuer, evidence, false))
	rootAfter, journalAfter := qualSP224State(t, w.f.store)
	require.Equal(t, rootBefore, rootAfter)
	require.Equal(t, journalBefore, journalAfter)
	require.NoError(t, w.execute(d, d.issuer, evidence, true))
	after, exemptAfter := read()
	dataKey := s.key("decisionV1", id)
	tombKey := s.key("withdrawnV1", id)
	headBody := s.encodeReadmissionHead(scopedReadmissionHead{d.generation, d.ordinal, id, false})
	charged := uint64(len(dataKey) + len(body) + len(tombKey) + len(body) + len(headKey) + len(headBody))
	require.Equal(t, uint64(3), binary.BigEndian.Uint64(after)-binary.BigEndian.Uint64(before))
	require.Equal(t, charged, binary.BigEndian.Uint64(after[8:])-binary.BigEndian.Uint64(before[8:]))
	require.Equal(t, binary.BigEndian.Uint64(before[16:]), binary.BigEndian.Uint64(after[16:]))
	require.Equal(t, uint64(2), binary.BigEndian.Uint64(after[24:])-binary.BigEndian.Uint64(before[24:]))
	require.Equal(t, exemptBefore, exemptAfter)
	a, err := s.codec.state.systemAccount()
	require.NoError(t, err)
	tomb, _, err := a.RetrieveValue(tombKey)
	require.NoError(t, err)
	require.Empty(t, tomb)
	// A separately authenticated withdrawal consumes the reserved room. It
	// must not be refused by a positive capacity bound or charge twice.
	pr := w.sign(d, scopedReadmissionWithdrawPurpose, "withdrawal", w.a.admission, w.left)
	require.NoError(t, w.withdraw(d, pr, false))
	require.NoError(t, w.withdraw(d, pr, true))
	budget, exempt := read()
	require.Equal(t, after, budget)
	require.Equal(t, exemptAfter+1, exempt)
	require.NoError(t, w.withdraw(d, pr, true))
	budget, repeated := read()
	require.Equal(t, after, budget)
	require.Equal(t, exempt, repeated)
	require.ErrorIs(t, s.checkReadmissionAt(w.f.context, d), errScopedAdmission)
	roots, _, err := w.f.boundary.Commit()
	require.NoError(t, err)
	require.NotEmpty(t, roots)
	reopened := qualSP224Reopen(t, w.f.store)
	codec, err := newRegistrationRecords(reopened, s.codec.marshaller, s.codec.hasher, s.codec.maxBytes)
	require.NoError(t, err)
	cold := *s
	cold.codec = codec
	a, err = codec.state.systemAccount()
	require.NoError(t, err)
	_, retained, err := cold.readRetainedReadmission(a, scope, d.issuer, id)
	require.NoError(t, err)
	require.Equal(t, body, retained)
	h, legacy, err := cold.readmissionPredecessor(a, scope, d.issuer, id)
	require.NoError(t, err)
	require.False(t, legacy)
	require.True(t, h.withdrawn)
	tomb, _, err = a.RetrieveValue(tombKey)
	require.NoError(t, err)
	require.Equal(t, body, tomb)
	oldKey, err := cold.standingKey(scope, d.issuer)
	require.NoError(t, err)
	old, _, err := a.RetrieveValue(oldKey)
	require.NoError(t, err)
	require.Equal(t, scopedStandingWithdrawn, old)
	t.Logf("component body=%d decision-key=%d tombstone-key=%d standing-key=%d standing-body=%d retained-count-delta=3 reserved-bytes-delta=%d checked-rate-delta=2 exempt-withdrawal-delta=1", len(body), len(dataKey), len(tombKey), len(headKey), len(headBody), charged)
}
