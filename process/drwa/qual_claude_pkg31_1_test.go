package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// Package 31.1 (SP2-31): the retained V02 versioned body reader
// (scopedReadmissionBody.go readRetainedReadmission, cherry-picked from
// 5e43122098). Only the existing synthetic component fixture is used; no
// appointment, currentization, admission or network execution is supplied
// or implied (entry 260; PACKAGES-282.tsv:23).

// pkg311View serves chosen bytes for chosen keys, fails every other read
// with cause, and counts all reads. It is a detached read-only view.
type pkg311View struct {
	state.UserAccountHandler
	serve map[string][]byte
	cause error
	reads int
}

func (v *pkg311View) RetrieveValue(key []byte) ([]byte, uint32, error) {
	v.reads++
	if body, ok := v.serve[string(key)]; ok {
		return bytes.Clone(body), 0, nil
	}
	return nil, 0, v.cause
}

func TestQualClaudePkg311RetainedReadRefusesAnIdentityOfAnotherWidthBeforeAnyRead(t *testing.T) {
	w := qualSP231ReadmissionNew(t)
	s, d := w.f.records, w.d
	scope, id, raw, err := s.readmissionIdentity(d)
	require.NoError(t, err)
	n := s.codec.hasher.Size()
	require.Len(t, id, n)
	a, err := s.codec.state.systemAccount()
	require.NoError(t, err)
	before, journal := qualSP224State(t, w.f.store)
	cause := errors.New("native read reached")
	for _, other := range [][]byte{nil, {}, id[:n-1], append(bytes.Clone(id), 0), bytes.Repeat([]byte{7}, 2*n)} {
		// The exact body is even served at the malformed key: the width
		// alone refuses, before any state read and without the native error.
		view := &pkg311View{UserAccountHandler: a, serve: map[string][]byte{string(s.key("decisionV1", other)): raw}, cause: cause}
		_, _, err = s.readRetainedReadmission(view, scope, d.issuer, other)
		require.ErrorIs(t, err, errScopedAdmission)
		require.NotErrorIs(t, err, cause)
		require.Zero(t, view.reads, "width %d", len(other))
	}
	// Control: the same view answers an identity of the hasher width.
	view := &pkg311View{UserAccountHandler: a, serve: map[string][]byte{string(s.key("decisionV1", id)): raw}, cause: cause}
	got, stored, err := s.readRetainedReadmission(view, scope, d.issuer, id)
	require.NoError(t, err)
	require.Equal(t, d, got)
	require.Equal(t, raw, stored)
	require.Equal(t, 1, view.reads)
	after, afterJournal := qualSP224State(t, w.f.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
}

func TestQualClaudePkg311RetainedBodyMustBeTheRecordOfTheRequestedIdentity(t *testing.T) {
	w := qualSP231ReadmissionNew(t)
	s, d := w.f.records, w.d
	scope, id, raw, err := s.readmissionIdentity(d)
	require.NoError(t, err)
	next := d
	next.ordinal++
	_, nextID, nextRaw, err := s.readmissionIdentity(next)
	require.NoError(t, err)
	require.NotEqual(t, id, nextID)
	a, err := s.codec.state.systemAccount()
	require.NoError(t, err)
	before, journal := qualSP224State(t, w.f.store)
	cause := errors.New("unserved key")
	// A valid, canonical body of another decision stored under this
	// identity's key is not this identity's record, in either direction.
	for _, item := range []struct {
		id, body []byte
	}{
		{id, nextRaw},
		{nextID, raw},
	} {
		view := &pkg311View{UserAccountHandler: a, serve: map[string][]byte{string(s.key("decisionV1", item.id)): item.body}, cause: cause}
		_, _, err = s.readRetainedReadmission(view, scope, d.issuer, item.id)
		require.ErrorIs(t, err, errScopedAdmission)
		require.Equal(t, 1, view.reads)
	}
	// Control: each body under its own identity is read back exactly.
	for _, item := range []struct {
		d        scopedReadmissionDecision
		id, body []byte
	}{
		{d, id, raw},
		{next, nextID, nextRaw},
	} {
		view := &pkg311View{UserAccountHandler: a, serve: map[string][]byte{string(s.key("decisionV1", item.id)): item.body}, cause: cause}
		got, stored, e := s.readRetainedReadmission(view, scope, d.issuer, item.id)
		require.NoError(t, e)
		require.Equal(t, item.d, got)
		require.Equal(t, item.body, stored)
	}
	after, afterJournal := qualSP224State(t, w.f.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
}

func TestQualClaudePkg311LegacyPredecessorMustBeItsOwnEndedRecord(t *testing.T) {
	w := qualSP231ReadmissionNew(t)
	s, d := w.f.records, w.d
	scope := w.f.scope
	a, err := s.codec.state.systemAccount()
	require.NoError(t, err)
	before, journal := qualSP224State(t, w.f.store)
	// Control: with no versioned head, the exact ended legacy decision of
	// this scope and issuer is the predecessor.
	h, legacy, err := s.readmissionPredecessor(a, scope, d.issuer, w.f.id())
	require.NoError(t, err)
	require.True(t, legacy)
	require.Equal(t, scopedReadmissionHead{id: w.f.id(), withdrawn: true}, h)

	fields, err := s.codec.unframeBatch(true, w.f.body(), 6)
	require.NoError(t, err)
	other := append([][]byte(nil), fields...)
	other[1] = bytes.Repeat([]byte{8}, len(d.issuer))
	foreign := qualRecordFrame(other...)
	unknown := bytes.Repeat([]byte{9}, s.codec.hasher.Size())
	for _, item := range []struct {
		name        string
		predecessor []byte
		body        []byte
	}{
		// An absent decision and an absent tombstone are equal (both
		// empty) but are no ended decision.
		{"absent record and tombstone", unknown, nil},
		// The exact ended record of this issuer, held under another identity.
		{"ended record under another identity", unknown, w.f.body()},
		// An equal decision and tombstone of another issuer under this identity.
		{"ended record of another issuer", w.f.id(), foreign},
	} {
		serve := map[string][]byte{}
		if item.body != nil {
			serve[string(s.key("decision", item.predecessor))] = item.body
			serve[string(s.key("withdrawn", item.predecessor))] = item.body
		}
		view := &pkg311PairView{UserAccountHandler: a, serve: serve}
		_, _, err = s.readmissionPredecessor(view, scope, d.issuer, item.predecessor)
		require.ErrorIs(t, err, errScopedAdmission, item.name)
	}
	after, afterJournal := qualSP224State(t, w.f.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
}

// pkg311PairView serves chosen bytes for chosen keys and reads
// every other key from the native account. It is a detached read-only view.
type pkg311PairView struct {
	state.UserAccountHandler
	serve map[string][]byte
}

func (v *pkg311PairView) RetrieveValue(key []byte) ([]byte, uint32, error) {
	if body, ok := v.serve[string(key)]; ok {
		return bytes.Clone(body), 0, nil
	}
	return v.UserAccountHandler.RetrieveValue(key)
}
