package drwa

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

// Test-scoped stored records only. No certificate, signature, withdrawal
// execution or native admission is created by this source-read test.
func TestQualR50CommittedAdmissionVersionSource(t *testing.T) {
	store, codec := qualRemainingCodec(t)
	records := &scopedAdmissionRecords{codec: codec, domain: []byte("synthetic-source-domain")}
	d := scopedAdmissionDecision{
		owner: bytes.Repeat([]byte{1}, 32), issuer: bytes.Repeat([]byte{2}, 32),
		program: []byte("synthetic-programme"), version: []byte("record-version-A"),
		commitment: []byte("synthetic documentary record"), authority: codec.hasher.Compute("fixture authority"),
		validUntil: 42,
	}

	// A missing record cannot supply a version.
	version, err := records.committedAdmissionDecisionVersion(d)
	require.ErrorIs(t, err, errScopedAdmission)
	require.Nil(t, version)
	// Invalid documentary input is not a source either.
	version, err = records.committedAdmissionDecisionVersion(scopedAdmissionDecision{})
	require.ErrorIs(t, err, errScopedAdmission)
	require.Nil(t, version)

	// Retained, detached source fixture; this is not an admitted programme
	// and is not an actual writer. The stored body uses the existing grammar.
	scope, body, err := records.decisionBody(d)
	require.NoError(t, err)
	id, err := records.decisionID(scope, d)
	require.NoError(t, err)
	qualRecordPut(t, store, records.key("decision", id), body)
	_, err = store.Commit()
	require.NoError(t, err)
	before, err := store.RootHash()
	require.NoError(t, err)
	journal := store.JournalLen()

	version, err = records.committedAdmissionDecisionVersion(d)
	require.NoError(t, err)
	require.Equal(t, []byte("record-version-A"), version)
	version[0] = 'X'
	again, err := records.committedAdmissionDecisionVersion(d)
	require.NoError(t, err)
	require.Equal(t, []byte("record-version-A"), again)
	after, err := store.RootHash()
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.Equal(t, journal, store.JournalLen())
}
