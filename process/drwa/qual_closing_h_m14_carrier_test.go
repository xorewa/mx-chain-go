package drwa

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

// Refusals of the programme admission carrier before any signature is
// checked, in the world of TestQualDRWAM14AdmissionCarrier: an unknown
// purpose, a subject that is not the current authority of this owner and
// programme, and a carrier whose envelope, message or decision body is not of
// the stated form. The store is not written by any of them.
func TestQualClosingM14CarrierRefusesMalformedSubjectsAndCarriers(t *testing.T) {
	f := qualScopedNew(t)
	_, ctx, keys := qualR3Fixture(t, 100)
	c, err := newRegistrationApprovalCodec(f.records.codec, registrationApprovalBounds{
		bytes: 4096, fieldBytes: 512, roleBytes: 64, familyBytes: 64, maxMembers: 5, maxValidity: 100,
	})
	require.NoError(t, err)
	bodies, err := newAuthorityBodyCodec(f.records.codec, authorityBodyBounds{4096, 512, 64, 5})
	require.NoError(t, err)
	current, err := bodies.decode(ctx.admission.body)
	require.NoError(t, err)
	subject := m14AdmissionSubject{owner: f.d.owner, programme: f.d.program, issuer: f.d.issuer,
		currentReference: f.d.authority, current: current, at: 100}
	id := qualA126Bytes(t, "e95690d6fab476def9437b61dab5bbdd9f9ab85952a3aef2b0c805f5711c52f2")
	decision := f.body()
	const issue, issueTag = "PROGRAMME_ADMISSION_ISSUE", "DRWA/PROGRAMME_ADMISSION_ISSUE/candidate1"
	roster := keys["REGISTER_TOKEN_ADMISSION"]
	message := func() [][]byte {
		return [][]byte{[]byte(issueTag), []byte("fixture-domain"), []byte(issue), bytes.Clone(f.scope),
			bytes.Clone(f.d.issuer), bytes.Clone(id), bytes.Clone(decision), bytes.Clone(f.d.authority),
			bytes.Clone(ctx.admission.role), bytes.Clone(ctx.admission.setID), bytes.Clone(ctx.admission.version),
			bytes.Clone(ctx.admission.bodyHash), qualA38U64(100), qualA38U64(200)}
	}
	carrier := func(body []byte, fields [][]byte) []byte {
		return qualRecordFrame(body, qualA38Envelope(qualRecordFrame(fields...), roster, 0, 2, 4))
	}
	exact := carrier(decision, message())
	verified, err := c.verifyM14AdmissionCarrier(f.records, issue, subject, exact)
	require.NoError(t, err)
	require.Equal(t, id, verified.decisionID)

	root, err := f.store.RootHash()
	require.NoError(t, err)
	refused := func(label, purpose string, s m14AdmissionSubject, raw []byte) {
		t.Helper()
		result, e := c.verifyM14AdmissionCarrier(f.records, purpose, s, raw)
		require.Error(t, e, label)
		require.Nil(t, result, label)
	}
	refused("a purpose that is neither issue nor withdrawal", "PROGRAMME_ADMISSION_OTHER", subject, exact)
	refused("no purpose", "", subject, exact)

	with := func(change func(s *m14AdmissionSubject)) m14AdmissionSubject {
		s := subject
		change(&s)
		return s
	}
	authority := func(change func(a *authorityBody)) m14AdmissionSubject {
		copied := *current
		change(&copied)
		return with(func(s *m14AdmissionSubject) { s.current = &copied })
	}
	for label, s := range map[string]m14AdmissionSubject{
		"no current authority":                with(func(s *m14AdmissionSubject) { s.current = nil }),
		"a short current reference":           with(func(s *m14AdmissionSubject) { s.currentReference = s.currentReference[:31] }),
		"no programme":                        with(func(s *m14AdmissionSubject) { s.programme = nil }),
		"a programme over the field bound":    with(func(s *m14AdmissionSubject) { s.programme = bytes.Repeat([]byte{1}, 513) }),
		"another owner":                       with(func(s *m14AdmissionSubject) { s.owner = bytes.Repeat([]byte{9}, len(s.owner)) }),
		"an authority of another owner":       authority(func(a *authorityBody) { a.owner = bytes.Repeat([]byte{9}, len(a.owner)) }),
		"an authority of another programme":   authority(func(a *authorityBody) { a.programme = []byte("other") }),
		"an authority without a role":         authority(func(a *authorityBody) { a.role = nil }),
		"an authority with an over-long role": authority(func(a *authorityBody) { a.role = bytes.Repeat([]byte{1}, 65) }),
		"an authority without an identifier":  authority(func(a *authorityBody) { a.id = nil }),
		"an authority with a short version":   authority(func(a *authorityBody) { a.version = a.version[:7] }),
		"an authority with a short hash":      authority(func(a *authorityBody) { a.hash = a.hash[:31] }),
	} {
		refused(label, issue, s, exact)
	}

	envelope := qualA38Split(qualA38Envelope(qualRecordFrame(message()...), roster, 0, 2, 4))
	shortWindow := message()
	shortWindow[12] = shortWindow[12][:7]
	longWindow := message()
	longWindow[13] = append(longWindow[13], 0)
	for label, raw := range map[string][]byte{
		"no carrier":                      nil,
		"a carrier of one field":          qualRecordFrame(decision),
		"a carrier of three fields":       qualRecordFrame(decision, qualRecordFrame(envelope...), []byte{1}),
		"an envelope of two fields":       qualRecordFrame(decision, qualRecordFrame(envelope[:2]...)),
		"an envelope of four fields":      qualRecordFrame(decision, qualRecordFrame(append(envelope, []byte{1})...)),
		"a message of thirteen fields":    carrier(decision, message()[:13]),
		"a message of fifteen fields":     carrier(decision, append(message(), []byte{1})),
		"a decision body that is no body": carrier([]byte{0xff, 0xff, 0xff}, message()),
		"a decision body of one field":    carrier(qualRecordFrame([]byte("decision")), message()),
		"signer indices that are no list": qualRecordFrame(decision, qualRecordFrame(envelope[0], []byte{0xff, 0xff, 0xff}, envelope[2])),
		"signatures that are no list":     qualRecordFrame(decision, qualRecordFrame(envelope[0], envelope[1], []byte{0xff, 0xff, 0xff})),
		"more indices than signatures": qualRecordFrame(decision, qualRecordFrame(envelope[0], envelope[1],
			qualRecordFrame(qualA38Split(envelope[2])[:2]...))),
		"a seven-byte not-before": carrier(decision, shortWindow),
		"a nine-byte not-after":   carrier(decision, longWindow),
	} {
		refused(label, issue, subject, raw)
	}

	after, err := f.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Zero(t, f.store.JournalLen())
	verified, err = c.verifyM14AdmissionCarrier(f.records, issue, subject, exact)
	require.NoError(t, err)
	require.Equal(t, decision, verified.body)
}
