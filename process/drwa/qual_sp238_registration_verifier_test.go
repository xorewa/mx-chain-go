package drwa

import (
	"bytes"
	stded "crypto/ed25519"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// SP2-38: the production verifier of a registration call, on the world of the
// intent's proof join: a real store with the admission head, its version and
// the admission decision, the independent head, an OPEN intent, and the three
// rosters with their keys. Synthetic rosters and roles; they establish no
// production appointment.

type sp238Verifier struct {
	t        *testing.T
	x        *qualStep1JoinFixture
	ctx      *registrationApprovalContext
	keys     map[string][]stded.PrivateKey
	creation []byte
	call     registrationCall
	roles    registrationRoles
	count    uint64
	maximum  uint64
	support  bool
	asked    [][]byte
}

func sp238VerifierNew(t *testing.T) *sp238Verifier {
	t.Helper()
	x := qualStep1OwnedJoin(t)
	_, ctx, keys := qualR3Fixture(t, 200)
	// The join's intent: the fixture's context with the store's domain,
	// issuer and admission decision.
	ctx.network, ctx.issuer = x.state.records.domain, x.state.d.issuer
	// The creation the intent commits to, for this store's network: the
	// profile names the network, so profile, creation body and the intent's
	// three commitments are written again from the documented layouts.
	profile := qualA38Split(qualA38Bytes(t, "profile"))
	profile[1] = ctx.network
	ctx.profile = qualRecordFrame(profile...)
	creation := qualA38Split(qualA38Bytes(t, "creation"))
	creation[2] = qualA38Hash(ctx.profile)
	intent := qualA38Split(x.args[0])
	intent[5] = creation[2]
	intent[8] = qualA38Hash(qualRecordFrame([]byte("DRWA/CREATION_PROPERTIES/v1"), creation[2], creation[5]))
	ctx.intentBody = qualRecordFrame(intent...)
	ctx.intentHash = qualA38Hash(qualRecordFrame([]byte("DRWA/BOOTSTRAP_INTENT_PAYLOAD/v1"), ctx.intentBody))
	ctx.intentID = qualA38Hash(qualRecordFrame([]byte("DRWA/BOOTSTRAP_INTENT/v1"), ctx.network, ctx.issuer, ctx.programme, intent[3], ctx.intentHash))
	x.id, x.digest = ctx.intentID, ctx.intentHash
	ctx.admission.scope = qualRecordFrame(ctx.network, ctx.scopeOwner, ctx.programme)
	ctx.pa.scope, ctx.independent.scope = ctx.admission.scope, ctx.admission.scope
	w := &sp238Verifier{t: t, x: x, ctx: ctx, creation: qualRecordFrame(creation...), maximum: 10, support: true,
		keys: map[string][]stded.PrivateKey{}}
	for purpose, private := range keys {
		w.keys[purpose] = private
	}
	w.call = registrationCall{caller: ctx.issuer, creation: w.creation, manager: ctx.manager, profile: ctx.profile}
	w.roles = registrationRoles{admission: ctx.admission.role, independent: ctx.independent.role}
	qualRecordPut(t, x.state.store, append([]byte(registrationIntentPrefix), x.id...), qualRecordFrame(ctx.intentBody, []byte("OPEN"), nil))
	return w
}

func (w *sp238Verifier) verifier() *registrationCallVerifier {
	w.t.Helper()
	v, err := newRegistrationCallVerifier(w.x.codec, w.x.state.records, w.x.state.records.timeSource, w.roles, w.call,
		func(family []byte) bool { w.asked = append(w.asked, family); return w.support },
		func() (uint64, uint64, error) { return w.count, w.maximum, nil })
	require.NoError(w.t, err)
	return v
}

// certificate and approval are the fixtures' messages with the digest of this
// world's creation body in its place (field 8 of both).
func (w *sp238Verifier) certificate(purpose string, notBefore, notAfter uint64) []byte {
	fields := qualA38Split(qualR3Message(w.ctx, purpose, notBefore, notAfter))
	fields[8] = qualA38Hash(w.creation)
	return qualRecordFrame(fields...)
}

func (w *sp238Verifier) approval(notBefore, notAfter uint64) []byte {
	fields := qualA38Split(qualA38Message(w.t, w.ctx, notBefore, notAfter))
	fields[8] = qualA38Hash(w.creation)
	return qualRecordFrame(fields...)
}

// proofs signs the three certificates for the window [10, 90].
func (w *sp238Verifier) proofs() RegistrationProofs {
	sign := func(message []byte, purpose string) []byte { return qualA38Envelope(message, w.keys[purpose], 0, 2, 4) }
	return registrationStateProofs(
		sign(w.certificate("REGISTER_TOKEN_ADMISSION", 10, 90), "REGISTER_TOKEN_ADMISSION"),
		sign(w.certificate("PROGRAM_ADMINISTRATION", 10, 90), "PROGRAM_ADMINISTRATION"),
		sign(w.approval(10, 90), "REGISTER_TOKEN"))
}

var sp238Purposes = []string{registrationPurposeIntent, registrationPurposeIssuer, registrationPurposeCurrent, registrationPurposeAdmission,
	registrationPurposePossession, registrationPurposeIndependent, registrationPurposeSupport, registrationPurposeResources}

// run asks every purpose as the admission does, at the block's time (50) and
// epoch (10), and returns the first error with its purpose.
func (w *sp238Verifier) run(v *registrationCallVerifier, p RegistrationProofs) (string, error) {
	digest := qualA38Hash(w.creation)
	for i, proof := range [][]byte{p.CanonicalIntent, p.Issuer, p.CurrentAdmission, p.Admission, p.ProgramAdministration, p.Independent,
		p.Support, p.Resources} {
		if err := v.VerifyRegistration(sp238Purposes[i], w.x.id, w.x.digest, w.ctx.intentBody, digest, proof, 50, 10); err != nil {
			return sp238Purposes[i], err
		}
	}
	return "", nil
}

func (w *sp238Verifier) refused(label, purpose string, v *registrationCallVerifier, p RegistrationProofs) {
	w.t.Helper()
	root, journal := qualSP224State(w.t, w.x.state.store)
	at, err := w.run(v, p)
	require.Error(w.t, err, label)
	require.Equal(w.t, purpose, at, label)
	after, afterJournal := qualSP224State(w.t, w.x.state.store)
	require.Equal(w.t, root, after, label)
	require.Equal(w.t, journal, afterJournal, label)
}

func TestQualSP238RegistrationVerifierAcceptsOnlyTheCompleteRegistration(t *testing.T) {
	w := sp238VerifierNew(t)
	v, p := w.verifier(), w.proofs()
	root, journal := qualSP224State(t, w.x.state.store)
	at, err := w.run(v, p)
	require.NoError(t, err, at)
	after, afterJournal := qualSP224State(t, w.x.state.store)
	require.Equal(t, root, after, "the verifier reads only")
	require.Equal(t, journal, afterJournal)
	require.Len(t, w.asked, 1)
	require.Equal(t, core.FungibleESDT, string(w.asked[0]), "support is asked for the intent's family")
	require.False(t, v.IsInterfaceNil())
	require.True(t, (*registrationCallVerifier)(nil).IsInterfaceNil())

	// Each certificate is its own purpose's and nobody else's.
	swapped := p
	swapped.Admission, swapped.ProgramAdministration = p.ProgramAdministration, p.Admission
	w.refused("admission and possession certificates exchanged", registrationPurposeAdmission, v, swapped)
	swapped = p
	swapped.Independent = p.Admission
	w.refused("the admission certificate as the independent approval", registrationPurposeIndependent, v, swapped)
	swapped = p
	swapped.ProgramAdministration = p.Independent
	w.refused("the independent approval as possession", registrationPurposePossession, v, swapped)
	// Signed by another roster than the purpose's.
	forged := p
	forged.Admission = qualA38Envelope(w.certificate("REGISTER_TOKEN_ADMISSION", 10, 90), w.keys["REGISTER_TOKEN"], 0, 2, 4)
	w.refused("the admission certificate signed by the independent roster", registrationPurposeAdmission, v, forged)
	forged = p
	forged.Independent = qualA38Envelope(w.approval(10, 90), w.keys["PROGRAM_ADMINISTRATION"], 0, 2, 4)
	w.refused("the independent approval signed by the proposed administration", registrationPurposeIndependent, v, forged)
	// Below the threshold; outside the window.
	forged = p
	forged.Admission = qualA38Envelope(w.certificate("REGISTER_TOKEN_ADMISSION", 10, 90), w.keys["REGISTER_TOKEN_ADMISSION"], 0, 2)
	w.refused("two signatures of five", registrationPurposeAdmission, v, forged)
	forged = p
	forged.Admission = qualA38Envelope(w.certificate("REGISTER_TOKEN_ADMISSION", 51, 90), w.keys["REGISTER_TOKEN_ADMISSION"], 0, 2, 4)
	w.refused("a certificate not yet valid at the block", registrationPurposeAdmission, v, forged)
	forged = p
	forged.Independent = qualA38Envelope(w.approval(10, 49), w.keys["REGISTER_TOKEN"], 0, 2, 4)
	w.refused("an approval expired at the block", registrationPurposeIndependent, v, forged)
	// The node's own purposes take no caller material.
	for i, purpose := range []string{registrationPurposeIntent, registrationPurposeIssuer, registrationPurposeCurrent,
		registrationPurposeSupport, registrationPurposeResources} {
		changed := p
		field := []*[]byte{&changed.CanonicalIntent, &changed.Issuer, &changed.CurrentAdmission, &changed.Support, &changed.Resources}[i]
		*field = p.Admission
		w.refused("caller material as proof of "+purpose, purpose, v, changed)
	}
	// Empty proof, unknown purpose, another block time or epoch, another
	// creation digest, an intent identity that is not the body's.
	digest := qualA38Hash(w.creation)
	require.Error(t, v.VerifyRegistration(registrationPurposeIntent, w.x.id, w.x.digest, w.ctx.intentBody, digest, nil, 50, 10))
	require.Error(t, v.VerifyRegistration("BOOTSTRAP_INTENT", w.x.id, w.x.digest, w.ctx.intentBody, digest, []byte("BOOTSTRAP_INTENT"), 50, 10))
	require.ErrorIs(t, v.VerifyRegistration(registrationPurposeIntent, w.x.id, w.x.digest, w.ctx.intentBody, digest, p.CanonicalIntent, 49, 10), ErrInactiveHeaderTime)
	require.ErrorIs(t, v.VerifyRegistration(registrationPurposeIntent, w.x.id, w.x.digest, w.ctx.intentBody, digest, p.CanonicalIntent, 50, 11), ErrInactiveHeaderTime)
	require.Error(t, v.VerifyRegistration(registrationPurposeIntent, w.x.id, w.x.digest, w.ctx.intentBody, w.x.digest, p.CanonicalIntent, 50, 10))
	require.Error(t, v.VerifyRegistration(registrationPurposeIntent, w.x.digest, w.x.digest, w.ctx.intentBody, digest, p.CanonicalIntent, 50, 10))
	require.Error(t, v.VerifyRegistration(registrationPurposeIntent, w.x.id, w.x.id, w.ctx.intentBody, digest, p.CanonicalIntent, 50, 10))
	require.Error(t, v.VerifyRegistration(registrationPurposeIntent, w.x.id, w.x.digest, []byte("not an intent"), digest, p.CanonicalIntent, 50, 10))
	require.Error(t, (*registrationCallVerifier)(nil).VerifyRegistration(registrationPurposeIntent, w.x.id, w.x.digest, w.ctx.intentBody, digest, p.CanonicalIntent, 50, 10))
}

func TestQualSP238RegistrationVerifierReadsItsFactsFromTheNode(t *testing.T) {
	// The caller is not the issuer; the caller is a contract.
	w := sp238VerifierNew(t)
	w.call.caller = bytes.Repeat([]byte{9}, 32)
	w.refused("another caller than the issuer", registrationPurposeIssuer, w.verifier(), w.proofs())
	// Another creation body than the one the certificates name.
	w = sp238VerifierNew(t)
	other := qualA38Split(w.creation)
	other[3] = append([]byte("X"), other[3]...)
	w.call.creation = qualRecordFrame(other...)
	v := w.verifier()
	require.Error(t, v.VerifyRegistration(registrationPurposeIntent, w.x.id, w.x.digest, w.ctx.intentBody, qualA38Hash(w.creation),
		[]byte(registrationPurposeIntent), 50, 10), "the digest the admission passes is not the call's body")
	// Family not supported now; registry full; capacity unreadable.
	w = sp238VerifierNew(t)
	w.support = false
	w.refused("the family is not supported at this block", registrationPurposeSupport, w.verifier(), w.proofs())
	w = sp238VerifierNew(t)
	w.count = w.maximum
	w.refused("the permanent registry is full", registrationPurposeResources, w.verifier(), w.proofs())
	w = sp238VerifierNew(t)
	fault := errors.New("selected capacity fault")
	v, err := newRegistrationCallVerifier(w.x.codec, w.x.state.records, w.x.state.records.timeSource, w.roles, w.call,
		func([]byte) bool { return true }, func() (uint64, uint64, error) { return 0, 0, fault })
	require.NoError(t, err)
	_, err = w.run(v, w.proofs())
	require.ErrorIs(t, err, fault)

	// The stored intent: absent, consumed, cancelled, another body.
	for label, record := range map[string][]byte{
		"no intent":            nil,
		"a consumed intent":    qualRecordFrame(sp238VerifierNew(t).ctx.intentBody, []byte("CONSUMED"), []byte("TOKEN-abcdef")),
		"a cancelled intent":   qualRecordFrame(sp238VerifierNew(t).ctx.intentBody, []byte("CANCELLED"), nil),
		"not an intent record": []byte("corrupt"),
	} {
		w = sp238VerifierNew(t)
		qualRecordPut(t, w.x.state.store, append([]byte(registrationIntentPrefix), w.x.id...), record)
		at, runErr := w.run(w.verifier(), w.proofs())
		require.Error(t, runErr, label)
		require.Equal(t, registrationPurposeIntent, at, label)
	}

	// The admission decision: not stored, withdrawn; the admission head moved
	// to another version; the independent head absent; roles the state does
	// not hold.
	w = sp238VerifierNew(t)
	qualRecordPut(t, w.x.state.store, w.x.state.records.key("decision", w.x.state.id()), nil)
	w.refused("the decision is not stored", registrationPurposeCurrent, w.verifier(), w.proofs())
	w = sp238VerifierNew(t)
	qualRecordPut(t, w.x.state.store, w.x.state.records.key("withdrawn", w.x.state.id()), w.x.state.body())
	w.refused("the decision is withdrawn", registrationPurposeCurrent, w.verifier(), w.proofs())
	w = sp238VerifierNew(t)
	w.roles.admission = []byte("another role")
	w.refused("an admission role the head does not hold", registrationPurposeCurrent, w.verifier(), w.proofs())
	w = sp238VerifierNew(t)
	w.roles.independent = []byte("another role")
	w.refused("an independent role the head does not hold", registrationPurposeAdmission, w.verifier(), w.proofs())
	w = sp238VerifierNew(t)
	qualRecordPut(t, w.x.state.store, w.x.state.records.key("current", qualScopedHash("SCOPE", w.x.state.scope, []byte("REGISTER_TOKEN"))), nil)
	w.refused("no independent head", registrationPurposeAdmission, w.verifier(), w.proofs())

	// Construction.
	w = sp238VerifierNew(t)
	supports, capacity := func([]byte) bool { return true }, func() (uint64, uint64, error) { return 0, 1, nil }
	for label, build := range map[string]func() (*registrationCallVerifier, error){
		"no approvals": func() (*registrationCallVerifier, error) {
			return newRegistrationCallVerifier(nil, w.x.state.records, w.x.state.records.timeSource, w.roles, w.call, supports, capacity)
		},
		"no admission records": func() (*registrationCallVerifier, error) {
			return newRegistrationCallVerifier(w.x.codec, nil, w.x.state.records.timeSource, w.roles, w.call, supports, capacity)
		},
		"no time source": func() (*registrationCallVerifier, error) {
			return newRegistrationCallVerifier(w.x.codec, w.x.state.records, nil, w.roles, w.call, supports, capacity)
		},
		"no admission role": func() (*registrationCallVerifier, error) {
			return newRegistrationCallVerifier(w.x.codec, w.x.state.records, w.x.state.records.timeSource, registrationRoles{nil, w.roles.independent}, w.call, supports, capacity)
		},
		"one role for both": func() (*registrationCallVerifier, error) {
			return newRegistrationCallVerifier(w.x.codec, w.x.state.records, w.x.state.records.timeSource, registrationRoles{w.roles.admission, w.roles.admission}, w.call, supports, capacity)
		},
		"a short caller": func() (*registrationCallVerifier, error) {
			call := w.call
			call.caller = call.caller[:31]
			return newRegistrationCallVerifier(w.x.codec, w.x.state.records, w.x.state.records.timeSource, w.roles, call, supports, capacity)
		},
		"no creation body": func() (*registrationCallVerifier, error) {
			call := w.call
			call.creation = nil
			return newRegistrationCallVerifier(w.x.codec, w.x.state.records, w.x.state.records.timeSource, w.roles, call, supports, capacity)
		},
		"a short manager": func() (*registrationCallVerifier, error) {
			call := w.call
			call.manager = call.manager[:31]
			return newRegistrationCallVerifier(w.x.codec, w.x.state.records, w.x.state.records.timeSource, w.roles, call, supports, capacity)
		},
		"no profile": func() (*registrationCallVerifier, error) {
			call := w.call
			call.profile = nil
			return newRegistrationCallVerifier(w.x.codec, w.x.state.records, w.x.state.records.timeSource, w.roles, call, supports, capacity)
		},
		"no support reader": func() (*registrationCallVerifier, error) {
			return newRegistrationCallVerifier(w.x.codec, w.x.state.records, w.x.state.records.timeSource, w.roles, w.call, nil, capacity)
		},
		"no capacity reader": func() (*registrationCallVerifier, error) {
			return newRegistrationCallVerifier(w.x.codec, w.x.state.records, w.x.state.records.timeSource, w.roles, w.call, supports, nil)
		},
	} {
		built, buildErr := build()
		require.ErrorIs(t, buildErr, errInvalidRegistrationRecord, label)
		require.Nil(t, built, label)
	}
}
