package drwa

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

// sp223HOtherLengths are the forms of a hash-sized value with another
// length: empty, one byte, one byte short, one byte more, doubled.
func sp223HOtherLengths(exact []byte) map[string][]byte {
	return map[string][]byte{
		"empty":          nil,
		"one byte":       exact[:1],
		"one byte short": exact[:len(exact)-1],
		"one byte more":  append(bytes.Clone(exact), 0),
		"doubled":        append(bytes.Clone(exact), exact...),
	}
}

// DEFECTS item 35, the unasserted behaviour across this lane's entries: an
// input of another length than the hasher's is refused. Each entry below has
// a length check followed by an equality with a freshly computed hash
// (evidence/sp2_23_audit_debt_h_20261129/LENGTH_CHECKS_BEFORE_EQUALITY.md,
// kind A); until today no test presented such an input at it. These tests
// pin the refusal and its exact error. They are NOT offered as killing a
// mutant that removes the length check: the equality refuses the same
// inputs, which is the equivalence question put to a second reader.

// bootstrapReadinessTransition (bootstrapReadiness.go L90): the consumed
// intent's digest. The function reads and writes no state.
func TestQualSP238BootstrapTransitionRefusesAnIntentDigestOfAnotherLength(t *testing.T) {
	w := sp238VerifierNew(t)
	c := w.x.codec
	token, manager := []byte("TOKEN-abcdef"), bytes.Repeat([]byte{0x22}, 32)
	intent, err := c.codec.decodeIntentRecord(w.x.id, qualRecordFrame(w.ctx.intentBody, []byte("CONSUMED"), token))
	require.NoError(t, err)
	bodies, err := newAuthorityBodyCodec(c.source, authorityBodyBounds{c.bounds.bytes, c.bounds.fieldBytes, c.bounds.roleBytes, c.bounds.maxMembers})
	require.NoError(t, err)
	_, err = bootstrapReadinessTransition(c.codec, bodies, token, intent, manager, 3)
	require.NoError(t, err)
	exact := bytes.Clone(intent.digest)
	for label, digest := range sp223HOtherLengths(exact) {
		altered := *intent
		altered.digest = digest
		tr, refused := bootstrapReadinessTransition(c.codec, bodies, token, &altered, manager, 3)
		require.ErrorIs(t, refused, errInvalidRegistrationRecord, label)
		require.Nil(t, tr.action, label)
		require.Nil(t, tr.context, label)
	}
	// Another digest of the right length is refused too, by the equality.
	other := *intent
	other.digest = qualA38Hash([]byte("another digest"))
	_, err = bootstrapReadinessTransition(c.codec, bodies, token, &other, manager, 3)
	require.ErrorIs(t, err, errInvalidRegistrationRecord)
	_, err = bootstrapReadinessTransition(c.codec, bodies, token, intent, manager, 3)
	require.NoError(t, err)
}

// convergenceRecords.encode (convergenceRecords.go L115-118): the five
// hash-sized fields of a transition. The required-set hash is the one that
// is afterwards compared with a computed hash; the other four have the
// length check as their only guard. Every form of another length in any of
// the five is refused with the one error and gives no key and no binding;
// encode writes nothing.
func TestQualSP223TransitionEncodingRefusesEveryHashFieldOfAnotherLength(t *testing.T) {
	w := sp223New(t, sp223Ample())
	exact := w.transition(ConvergenceFamilyRoot, "ROOT_FENCE_ACK", 150, true)
	key, binding, err := w.records.encode(exact)
	require.NoError(t, err)
	require.NotEmpty(t, key)
	require.NotEmpty(t, binding)
	journal := w.store.JournalLen()
	fields := map[string]func(t *convergenceTransition) *[]byte{
		"action":       func(t *convergenceTransition) *[]byte { return &t.action },
		"digest":       func(t *convergenceTransition) *[]byte { return &t.digest },
		"target":       func(t *convergenceTransition) *[]byte { return &t.target },
		"dependencies": func(t *convergenceTransition) *[]byte { return &t.dependencies },
		"requiredSet":  func(t *convergenceTransition) *[]byte { return &t.requiredSet },
	}
	cases := 0
	for name, field := range fields {
		for label, value := range sp223HOtherLengths(*field(&exact)) {
			altered := exact
			*field(&altered) = value
			k, b, refused := w.records.encode(altered)
			require.ErrorIs(t, refused, errConvergence, "%s, %s", name, label)
			require.Nil(t, k, "%s, %s", name, label)
			require.Nil(t, b, "%s, %s", name, label)
			cases++
		}
	}
	require.Equal(t, 25, cases)
	require.Equal(t, journal, w.store.JournalLen(), "encode writes nothing")
	again, bindingAgain, err := w.records.encode(exact)
	require.NoError(t, err)
	require.Equal(t, key, again)
	require.Equal(t, binding, bindingAgain)
}

// BurnForAllReadiness.AppliedLeg (bootstrapAdminState.go L19): the effect
// identifier. With the shard's real applied value, an identifier of another
// length is refused with ErrBurnForAllNotReady and gives no key; the exact
// identifier is accepted before and after. (The record of 29 November first
// listed this entry as a guard that a crafted value could defeat without the
// length check; that was wrong - see the test's last lines and the record's
// correction: the envelope's decoder accepts only a value whose effect
// identifier has the hasher's size.)
func TestQualSP238AppliedLegRefusesAnEffectIdentifierOfAnotherLength(t *testing.T) {
	c := sp238ChainNew(t)
	c.ready()
	ids, err := c.readiness.Effects(c.token)
	require.NoError(t, err)
	_, value, err := c.shards[1].function.AppliedLeg(ids[1])
	require.NoError(t, err)
	key, err := c.readiness.AppliedLeg(c.token, ids[1], 1, value)
	require.NoError(t, err)
	require.NotEmpty(t, key)
	for label, id := range sp223HOtherLengths(ids[1]) {
		refusedKey, refused := c.readiness.AppliedLeg(c.token, id, 1, value)
		require.ErrorIs(t, refused, ErrBurnForAllNotReady, label)
		require.Nil(t, refusedKey, label)
	}
	// No value can carry an identifier of another length: the envelope's
	// encoder, which the decoder applies to what it read, refuses it.
	carrier, err := c.readiness.args.Effects.carrier()
	require.NoError(t, err)
	envelope, err := carrier.decode(value)
	require.NoError(t, err)
	for label, id := range sp223HOtherLengths(ids[1]) {
		crafted := envelope
		crafted.effectID = id
		_, encodeErr := carrier.encode(crafted)
		require.ErrorIs(t, encodeErr, errAdminCarrier, label)
	}
	again, err := c.readiness.AppliedLeg(c.token, ids[1], 1, value)
	require.NoError(t, err)
	require.Equal(t, key, again)
}
