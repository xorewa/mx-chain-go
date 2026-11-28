package drwa

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

// Refusals of the registration approval context, of the certificate body
// check and of the initial possession envelope for inputs that are not of
// the stated form, in the worlds of the existing approval tests.
func TestQualClosingApprovalContextRefusesMalformedIntentBodies(t *testing.T) {
	c, ctx, _ := qualR3Fixture(t, 100)
	body, scope, err := c.context(ctx)
	require.NoError(t, err)
	require.NotEmpty(t, scope)
	original := bytes.Clone(ctx.intentBody)
	fields := func() [][]byte { return qualA38Split(bytes.Clone(original)) }
	for label, intent := range map[string][]byte{
		"fifteen fields":                     qualRecordFrame(fields()[:15]...),
		"seventeen fields":                   qualRecordFrame(append(fields(), []byte{1})...),
		"not a frame":                        {0xff, 0xff, 0xff},
		"no proposed authority bodies":       qualRecordFrame(func() [][]byte { f := fields(); f[11] = nil; return f }()...),
		"no proposed authority hashes":       qualRecordFrame(func() [][]byte { f := fields(); f[12] = nil; return f }()...),
		"authority bodies that are no frame": qualRecordFrame(func() [][]byte { f := fields(); f[11] = []byte{0xff, 0xff, 0xff}; return f }()...),
		"authority hashes that are no frame": qualRecordFrame(func() [][]byte { f := fields(); f[12] = []byte{0xff, 0xff, 0xff}; return f }()...),
		"another issuer in the body":         qualRecordFrame(func() [][]byte { f := fields(); f[1] = bytes.Repeat([]byte{9}, len(f[1])); return f }()...),
	} {
		ctx.intentBody = intent
		_, refusedScope, e := c.context(ctx)
		require.ErrorIs(t, e, errInvalidRegistrationRecord, label)
		require.Nil(t, refusedScope, label)
	}
	ctx.intentBody = original
	_, _, err = c.context(ctx)
	require.NoError(t, err)
	_, _, err = c.context(nil)
	require.ErrorIs(t, err, errInvalidRegistrationRecord)

	// The certificate bodies: the Program Administration tuple must be the
	// set the original intent proposed, and the intent must propose one.
	require.NoError(t, c.checkCertificateBodies(ctx, body))
	swapped := *ctx
	swapped.pa = ctx.independent
	require.ErrorIs(t, c.checkCertificateBodies(&swapped, body), errInvalidRegistrationRecord,
		"a consistent tuple of another authority in the Program Administration place")
	none := body
	none.proposedProgramAuthoritySetBodies, none.proposedProgramAuthoritySetHashes = nil, nil
	require.ErrorIs(t, c.checkCertificateBodies(ctx, none), errInvalidRegistrationRecord, "an intent that proposes no authority set")
	unequal := body
	unequal.proposedProgramAuthoritySetHashes = body.proposedProgramAuthoritySetHashes[:len(body.proposedProgramAuthoritySetHashes)-1]
	require.ErrorIs(t, c.checkCertificateBodies(ctx, unequal), errInvalidRegistrationRecord, "bodies without their hashes")
	changed := *ctx
	changed.admission.threshold++
	require.ErrorIs(t, c.checkCertificateBodies(&changed, body), errInvalidRegistrationRecord, "a threshold that is not the body's")
	require.NoError(t, c.checkCertificateBodies(ctx, body))
}

func TestQualClosingInitialPossessionRefusesMalformedEnvelopes(t *testing.T) {
	bodies := qualB9Codec(t, nil)
	appointment, err := bodies.decodeInitial(qualB9Bytes(t, "G6"), []byte("admission\x00opaque"), []byte("independent\xc3\xa9"))
	require.NoError(t, err)
	c, err := newRegistrationApprovalCodec(bodies.source, registrationApprovalBounds{4096, 2048, 64, 64, 10, 100})
	require.NoError(t, err)
	network := []byte("fixture-domain")
	valid := qualInitialEnvelope(t, false, 90, 110)
	require.NoError(t, c.verifyInitialPossession(valid, network, appointment, false, 100))

	envelope := qualA38Split(bytes.Clone(valid))
	for label, raw := range map[string][]byte{
		"no envelope":                     nil,
		"two fields":                      qualRecordFrame(envelope[:2]...),
		"four fields":                     qualRecordFrame(append(qualA38Split(bytes.Clone(valid)), []byte{1})...),
		"signer indices that are no list": qualRecordFrame(envelope[0], []byte{0xff, 0xff, 0xff}, envelope[2]),
		"signatures that are no list":     qualRecordFrame(envelope[0], envelope[1], []byte{0xff, 0xff, 0xff}),
		"a message that is no frame":      qualRecordFrame([]byte{0xff, 0xff, 0xff}, envelope[1], envelope[2]),
	} {
		require.Error(t, c.verifyInitialPossession(raw, network, appointment, false, 100), label)
	}
	require.Error(t, c.verifyInitialPossession(valid, nil, appointment, false, 100), "no network domain")
	require.Error(t, c.verifyInitialPossession(valid, bytes.Repeat([]byte{1}, 2049), appointment, false, 100), "a domain over the field bound")
	require.Error(t, c.verifyInitialPossession(valid, network, nil, false, 100), "no appointment")
	without := *appointment
	without.admission = nil
	require.Error(t, c.verifyInitialPossession(valid, network, &without, false, 100), "an appointment without its admission authority")
	without = *appointment
	without.independent = nil
	require.Error(t, c.verifyInitialPossession(valid, network, &without, false, 100), "an appointment without its independent authority")
	require.Error(t, (*registrationApprovalCodec)(nil).verifyInitialPossession(valid, network, appointment, false, 100))
	require.Error(t, c.verifyInitialPossession(valid, network, appointment, true, 100), "the admission envelope presented as the independent one")
	require.NoError(t, c.verifyInitialPossession(valid, network, appointment, false, 100))
}
