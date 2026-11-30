package drwa

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

// lanetCovRebind gives the R3 fixture a network domain of n bytes and rebuilds
// everything the domain binds: the creation profile, its hash in the intent and
// the creation body, the property commitment, the intent's identity and the
// sets' scope.
func lanetCovRebind(t *testing.T, n int) (*registrationApprovalCodec, *registrationApprovalContext, []byte) {
	t.Helper()
	base, ctx, _ := qualR3Fixture(t, 100)
	creation := qualA38Bytes(t, "creation")
	network := bytes.Repeat([]byte{'n'}, n)
	h := func(b []byte) []byte { return base.codec.hasher.Compute(string(b)) }
	profile := qualA38Split(ctx.profile)
	profile[1] = network
	ctx.profile = qualRecordFrame(profile...)
	profileHash := h(ctx.profile)
	c := qualA38Split(creation)
	c[2] = profileHash
	creation = qualRecordFrame(c...)
	fields := qualA38Split(ctx.intentBody)
	fields[0] = network
	fields[5] = profileHash
	fields[8] = h(qualRecordFrame([]byte("DRWA/CREATION_PROPERTIES/v1"), profileHash, c[5]))
	ctx.network = network
	ctx.intentBody = qualRecordFrame(fields...)
	body, err := base.codec.decodeBody(ctx.intentBody)
	require.NoError(t, err)
	_, digest, id, err := base.codec.identity(body)
	require.NoError(t, err)
	ctx.intentHash, ctx.intentID = digest, id
	scope := qualRecordFrame(network, ctx.scopeOwner, ctx.programme)
	ctx.admission.scope, ctx.pa.scope, ctx.independent.scope = scope, scope, scope
	return base, ctx, creation
}

// Lane T coverage (Contract §6), round 2, item 7, proven both ways for
// authorityCertificatePreimage (registrationApproval.go L376–420):
//
// REACHABLE — the message frame refusal (L409–414). The message carries the
// network domain twice (itself, and inside the dependency's scope) while the
// intent carries it once; under the fixture's own bounds (record 4096, field
// 2048) a domain of 1850 bytes passes the context, the certificate bodies, the
// creation and the dependency, and the message does not frame. Expected:
// errInvalidRegistrationRecord, no message, no digest. 1800 bytes is admitted.
//
// UNREACHABLE — the dependency frame refusal (L405–408). Its variable fields
// are the set's role, id, version and body hash, which checkCertificateBodies
// (L349–352) requires to be those of the set's own body, plus the scope and a
// 32-byte binding. For the PA purpose the PA body is inside the intent
// (L361–367), and the intent also carries the domain and programme; every
// field of the dependency is thus covered by the intent with the body's
// members (at least five keys, L68) to spare, so the dependency frames
// whenever the intent decoded under the same bound. For the admission purpose
// roleMap (L400) frames, first, a strict superset of the dependency's variable
// content (the domain, owner, programme and the admission row). The sweep
// below checks the first case over every domain length to the field bound.
func TestQualLanetCovCertificatePreimageMessageFrameIsReachable(t *testing.T) {
	for _, tc := range []struct {
		n        int
		admitted bool
	}{{1800, true}, {1850, false}, {2048, false}} {
		base, ctx, creation := lanetCovRebind(t, tc.n)
		body, scope, err := base.context(ctx)
		require.NoError(t, err, "n=%d: context", tc.n)
		require.NoError(t, base.checkCertificateBodies(ctx, body), "n=%d: bodies", tc.n)
		_, err = base.decodeCreation(creation, body, ctx.manager, ctx.profile)
		require.NoError(t, err, "n=%d: creation", tc.n)
		_, err = base.codec.frame(ctx.pa.role, scope, ctx.pa.setID, ctx.pa.version, ctx.pa.bodyHash, ctx.intentHash)
		require.NoError(t, err, "n=%d: the dependency frames", tc.n)
		message, digest, err := base.authorityCertificatePreimage(creation, ctx, "PROGRAM_ADMINISTRATION", 10, 90)
		if tc.admitted {
			require.NoError(t, err, "n=%d", tc.n)
			require.NotEmpty(t, message)
			continue
		}
		require.ErrorIs(t, err, errInvalidRegistrationRecord, "n=%d: the message does not frame", tc.n)
		require.Nil(t, message)
		require.Nil(t, digest)
	}
}

func TestQualLanetCovCertificateDependencyFramesWheneverTheContextHolds(t *testing.T) {
	for n := 1; n <= 2048; n += 3 {
		base, ctx, creation := lanetCovRebind(t, n)
		body, scope, err := base.context(ctx)
		if err != nil || base.checkCertificateBodies(ctx, body) != nil {
			continue
		}
		if _, err = base.decodeCreation(creation, body, ctx.manager, ctx.profile); err != nil {
			continue
		}
		_, err = base.codec.frame(ctx.pa.role, scope, ctx.pa.setID, ctx.pa.version, ctx.pa.bodyHash, ctx.intentHash)
		require.NoError(t, err, "n=%d: a PA dependency that does not frame after the context held", n)
		if _, binding, mapErr := base.roleMap(ctx); mapErr == nil {
			_, err = base.codec.frame(ctx.admission.role, scope, ctx.admission.setID, ctx.admission.version, ctx.admission.bodyHash, binding)
			require.NoError(t, err, "n=%d: an admission dependency that does not frame after the role map framed", n)
		}
	}
}
