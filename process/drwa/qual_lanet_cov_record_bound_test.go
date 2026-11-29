package drwa

import (
	"bytes"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Every signing preimage is built under ONE configured record bound: the
// constructor gives the framing codec and the field/hash checks the same
// byte limit. For every constructor-valid bound from the configured one down
// to the smallest the constructor admits, a preimage is either exactly the
// message and digest of the configured bound, or refused with no output.
// Bounds the constructor refuses are not configurations and are not tried.
func TestQualLaneTSigningPreimagesUnderEveryValidConfiguredBound(t *testing.T) {
	base, ctx, _ := qualR3Fixture(t, 100)
	creation := qualA38Bytes(t, "creation")
	type preimage func(*registrationApprovalCodec) ([]byte, []byte, error)
	cases := map[string]preimage{
		"independent approval": func(c *registrationApprovalCodec) ([]byte, []byte, error) {
			return c.independentApprovalPreimage(creation, ctx, 10, 90)
		},
		"admission certificate": func(c *registrationApprovalCodec) ([]byte, []byte, error) {
			return c.authorityCertificatePreimage(creation, ctx, "REGISTER_TOKEN_ADMISSION", 10, 90)
		},
		"administration certificate": func(c *registrationApprovalCodec) ([]byte, []byte, error) {
			return c.authorityCertificatePreimage(creation, ctx, "PROGRAM_ADMINISTRATION", 10, 90)
		},
	}
	configured := base.bounds
	for label, build := range cases {
		message, digest, err := build(base)
		require.NoError(t, err, label)
		require.NotEmpty(t, message, label)
		tried, accepted, smallest := 0, 0, configured.bytes+1
		for limit := configured.bytes; limit > 0; limit-- {
			bounds := configured
			bounds.bytes = limit
			if bounds.fieldBytes > limit {
				bounds.fieldBytes = limit
			}
			c, e := newRegistrationApprovalCodec(base.source, bounds)
			if e != nil {
				continue // not a configuration the constructor admits
			}
			tried++
			m, d, e := build(c)
			if e == nil {
				require.Equal(t, message, m, "%s: bound %d", label, limit)
				require.Equal(t, digest, d, "%s: bound %d", label, limit)
				require.Equal(t, smallest, limit+1, "%s: bound %d accepts below a refused bound", label, limit)
				accepted++
				smallest = limit
				continue
			}
			require.Nil(t, m, "%s: bound %d", label, limit)
			require.Nil(t, d, "%s: bound %d", label, limit)
		}
		require.Greater(t, tried, accepted, "%s: some valid bound must refuse", label)
		require.GreaterOrEqual(t, smallest, len(message), "%s", label)
		t.Logf("%s: message %d bytes; %d valid bounds tried, %d accepted, smallest accepting bound %d", label, len(message), tried, accepted, smallest)
	}
}

// The independent REGISTER_TOKEN set is not part of the immutable intent, so
// its identifier can make the signing message larger than the intent and its
// role map. Under each constructor-valid bound below the message's own length
// the approval is refused with no output, first at the message itself and then,
// further down, at the role map; it is never shortened or substituted.
func TestQualLaneTIndependentApprovalRefusedWhenItsMessageExceedsTheBound(t *testing.T) {
	base, ctx, _ := qualR3Fixture(t, 100)
	creation := qualA38Bytes(t, "creation")
	ctx.independent.setID = bytes.Repeat([]byte{'C'}, 1200) // within fieldBytes, not in the intent
	message, digest, err := base.independentApprovalPreimage(creation, ctx, 10, 90)
	require.NoError(t, err)
	require.Greater(t, len(message), len(ctx.intentBody))
	roleMap, _, err := base.roleMap(ctx)
	require.NoError(t, err)
	refused := 0
	for _, limit := range []int{len(message), len(message) - 1, len(roleMap), len(roleMap) - 1} {
		bounds := base.bounds
		bounds.bytes = limit
		if bounds.fieldBytes > limit {
			bounds.fieldBytes = limit
		}
		c, e := newRegistrationApprovalCodec(base.source, bounds)
		require.NoError(t, e, "bound %d is a valid configuration", limit)
		m, d, e := c.independentApprovalPreimage(creation, ctx, 10, 90)
		if limit >= len(message) {
			require.NoError(t, e, "bound %d", limit)
			require.Equal(t, message, m)
			require.Equal(t, digest, d)
			continue
		}
		require.Error(t, e, "bound %d", limit)
		require.Nil(t, m)
		require.Nil(t, d)
		refused++
	}
	require.Equal(t, 3, refused)
}

// The admission certificate binds the REGISTER_TOKEN role map, which carries
// the independent set's identifier although that set is outside the intent.
// With a large independent identifier, every constructor-valid bound from the
// configured one down is tried: the certificate is either the exact message of
// the configured bound or refused with no output.
func TestQualLaneTAdmissionCertificateUnderBoundsWithALargeIndependentSet(t *testing.T) {
	base, ctx, _ := qualR3Fixture(t, 100)
	creation := qualA38Bytes(t, "creation")
	set := &ctx.independent
	body := qualA38Split(set.body)
	body[1] = bytes.Repeat([]byte{'C'}, 1200)
	set.body = qualRecordFrame(body...)
	set.setID = body[1]
	set.bodyHash = qualA38Hash(qualRecordFrame([]byte("DRWA/AUTHORITY_SET_VERSION_HASH/candidate1"), set.body))
	for _, purpose := range []string{"REGISTER_TOKEN_ADMISSION", "PROGRAM_ADMINISTRATION"} {
		message, digest, err := base.authorityCertificatePreimage(creation, ctx, purpose, 10, 90)
		require.NoError(t, err, purpose)
		accepted, refused := 0, 0
		for limit := base.bounds.bytes; limit > 0; limit-- {
			bounds := base.bounds
			bounds.bytes = limit
			if bounds.fieldBytes > limit {
				bounds.fieldBytes = limit
			}
			c, e := newRegistrationApprovalCodec(base.source, bounds)
			if e != nil {
				continue
			}
			m, d, e := c.authorityCertificatePreimage(creation, ctx, purpose, 10, 90)
			if e == nil {
				require.Equal(t, message, m, "%s bound %d", purpose, limit)
				require.Equal(t, digest, d, "%s bound %d", purpose, limit)
				accepted++
				continue
			}
			require.Nil(t, m, "%s bound %d", purpose, limit)
			require.Nil(t, d, "%s bound %d", purpose, limit)
			refused++
		}
		require.Positive(t, accepted, purpose)
		require.Positive(t, refused, purpose)
	}
}

// qualLaneTRebuildIntent re-derives the intent from the fixture's set bodies,
// exactly as qualR3Fixture does, after a test changed a set.
func qualLaneTRebuildIntent(ctx *registrationApprovalContext) {
	fields := qualA38Split(ctx.intentBody)
	fields[11] = qualRecordFrame(ctx.admission.body, ctx.pa.body)
	fields[12] = qualRecordFrame(ctx.admission.bodyHash, ctx.pa.bodyHash)
	ctx.intentBody = qualRecordFrame(fields...)
	ctx.intentHash = qualA38Hash(qualRecordFrame([]byte("DRWA/BOOTSTRAP_INTENT_PAYLOAD/v1"), ctx.intentBody))
	ctx.intentID = qualA38Hash(qualRecordFrame([]byte("DRWA/BOOTSTRAP_INTENT/v1"), ctx.network, ctx.issuer, ctx.programme, fields[3], ctx.intentHash))
}

func qualLaneTSetID(set *registrationApprovalAuthority, id []byte) {
	body := qualA38Split(set.body)
	body[1] = id
	set.body = qualRecordFrame(body...)
	set.setID = body[1]
	set.bodyHash = qualA38Hash(qualRecordFrame([]byte("DRWA/AUTHORITY_SET_VERSION_HASH/candidate1"), set.body))
}

// The REGISTER_TOKEN role map carries BOTH the admission and the independent
// identifiers, while the intent carries only the admission set. With both
// identifiers large, a bound can admit the intent and every set body yet not
// the role map: the admission certificate is then refused at the role map,
// with no output. The configured bound still gives the exact message.
func TestQualLaneTAdmissionCertificateRefusedAtItsRoleMap(t *testing.T) {
	base, ctx, _ := qualR3Fixture(t, 100)
	creation := qualA38Bytes(t, "creation")
	qualLaneTSetID(&ctx.admission, bytes.Repeat([]byte{'A'}, 900))
	qualLaneTSetID(&ctx.independent, bytes.Repeat([]byte{'C'}, 900))
	qualLaneTRebuildIntent(ctx)
	message, digest, err := base.authorityCertificatePreimage(creation, ctx, "REGISTER_TOKEN_ADMISSION", 10, 90)
	require.NoError(t, err)
	roleMap, _, err := base.roleMap(ctx)
	require.NoError(t, err)
	require.Greater(t, len(roleMap), len(ctx.intentBody))
	require.Greater(t, len(roleMap), len(ctx.independent.body))
	bounds := base.bounds
	bounds.bytes = len(roleMap) - 1
	if bounds.fieldBytes > bounds.bytes {
		bounds.fieldBytes = bounds.bytes
	}
	c, err := newRegistrationApprovalCodec(base.source, bounds)
	require.NoError(t, err)
	m, d, err := c.authorityCertificatePreimage(creation, ctx, "REGISTER_TOKEN_ADMISSION", 10, 90)
	require.Error(t, err)
	require.Nil(t, m)
	require.Nil(t, d)
	// The administration certificate binds the intent instead of the role map,
	// so the same bound still gives its exact configured message.
	admin, adminDigest, err := base.authorityCertificatePreimage(creation, ctx, "PROGRAM_ADMINISTRATION", 10, 90)
	require.NoError(t, err)
	m, d, err = c.authorityCertificatePreimage(creation, ctx, "PROGRAM_ADMINISTRATION", 10, 90)
	require.NoError(t, err)
	require.Equal(t, admin, m)
	require.Equal(t, adminDigest, d)
	require.NotEqual(t, message, admin)
	require.NotEqual(t, digest, adminDigest)
}

// The bootstrap-intent authority certificate (A126) verified under every
// constructor-valid record bound from the configured one down: it either
// verifies exactly as under the configured bound or is refused, and the store
// is never changed. Below the first refused bound every bound refuses.
func TestQualLaneTBootstrapAuthorityCertificateUnderEveryValidConfiguredBound(t *testing.T) {
	c0, owner, source, time, p, b, _, _ := qualBootstrapMechanicsFixture(t)
	_, ctx, keys := qualR3Fixture(t, 100)
	m := qualA126Message(t, ctx, 10, 90)
	b.purpose = []byte("BOOTSTRAP_INTENT")
	b.intent = ctx.intentBody
	b.role, b.authority = ctx.independent.role, ctx.independent.body
	b.message = nil
	b.notBefore, b.notAfter = 0, 0
	p.id, p.digest = ctx.intentID, ctx.intentHash
	p.expected = b
	p.expected.message = bytes.Clone(m)
	p.expected.notBefore, p.expected.notAfter = 10, 90
	p.expected.signerIndices = []uint64{0, 2, 4}
	raw := qualA38Envelope(m, keys["REGISTER_TOKEN"], 0, 2, 4)
	store := c0.source.state.accounts.(*qualNativeStore)
	run := func(c *registrationApprovalCodec) error {
		return owner.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			return nil, qualA126Verify(c, op, owner, source, time, p, b, raw)
		})
	}
	require.NoError(t, run(c0), "configured bound")
	before, err := store.RootHash()
	require.NoError(t, err)
	before = bytes.Clone(before)
	journal := store.JournalLen()
	refusedSeen, accepted := false, 0
	for limit := c0.bounds.bytes; limit > 0; limit-- {
		bounds := c0.bounds
		bounds.bytes = limit
		if bounds.fieldBytes > limit {
			bounds.fieldBytes = limit
		}
		c, e := newRegistrationApprovalCodec(c0.source, bounds)
		if e != nil {
			continue
		}
		e = run(c)
		if e == nil {
			require.False(t, refusedSeen, "bound %d verifies below a refused bound", limit)
			accepted++
		} else {
			refusedSeen = true
		}
		after, e := store.RootHash()
		require.NoError(t, e)
		require.Equal(t, before, after, "bound %d", limit)
		require.Equal(t, journal, store.JournalLen(), "bound %d", limit)
	}
	require.True(t, refusedSeen)
	require.Positive(t, accepted)
}
