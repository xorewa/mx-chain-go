package drwa

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

// Lane T coverage (Contract §6), taken with Lane E's agreement:
// registrationApprovalCodec.bindBootstrapAuthorityMessage
// (bootstrapProofMechanics.go L487–537) on 11a2f259ab.
//
// Expected behaviour, fixed first from the function and the A126 contract
// (TestQualA126BootstrapAuthorityCertificate):
//   - the PA of the intent is selected only for the bound programme owner
//     (selectIntentPA, authoritySetVersion.go L113–116); another owner has no PA
//     and the message is not bound;
//   - the certifying authority must be disjoint from that PA (no shared set id,
//     role or member key, bootstrapAuthoritiesDisjoint L539–553); the PA itself
//     is not a disjoint authority;
//   - a purpose that cannot be framed within the record bound is refused, both
//     where the authority row itself does not fit and where the row fits but
//     its role-map projection does not.
// Each refusal is errInvalidRegistrationRecord and leaves the binding's message
// and window unset. The admitted control binds exactly the A126 literal.

type lanetCovBootstrapInputs struct {
	codec     *registrationApprovalCodec
	bodies    *authorityBodyCodec
	authority *authorityBody
	pa        *authorityBody
	intent    bootstrapIntentBody
	id        []byte
	digest    []byte
	message   []byte
	binding   bootstrapProofBinding
}

func lanetCovBootstrapFixture(t *testing.T) *lanetCovBootstrapInputs {
	t.Helper()
	base, ctx, _ := qualR3Fixture(t, 100)
	intent, err := base.codec.decodeBody(ctx.intentBody)
	require.NoError(t, err)
	_, digest, id, err := base.codec.identity(intent)
	require.NoError(t, err)
	bodies, err := newAuthorityBodyCodec(base.codec, authorityBodyBounds{base.bounds.bytes, base.bounds.fieldBytes, base.bounds.roleBytes, base.bounds.maxMembers})
	require.NoError(t, err)
	authority, err := bodies.decode(ctx.independent.body)
	require.NoError(t, err)
	pa, err := bodies.decode(ctx.pa.body)
	require.NoError(t, err)
	return &lanetCovBootstrapInputs{
		codec: base, bodies: bodies, authority: authority, pa: pa, intent: intent, id: id, digest: digest,
		message: qualA126Message(t, ctx, 10, 90),
		binding: bootstrapProofBinding{purpose: []byte("BOOTSTRAP_INTENT"), role: ctx.independent.role, owner: bytes.Clone(ctx.scopeOwner),
			intent: ctx.intentBody, authority: ctx.independent.body},
	}
}

func (f *lanetCovBootstrapInputs) bind(authority *authorityBody) error {
	return f.codec.bindBootstrapAuthorityMessage(&f.binding, f.message, f.bodies, authority, f.intent, f.id, f.digest)
}

func TestQualLanetCovBindBootstrapAuthorityMessage(t *testing.T) {
	t.Run("control: the A126 message is bound with its window", func(t *testing.T) {
		f := lanetCovBootstrapFixture(t)
		require.NoError(t, f.bind(f.authority))
		require.Equal(t, f.message, f.binding.message)
		require.Equal(t, uint64(10), f.binding.notBefore)
		require.Equal(t, uint64(90), f.binding.notAfter)
	})
	refused := func(t *testing.T, f *lanetCovBootstrapInputs, authority *authorityBody) {
		t.Helper()
		require.ErrorIs(t, f.bind(authority), errInvalidRegistrationRecord)
		require.Nil(t, f.binding.message)
		require.Zero(t, f.binding.notBefore)
		require.Zero(t, f.binding.notAfter)
	}
	t.Run("an owner for whom the intent proposes no PA", func(t *testing.T) {
		f := lanetCovBootstrapFixture(t)
		f.binding.owner = bytes.Repeat([]byte{0x5a}, len(f.binding.owner))
		refused(t, f, f.authority)
	})
	t.Run("the PA itself as the certifying authority", func(t *testing.T) {
		f := lanetCovBootstrapFixture(t)
		refused(t, f, f.pa)
	})
	t.Run("a purpose beyond the record bound", func(t *testing.T) {
		f := lanetCovBootstrapFixture(t)
		f.binding.purpose = bytes.Repeat([]byte{'P'}, f.codec.bounds.bytes+1)
		refused(t, f, f.authority)
	})
	t.Run("a purpose whose row fits but whose role-map projection does not", func(t *testing.T) {
		f := lanetCovBootstrapFixture(t)
		// The longest purpose for which the authority row still frames within
		// the record bound; the projection frames that row with the tag,
		// domain, owner and programme, and so cannot fit.
		longest := -1
		for n := f.codec.bounds.bytes; n > 0; n-- {
			if _, err := f.codec.codec.frame(bytes.Repeat([]byte{'P'}, n), f.authority.role, f.authority.id, f.authority.version, f.authority.hash); err == nil {
				longest = n
				break
			}
		}
		require.Positive(t, longest, "fixture: some purpose frames the row")
		f.binding.purpose = bytes.Repeat([]byte{'P'}, longest)
		_, err := f.codec.bootstrapFrameHash([]byte(bootstrapAuthorityRoleMapTag), f.intent.networkDomain, f.binding.owner, f.intent.programID,
			lanetCovMustFrame(t, f.codec, f.binding.purpose, f.authority))
		require.Error(t, err, "fixture: the projection of that row does not fit")
		refused(t, f, f.authority)
	})
}

func lanetCovMustFrame(t *testing.T, c *registrationApprovalCodec, purpose []byte, a *authorityBody) []byte {
	t.Helper()
	row, err := c.codec.frame(purpose, a.role, a.id, a.version, a.hash)
	require.NoError(t, err)
	return row
}

// lanetCovCommitmentHasher keeps the codec's hasher except for the intent
// commitment's preimage (the frame of the admission decision and the set
// hashes), for which it breaks its own size contract.
type lanetCovCommitmentHasher struct {
	inner interface {
		Compute(string) []byte
		Size() int
		IsInterfaceNil() bool
	}
	decision []byte
}

func (h lanetCovCommitmentHasher) Compute(s string) []byte {
	if len(h.decision) != 0 && bytes.Contains([]byte(s), h.decision) {
		return []byte{1}
	}
	return h.inner.Compute(s)
}
func (h lanetCovCommitmentHasher) Size() int            { return h.inner.Size() }
func (h lanetCovCommitmentHasher) IsInterfaceNil() bool { return false }

// Lane T coverage (Contract §6), round 2, item 7: the intent-commitment refusal
// of bindBootstrapAuthorityMessage (L511–514) is reached ONLY through a hasher
// that breaks its own size contract (see the coverage record for the proof that
// the list and frame inside bootstrapIntentCommitment cannot fail after
// selectIntentPA has succeeded). With such a hasher the binding is refused with
// errInvalidRegistrationRecord and nothing is bound.
func TestQualLanetCovBootstrapCommitmentRefusesADigestOfTheWrongSize(t *testing.T) {
	f := lanetCovBootstrapFixture(t)
	require.NotEmpty(t, f.intent.issuerProgramAdmissionDecision, "fixture: the intent carries an admission decision")
	codec := *f.codec.codec
	codec.hasher = lanetCovCommitmentHasher{inner: f.codec.codec.hasher, decision: f.intent.issuerProgramAdmissionDecision}
	faulty := *f.codec
	faulty.codec = &codec
	f.codec = &faulty
	require.ErrorIs(t, f.bind(f.authority), errInvalidRegistrationRecord)
	require.Nil(t, f.binding.message)
	require.Zero(t, f.binding.notBefore)
	require.Zero(t, f.binding.notAfter)
}
