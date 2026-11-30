package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The three-proof bootstrap request names the independent authority's body.
// The owner reads the current REGISTER_TOKEN head itself and accepts the
// request only when the named body is exactly that head's body. The world is
// that of TestQualDRWAStep1CombinedProofBundle ("exact"), unchanged; here the
// stored head stays valid and the request names another body.
func TestQualClosingIndependentAuthorityMustBeTheCurrentHead(t *testing.T) {
	f := qualScopedNew(t)
	reuse, ctx, keys := qualR3Fixture(t, 200)
	codec, err := newRegistrationApprovalCodec(f.records.codec, reuse.bounds)
	require.NoError(t, err)
	time, err := f.clock.Begin(&block.MetaBlockV3{Epoch: 10, TimestampMs: 50})
	require.NoError(t, err)

	outer := qualScopedHash("VERSION", f.scope, nil, ctx.admission.body)
	f.d.authority = outer
	decision := f.body()
	fields := qualA38Split(ctx.intentBody)
	fields[0], fields[1], fields[10] = f.records.domain, f.d.issuer, decision
	ctx.network, ctx.issuer = fields[0], fields[1]
	ctx.intentBody = qualRecordFrame(fields...)
	ctx.intentHash = qualA38Hash(qualRecordFrame([]byte("DRWA/BOOTSTRAP_INTENT_PAYLOAD/v1"), ctx.intentBody))
	ctx.intentID = qualA38Hash(qualRecordFrame([]byte("DRWA/BOOTSTRAP_INTENT/v1"), ctx.network, ctx.issuer, ctx.programme, fields[3], ctx.intentHash))
	headKey := f.records.key("current", qualScopedHash("SCOPE", f.scope, []byte("REGISTER_TOKEN_ADMISSION")))
	qualRecordPut(t, f.store, headKey, qualRecordFrame(f.scope, outer))
	qualRecordPut(t, f.store, f.records.key("version", outer), qualRecordFrame(f.scope, nil, ctx.admission.body))
	qualRecordPut(t, f.store, f.records.key("decision", f.id()), decision)
	// Fixture completion (owner decisions 105, 115): the issuer's standing record, which the product's admission writes with its first decision in the scope.
	qualRecordPut(t, f.store, f.records.key("standing", qualScopedHash("STANDING", f.scope, f.d.issuer)), make([]byte, 8))
	qualStep1PutPurposeHead(t, f, "REGISTER_TOKEN", nil, ctx.independent.body)
	in := bootstrapAdmissionProofInput{owner: f.d.owner,
		admissionRole: ctx.admission.role, independentAuthority: ctx.independent.body}
	role, lineage := ctx.independent.role, []byte("synthetic admitted appointment lineage")
	a, pa := qualA126Bytes(t, qualStep1AdmissionM), qualA126Bytes(t, qualStep1PAM)
	ia := qualA126Message(t, ctx, 10, 90)
	expect := func(purpose string, set registrationApprovalAuthority, line, message []byte) qualBootstrapProofProvider {
		return qualBootstrapProofProvider{current: true, id: ctx.intentID, digest: ctx.intentHash, expected: bootstrapProofBinding{
			purpose: []byte(purpose), role: set.role, owner: f.d.owner, intent: ctx.intentBody, authority: set.body,
			lineage: line, message: message, notBefore: 10, notAfter: 90, signerIndices: []uint64{0, 2, 4},
		}}
	}
	p := &qualStep1BundleProvider{
		qualStep1R2Provider: &qualStep1R2Provider{
			admission: expect("BOOTSTRAP_INTENT_ADMISSION", ctx.admission, outer, a),
			pa:        expect("BOOTSTRAP_INTENT_PA_POSSESSION", ctx.pa, nil, pa),
		},
		independent: expect("BOOTSTRAP_INTENT", ctx.independent, lineage, ia),
	}
	args := [][]byte{ctx.intentBody, qualRecordFrame(
		qualA38Envelope(a, keys["REGISTER_TOKEN_ADMISSION"], 0, 2, 4),
		qualA38Envelope(pa, keys["PROGRAM_ADMINISTRATION"], 0, 2, 4),
		qualA38Envelope(ia, keys["REGISTER_TOKEN"], 0, 2, 4))}
	run := func(in bootstrapAdmissionProofInput) error {
		return f.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			return nil, qualStep1Bundle(codec, op, f.records, time, p, in, role, lineage, args)
		})
	}
	require.NoError(t, run(in), "the request naming the current head's body verifies")
	require.Equal(t, 1, p.independent.calls)

	// A successor body of the same authority that no head points to.
	next := qualA38Split(ctx.independent.body)
	next[2], next[7], next[8] = qualA38U64(1), ctx.independent.version, ctx.independent.bodyHash
	for label, body := range map[string][]byte{
		"the Program Administration body":       ctx.pa.body,
		"the admission authority's body":        ctx.admission.body,
		"a successor body that is not the head": qualRecordFrame(next...),
		"the head's body and one more byte":     append(bytes.Clone(ctx.independent.body), 0),
		"the head's body without its last byte": ctx.independent.body[:len(ctx.independent.body)-1],
	} {
		other := in
		other.independentAuthority = body
		before, err := f.store.RootHash()
		require.NoError(t, err)
		journal := f.store.JournalLen()
		require.ErrorIs(t, run(other), errScopedAdmission, label)
		after, err := f.store.RootHash()
		require.NoError(t, err)
		require.Equal(t, before, after, label)
		require.Equal(t, journal, f.store.JournalLen(), label)
		require.Equal(t, 1, p.independent.calls, label+": the independent proof is not consulted")
	}
	require.NoError(t, run(in), "the exact request still verifies")

	// The same three-proof request under every record bound from the
	// configured one down to zero (every thirteenth, and every bound around
	// the first refusal): it verifies or is refused, the store is never
	// changed, and below the first refused bound every tried bound refuses.
	configured := f.records.codec.maxBytes
	t.Cleanup(func() { f.records.codec.maxBytes = configured })
	root, err := f.store.RootHash()
	require.NoError(t, err)
	journal := f.store.JournalLen()
	verifies := func(bound int) bool {
		f.records.codec.maxBytes = bound
		verified := run(in) == nil
		after, rootErr := f.store.RootHash()
		require.NoError(t, rootErr)
		require.Equal(t, root, after, "bound %d", bound)
		require.Equal(t, journal, f.store.JournalLen(), "bound %d", bound)
		return verified
	}
	firstRefused := -1
	for bound := configured; bound >= 0; bound -= 13 {
		if verifies(bound) {
			require.Equal(t, -1, firstRefused, "bound %d verifies below the refused bound %d", bound, firstRefused)
		} else if firstRefused < 0 {
			firstRefused = bound
		}
	}
	require.Positive(t, firstRefused)
	smallest := firstRefused + 13
	for bound := firstRefused + 12; bound >= firstRefused-13 && bound >= 0; bound-- {
		if verifies(bound) {
			require.Equal(t, smallest, bound+1, "bound %d verifies below a refused bound", bound)
			smallest = bound
		}
	}
	t.Logf("three-proof request: smallest verifying bound %d of %d", smallest, configured)
	f.records.codec.maxBytes = configured
	require.NoError(t, run(in))
}
