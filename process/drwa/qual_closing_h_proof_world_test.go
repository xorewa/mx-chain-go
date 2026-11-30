package drwa

import (
	stded "crypto/ed25519"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// closingProofWorld is the world of TestQualDRWAStep1R2PrivateProofs before
// its scenarios: a scoped admission store with the current admission head and
// decision, an intent bound to them, and the two signed envelopes that verify
// (admission and Program Administration possession). The construction is that
// test's, unchanged apart from being a function.
type closingProofWorld struct {
	f             *qualScopedFixture
	c             *registrationApprovalCodec
	in            bootstrapAdmissionProofInput
	admission, pa []byte
	messageA      []byte
	messagePA     []byte
	keysA, keysPA []stded.PrivateKey
	provider      bootstrapProofProvider
	steps         *qualStep1R2Provider
}

func newClosingProofWorld(t *testing.T) *closingProofWorld {
	t.Helper()
	f := qualScopedNew(t)
	reuse, ctx, keys := qualR3Fixture(t, 200)
	c, err := newRegistrationApprovalCodec(f.records.codec, reuse.bounds)
	require.NoError(t, err)
	f.context, err = f.clock.Begin(&block.MetaBlockV3{Epoch: 10, TimestampMs: 50})
	require.NoError(t, err)

	outer := qualScopedHash("VERSION", f.scope, nil, ctx.admission.body)
	require.Equal(t, qualA126Bytes(t, "f849cdbde511347acbb3a4e3024af66acec86a99eae1c20129a7ba88e57e39d4"), outer)
	f.d.authority = outer
	decision := f.body()
	fields := qualA38Split(ctx.intentBody)
	fields[0], fields[1], fields[10] = f.records.domain, f.d.issuer, decision
	intent := qualRecordFrame(fields...)
	digest := qualA38Hash(qualRecordFrame([]byte("DRWA/BOOTSTRAP_INTENT_PAYLOAD/v1"), intent))
	id := qualA38Hash(qualRecordFrame([]byte("DRWA/BOOTSTRAP_INTENT/v1"), fields[0], fields[1], fields[2], fields[3], digest))
	require.Equal(t, qualA126Bytes(t, "5b2655096425aecd8267a4b35fb673d12241bba75227e0b800355aacc7c5771f"), digest)
	require.Equal(t, qualA126Bytes(t, "66e07fde0162d66628211c34f008458a34d82f998733c19ee1029b1ba2506b75"), id)
	headKey := f.records.key("current", qualScopedHash("SCOPE", f.scope, []byte("REGISTER_TOKEN_ADMISSION")))
	qualRecordPut(t, f.store, headKey, qualRecordFrame(f.scope, outer))
	qualRecordPut(t, f.store, f.records.key("version", outer), qualRecordFrame(f.scope, nil, ctx.admission.body))
	qualRecordPut(t, f.store, f.records.key("decision", f.id()), decision)
	// Fixture completion (owner decisions 105, 115): the issuer's standing record, which the product's admission writes with its first decision in the scope.
	qualRecordPut(t, f.store, f.records.key("standing", qualScopedHash("STANDING", f.scope, f.d.issuer)), make([]byte, 8))

	in := bootstrapAdmissionProofInput{owner: f.d.owner, intent: intent,
		admissionRole: ctx.admission.role, independentAuthority: ctx.independent.body}
	a, pa := qualA126Bytes(t, qualStep1AdmissionM), qualA126Bytes(t, qualStep1PAM)
	require.Equal(t, qualA126Bytes(t, qualStep1AdmissionH), qualA38Hash(a))
	require.Equal(t, qualA126Bytes(t, qualStep1PAH), qualA38Hash(pa))
	expected := func(purpose string, authority registrationApprovalAuthority, line, m []byte) qualBootstrapProofProvider {
		return qualBootstrapProofProvider{current: true, id: id, digest: digest, expected: bootstrapProofBinding{
			purpose: []byte(purpose), role: authority.role, owner: f.d.owner, intent: intent,
			authority: authority.body, lineage: line, message: m, notBefore: 10, notAfter: 90, signerIndices: []uint64{0, 2, 4},
		}}
	}
	p := &qualStep1R2Provider{
		admission: expected("BOOTSTRAP_INTENT_ADMISSION", ctx.admission, outer, a),
		pa:        expected("BOOTSTRAP_INTENT_PA_POSSESSION", ctx.pa, nil, pa),
	}
	var provider bootstrapProofProvider = p
	aKeys, paKeys := keys["REGISTER_TOKEN_ADMISSION"], keys["PROGRAM_ADMINISTRATION"]
	goodA, goodPA := qualA38Envelope(a, aKeys, 0, 2, 4), qualA38Envelope(pa, paKeys, 0, 2, 4)
	admissionProof, paProof := goodA, goodPA
	return &closingProofWorld{f: f, c: c, in: in, admission: admissionProof, pa: paProof, messageA: a, messagePA: pa,
		keysA: aKeys, keysPA: paKeys, provider: provider, steps: p}
}

func (w *closingProofWorld) verify(in bootstrapAdmissionProofInput, admission, pa []byte) error {
	return w.f.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		return nil, qualStep1R2Verify(w.c, op, w.f.records, w.f.context, w.provider, in, admission, pa)
	})
}

var _ = block.MetaBlockV3{}
