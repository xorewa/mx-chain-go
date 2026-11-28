package drwa

import (
	"bytes"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Refusals of the independent authority's bootstrap certificate, in the world
// of TestQualA126BootstrapAuthorityCertificate: a signed message that is not
// the twelve-field message or whose window fields are not eight bytes, signed
// by the right roster, and a binding of another purpose. The provider is not
// asked for any of them.
func TestQualClosingAuthorityCertificateRefusesMalformedMessages(t *testing.T) {
	c, owner, source, time, p, b, _, _ := qualBootstrapMechanicsFixture(t)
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
	roster := keys["REGISTER_TOKEN"]
	verify := func(binding bootstrapProofBinding, raw []byte) error {
		return owner.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			return nil, qualA126Verify(c, op, owner, source, time, p, binding, raw)
		})
	}
	exact := qualA38Envelope(m, roster, 0, 2, 4)
	require.NoError(t, verify(b, exact))
	calls := p.calls
	store := c.source.state.accounts
	root, err := store.RootHash()
	require.NoError(t, err)

	message := func(change func(fields [][]byte) [][]byte) []byte {
		return qualA38Envelope(qualRecordFrame(change(qualA38Split(bytes.Clone(m)))...), roster, 0, 2, 4)
	}
	for label, raw := range map[string][]byte{
		"a message of eleven fields":   message(func(f [][]byte) [][]byte { return f[:11] }),
		"a message of thirteen fields": message(func(f [][]byte) [][]byte { return append(f, []byte{1}) }),
		"a seven-byte not-before":      message(func(f [][]byte) [][]byte { f[10] = f[10][:7]; return f }),
		"a nine-byte not-after":        message(func(f [][]byte) [][]byte { f[11] = append(f[11], 0); return f }),
		"a message that is no frame":   qualA38Envelope([]byte{0xff, 0xff, 0xff}, roster, 0, 2, 4),
	} {
		require.Error(t, verify(b, raw), label)
	}
	other := b
	other.purpose = []byte("REGISTER_TOKEN")
	require.ErrorIs(t, verify(other, exact), errInvalidRegistrationRecord, "a binding of another purpose")

	require.Equal(t, calls, p.calls, "the provider was not asked")
	after, err := store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.NoError(t, verify(b, exact))
}
