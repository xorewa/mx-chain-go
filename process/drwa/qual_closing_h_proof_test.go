package drwa

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

// Refusals of the bootstrap admission and Program Administration possession
// proofs for an intent that is not exactly the bound one: every field of the
// intent removed or malformed in turn, another owner, role or independent
// authority, and envelopes whose signed message is malformed or outside the
// validity window. Each refusal leaves the store as it was; the exact request
// verifies before and after all of them.
func TestQualClosingBootstrapProofsRefuseEveryMalformedIntent(t *testing.T) {
	w := newClosingProofWorld(t)
	require.NoError(t, w.verify(w.in, w.admission, w.pa))
	store := w.f.store
	refused := func(label string, in bootstrapAdmissionProofInput, admission, pa []byte) {
		t.Helper()
		root, err := store.RootHash()
		require.NoError(t, err)
		journal := store.JournalLen()
		require.Error(t, w.verify(in, admission, pa), label)
		after, err := store.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, after, label)
		require.Equal(t, journal, store.JournalLen(), label)
	}
	intent := func(change func(fields [][]byte) [][]byte) bootstrapAdmissionProofInput {
		in := w.in
		in.intent = qualRecordFrame(change(qualA38Split(bytes.Clone(w.in.intent)))...)
		return in
	}
	fieldCount := len(qualA38Split(w.in.intent))
	require.Equal(t, 16, fieldCount)

	refused("an intent of fifteen fields", intent(func(f [][]byte) [][]byte { return f[:15] }), w.admission, w.pa)
	refused("an intent of seventeen fields", intent(func(f [][]byte) [][]byte { return append(f, []byte{1}) }), w.admission, w.pa)
	for i := 0; i < fieldCount; i++ {
		refused(fmt.Sprintf("intent field %d empty", i), intent(func(f [][]byte) [][]byte { f[i] = nil; return f }), w.admission, w.pa)
		refused(fmt.Sprintf("intent field %d one byte longer", i), intent(func(f [][]byte) [][]byte { f[i] = append(f[i], 0); return f }), w.admission, w.pa)
		refused(fmt.Sprintf("intent field %d not a frame", i), intent(func(f [][]byte) [][]byte { f[i] = []byte{0xff, 0xff, 0xff}; return f }), w.admission, w.pa)
	}

	other := w.in
	other.owner = bytes.Repeat([]byte{9}, len(w.in.owner))
	refused("another owner", other, w.admission, w.pa)
	other = w.in
	other.admissionRole = []byte("ANOTHER_ROLE")
	refused("another admission role", other, w.admission, w.pa)
	other = w.in
	other.admissionRole = nil
	refused("no admission role", other, w.admission, w.pa)
	other = w.in
	other.independentAuthority = []byte{0xff, 0xff}
	refused("an independent authority that is no body", other, w.admission, w.pa)
	other = w.in
	other.independentAuthority = nil
	refused("no independent authority", other, w.admission, w.pa)

	// Envelopes whose signed message is not the twelve-field message, or whose
	// window fields are not eight bytes, or whose window excludes the header's
	// time, each signed by the right roster.
	message := func(raw []byte, change func(fields [][]byte) [][]byte) []byte {
		return qualRecordFrame(change(qualA38Split(bytes.Clone(raw)))...)
	}
	for label, change := range map[string]func(f [][]byte) [][]byte{
		"eleven fields":           func(f [][]byte) [][]byte { return f[:11] },
		"thirteen fields":         func(f [][]byte) [][]byte { return append(f, []byte{1}) },
		"a seven-byte not-before": func(f [][]byte) [][]byte { f[10] = f[10][:7]; return f },
		"a seven-byte not-after":  func(f [][]byte) [][]byte { f[11] = f[11][:7]; return f },
		"not yet valid":           func(f [][]byte) [][]byte { f[10] = qualA38U64(60); return f },
		"no longer valid":         func(f [][]byte) [][]byte { f[11] = qualA38U64(40); return f },
		"an empty window":         func(f [][]byte) [][]byte { f[10], f[11] = qualA38U64(50), qualA38U64(49); return f },
		"valid beyond the intent": func(f [][]byte) [][]byte { f[11] = qualA38U64(1 << 40); return f },
	} {
		refused("admission message: "+label, w.in, qualA38Envelope(message(w.messageA, change), w.keysA, 0, 2, 4), w.pa)
		refused("possession message: "+label, w.in, w.admission, qualA38Envelope(message(w.messagePA, change), w.keysPA, 0, 2, 4))
	}
	refused("an admission envelope of two fields", w.in, qualRecordFrame(qualA38Split(w.admission)[:2]...), w.pa)
	refused("a possession envelope of two fields", w.in, w.admission, qualRecordFrame(qualA38Split(w.pa)[:2]...))
	refused("no admission envelope", w.in, nil, w.pa)
	refused("no possession envelope", w.in, w.admission, nil)

	require.NoError(t, w.verify(w.in, w.admission, w.pa), "the exact request still verifies")
}
