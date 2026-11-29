package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/stretchr/testify/require"
)

// qualSP222RewritingHasher is the reader's own hasher; on its call number
// `at` it first runs `rewrite`. It stands for a collaborator called inside
// the canonical read.
type qualSP222RewritingHasher struct {
	hashing.Hasher
	calls   int
	at      int
	rewrite func()
}

func (h *qualSP222RewritingHasher) Compute(s string) []byte {
	h.calls++
	if h.calls == h.at && h.rewrite != nil {
		h.rewrite()
	}
	return h.Hasher.Compute(s)
}

// DEFECTS item 42 (pinned as a measurement in 4f9782df2c: 6 of 12 positions
// leaked). nativeOriginSCRReferences decodes the carrying header a second
// time, after the canonical read, to list the origin's references. It owns
// the witness first, as its sibling readers do, so the header it decodes is
// the one the read authenticated. Here a collaborator called inside the read
// (the reader's hasher, at each of its calls in turn) rewrites the CALLER's
// carrying header in place, same length: one byte of the hash of the first
// reference of the origin's result.
//
// For every position the call is either refused (error, no value, no
// references) or unaffected (the references the header had when the call
// began); a reference carrying the rewritten hash is never returned.
func TestQualSP222OriginReferencesAreNotAffectedByTheCallersHeaderRewrittenDuringTheRead(t *testing.T) {
	probe, expected := newQualOriginReferencesFixture(t)
	counting := &qualSP222RewritingHasher{Hasher: probe.reader.accounts.args.Hasher}
	probe.reader.accounts.args.Hasher = counting
	_, refs, err := readQualOriginReferences(probe, probe.limit-probe.budget)
	require.NoError(t, err)
	requireQualReferenceList(t, expected, refs)
	total := counting.calls
	require.Greater(t, total, 2)

	refused, unaffected, leaked := 0, 0, 0
	var leakedAt []int
	for at := 1; at <= total; at++ {
		f, expected := newQualOriginReferencesFixture(t)
		original := bytes.Clone(expected[0].GetHash())
		rewritten := bytes.Clone(original)
		rewritten[0] ^= 0xff
		require.Equal(t, 1, bytes.Count(f.w.Account.Header, original), "the reference's hash occurs once in the header's bytes")
		rewriting := &qualSP222RewritingHasher{Hasher: f.reader.accounts.args.Hasher, at: at}
		rewriting.rewrite = func() {
			i := bytes.Index(f.w.Account.Header, original)
			f.w.Account.Header[i] ^= 0xff
		}
		f.reader.accounts.args.Hasher = rewriting
		value, refs, err := readQualOriginReferences(f, f.limit-f.budget)
		switch {
		case err != nil:
			refused++
			require.Nil(t, value, "position %d", at)
			require.Nil(t, refs, "position %d", at)
		case bytes.Equal(refs[0].GetHash(), original):
			unaffected++
		default:
			require.Equal(t, rewritten, refs[0].GetHash(), "position %d", at)
			require.Equal(t, f.expected, value, "position %d: the authenticated value is returned with it", at)
			leaked++
			leakedAt = append(leakedAt, at)
		}
	}
	t.Logf("SP2-22_INPLACE of %d hasher calls of one read: %d refused, %d unaffected, %d LEAKED a rewritten reference (positions %v)",
		total, refused, unaffected, leaked, leakedAt)
	require.Equal(t, total, refused+unaffected+leaked)
	require.Zero(t, leaked, "no reference the read did not authenticate is returned (positions %v)", leakedAt)
}

// The same with the stronger collaborator (DEFECTS item 42, reopened: with
// the clone alone, 4 of 14 positions leaked): the reader's MARSHALLER, which
// is handed the reader's own cloned slices at every decode, rewrites the
// reference's hash in every buffer it has decoded from so far, at each of its
// decode calls of one read in turn. The references are now those of the
// header object the read decoded and authenticated - nothing is decoded a
// second time - and no position returns a rewritten reference.
func TestQualSP222OriginReferencesWithTheMarshallerRewritingTheReadersOwnCopy(t *testing.T) {
	probe, expected := newQualOriginReferencesFixture(t)
	counting := &qualSP222RewritingMarshaller{Marshalizer: probe.reader.accounts.args.Marshaller, armed: true}
	probe.reader.accounts.args.Marshaller = counting
	_, refs, err := readQualOriginReferences(probe, probe.limit-probe.budget)
	require.NoError(t, err)
	requireQualReferenceList(t, expected, refs)
	total := counting.calls
	require.Greater(t, total, 2)

	refused, unaffected, leaked := 0, 0, 0
	var leakedAt []int
	for at := 1; at <= total; at++ {
		f, expected := newQualOriginReferencesFixture(t)
		original := bytes.Clone(expected[0].GetHash())
		rewritten := bytes.Clone(original)
		rewritten[0] ^= 0xff
		f.reader.accounts.args.Marshaller = &qualSP222RewritingMarshaller{Marshalizer: f.reader.accounts.args.Marshaller,
			armed: true, at: at, from: original, to: rewritten}
		value, refs, err := readQualOriginReferences(f, f.limit-f.budget)
		switch {
		case err != nil:
			refused++
			require.Nil(t, value, "position %d", at)
			require.Nil(t, refs, "position %d", at)
		case bytes.Equal(refs[0].GetHash(), original):
			unaffected++
		default:
			leaked++
			leakedAt = append(leakedAt, at)
		}
	}
	t.Logf("SP2-22_INPLACE_MARSHALLER of %d decode calls of one read: %d refused, %d unaffected, %d LEAKED a rewritten reference (positions %v)",
		total, refused, unaffected, leaked, leakedAt)
	require.Equal(t, total, refused+unaffected+leaked)
	require.Zero(t, leaked, "no reference the read did not authenticate is returned (positions %v)", leakedAt)
}
