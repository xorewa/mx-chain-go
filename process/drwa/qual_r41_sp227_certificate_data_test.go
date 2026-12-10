package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// Detached certificate record construction: formatting only, with inert
// text labels and no signature, installed key, authority reader or effect.
func TestQualR41SP227CertificateDataConstruction(t *testing.T) {
	codec := &registrationRecords{marshaller: &marshal.GogoProtoMarshalizer{}, hasher: blake2b.NewBlake2b(), maxBytes: 4096}
	r := scopedAuthorityRequest{use: scopedCEBChange, phase: scopedAuthorize,
		domain: []byte("document network"), scope: []byte("document scope"), subject: []byte("document subject"),
		action: []byte("document action"), owner: []byte("document owner"), digest: []byte("document commitment")}
	p := scopedAuthorityProof{requirement: scopedAuthorityRequirement{role: scopedPA, kind: "approval", source: scopedCurrent},
		notBefore: 10, until: 20}
	set := scopedAuthoritySet{id: []byte("document set"), hash: []byte("document set hash")}
	raw, err := scopedAuthorityCertificate(codec, r, p, set)
	require.NoError(t, err)
	require.NotEmpty(t, raw)

	// Missing formatter, insufficient configured record width, and an
	// incomplete document are data construction errors; no proof is made.
	for _, c := range []*registrationRecords{nil, {marshaller: codec.marshaller, hasher: codec.hasher, maxBytes: 8}} {
		record, err := scopedAuthorityCertificate(c, r, p, set)
		require.ErrorIs(t, err, errInvalidAuthoritySignatures)
		require.Nil(t, record)
	}
	incomplete := r.clone()
	incomplete.domain = nil
	record, err := scopedAuthorityCertificate(codec, incomplete, p, set)
	require.ErrorIs(t, err, errInvalidAuthoritySignatures)
	require.Nil(t, record)
}
