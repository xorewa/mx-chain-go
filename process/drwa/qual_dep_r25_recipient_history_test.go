package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/stretchr/testify/require"
)

// The canonical fixture's ordinary headers are retrieval data only. Neither
// a header nor a proof fetched at this boundary establishes finality; check
// that the retrieval owner refuses unavailable or unbudgeted dependencies.
func TestDepR25RecipientNativeHistoryReadBounds(t *testing.T) {
	fixture := newCanonicalTestFixture(t, 1, 0)
	source := &sp222Source{headers: map[string]data.HeaderHandler{}, proofs: map[string]data.HeaderProofHandler{}}
	hold := func(h data.HeaderHandler, raw []byte) []byte {
		t.Helper()
		hash := fixture.hash(fixture.encode(t, h))
		p := &block.HeaderProof{}
		require.NoError(t, p.Unmarshal(raw))
		source.headers[string(hash)] = h
		source.proofs[string(hash)] = p
		return hash
	}
	refs := make([][]byte, 0, len(fixture.metas))
	for i, h := range fixture.metas {
		refs = append(refs, hold(h, fixture.w.MetaProofs[i]))
	}
	carrying := &block.HeaderV3{}
	require.NoError(t, carrying.Unmarshal(fixture.w.Account.Header))
	hHash := hold(carrying, fixture.w.HeaderProof)
	args := fixture.ReaderArgs()
	f := &FinalityImport{args: ArgsFinalityImport{Source: source, Marshaller: args.Marshaller, Hasher: args.Hasher}}
	const available = 1 << 20
	remaining := available
	chain, err := f.recipientMetaChain(refs, &remaining)
	require.NoError(t, err)
	require.Len(t, chain, len(refs))
	for i, h := range chain {
		require.Equal(t, refs[len(refs)-i-1], h.hash)
	}
	require.Less(t, remaining, available)
	// No substitute for a missing native dependency or a smaller evidence cap.
	remaining = 1
	none, err := f.recipientMetaChain(refs, &remaining)
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Nil(t, none)
	unavailable := fixture.hash([]byte("unavailable ordinary header"))
	remaining = available
	none, err = f.recipientMetaChain([][]byte{unavailable}, &remaining)
	require.Error(t, err)
	require.Nil(t, none)
	require.Equal(t, available, remaining)
	remaining = available
	origin := fixture.hash(fixture.w.Account.ExecutedHeader)
	got, err := f.recipientSourceCarrier(fixture.metas[0], fixture.producer, origin, &remaining)
	require.NoError(t, err)
	require.Equal(t, hHash, got.hash)
	require.Less(t, remaining, available)
	remaining = 1
	got, err = f.recipientSourceCarrier(fixture.metas[0], fixture.producer, origin, &remaining)
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Nil(t, got)
	delete(source.proofs, string(hHash))
	remaining = available
	got, err = f.recipientSourceCarrier(fixture.metas[0], fixture.producer, origin, &remaining)
	require.Error(t, err)
	require.Nil(t, got)
	require.Equal(t, available, remaining)
}
