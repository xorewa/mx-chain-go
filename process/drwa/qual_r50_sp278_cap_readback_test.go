package drwa

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

// Test-only producer/reader of one settled synthetic origin. The cap
// comparison is read-only and does not perform requalification, select a
// programme cap or admit any real source.
func TestQualR50SP278CanonicalCapReadback(t *testing.T) {
	origin := qualSP278OriginNew(t, 1)
	binding := qualSP278Binding(1)
	origin.supply(t, string(binding.Token), 1, 42, 17)
	require.NoError(t, origin.writer.Attest(binding))
	origin.settle(t, 11)
	meta := qualSP278MetaNew(t)
	meta.enter(origin)
	root, err := meta.store.RootHash()
	require.NoError(t, err)
	journal := meta.store.JournalLen()
	evidence := origin.evidence(t, binding)
	for _, cap := range []*big.Int{nil, big.NewInt(42), big.NewInt(100)} {
		got, err := meta.verifier.ValidateCap(binding, cap, evidence)
		require.NoError(t, err)
		require.Equal(t, big.NewInt(42), got)
	}
	after, err := meta.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, meta.store.JournalLen())
}
