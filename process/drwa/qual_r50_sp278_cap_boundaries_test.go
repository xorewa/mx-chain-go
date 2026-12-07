package drwa

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

// These are ordinary cap-accounting boundary comparisons using genuine
// positive test-scoped origin evidence. No proof is modified, no live
// source is admitted and no native requalification operation is executed.
func TestQualR50SP278CanonicalCapAccountingBoundaries(t *testing.T) {
	for _, row := range []struct {
		name         string
		issued, live int64
	}{
		{"explicit zero cumulative", 0, 0},
		{"wide cumulative", 9007199254740993, 17},
	} {
		t.Run(row.name, func(t *testing.T) {
			origin := qualSP278OriginNew(t, 1)
			binding := qualSP278Binding(1)
			origin.supply(t, string(binding.Token), 1, row.issued, row.live)
			require.NoError(t, origin.writer.Attest(binding))
			root, err := origin.f.s.RootHash()
			require.NoError(t, err)
			journal := origin.f.s.JournalLen()
			// The same completed attestation has no extra write.
			require.NoError(t, origin.writer.Attest(binding))
			again, err := origin.f.s.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, again)
			require.Equal(t, journal, origin.f.s.JournalLen())
			origin.settle(t, 11)
			meta := qualSP278MetaNew(t)
			meta.enter(origin)
			root, err = meta.store.RootHash()
			require.NoError(t, err)
			journal = meta.store.JournalLen()
			evidence := origin.evidence(t, binding)
			got, err := meta.verifier.ValidateCap(binding, big.NewInt(row.issued), evidence)
			require.NoError(t, err)
			require.Equal(t, big.NewInt(row.issued), got)
			// A proposed numerical cap below gross issuance is inconsistent
			// even if it covers the smaller live stock.
			if row.issued > 0 {
				got, err = meta.verifier.ValidateCap(binding, big.NewInt(row.issued-1), evidence)
				require.ErrorIs(t, err, errSupplyEvidence)
				require.Nil(t, got)
			}
			got, err = meta.verifier.ValidateCap(binding, big.NewInt(-1), evidence)
			require.ErrorIs(t, err, errSupplyEvidence)
			require.Nil(t, got)
			// A missing observation is not a quantity, including when cap
			// is explicitly absent. This exercises ordinary missing input.
			got, err = meta.verifier.ValidateCap(binding, nil, nil)
			require.ErrorIs(t, err, errSupplyEvidence)
			require.Nil(t, got)
			after, err := meta.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after)
			require.Equal(t, journal, meta.store.JournalLen())
		})
	}
}
