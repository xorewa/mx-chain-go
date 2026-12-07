package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/stretchr/testify/require"
)

// A report author may not have supplied the complete parameter section yet.
// The independently read public editorial index must be unavailable, rather
// than silently displaying an incomplete public description.
func TestOrdinaryM8PublicReportIndexAwaitingEntry(t *testing.T) {
	frame := func(fields ...[]byte) []byte {
		t.Helper()
		raw, err := batch.New(fields...).Marshal()
		require.NoError(t, err)
		return raw
	}
	makeCatalogue := func(row []byte) []byte {
		return frame([]byte("DRWA/M8_NORMATIVE_CATALOGUE/v1"), []byte("DISPLAY"), m8PublicU64(1), nil, nil, frame(row))
	}
	bounds := M8StaticPublicBounds{
		RegistryBytes: 4096, CatalogueBytes: 4096, Schemas: 1, FieldsPerSchema: 1, EnumMembers: 1,
		CommitmentProfiles: 1, ReferenceProfiles: 1, CompatibilityEdges: 1, Constructions: 1, Codecs: 1,
		CatalogueRules: 1, SymbolsPerEntry: 1, IDBytes: 64, DescriptorBytes: 256, SymbolBytes: 64,
	}
	header := [][]byte{[]byte("EDITION"), {9}, []byte("EDITORIAL"), frame([]byte("fixture.author"))}
	unfinished := makeCatalogue(frame(header...))
	got, err := m8PublicRuleIdentities(unfinished, bounds)
	require.Error(t, err)
	require.Nil(t, got)
	complete := makeCatalogue(frame(append(header, nil)...))
	got, err = m8PublicRuleIdentities(complete, bounds)
	require.NoError(t, err)
	require.Equal(t, map[string]uint8{"EDITION": 9}, got)
}
