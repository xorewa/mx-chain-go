package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The display reader must return no declaration until its public source is
// supplied. This is detached editorial metadata, not an operational rule.
func TestR41OrdinaryCatalogueSourceUnavailable(t *testing.T) {
	bounds := M8PublicCatalogueConstructionBounds{
		M8PublicRegistryBounds: M8PublicRegistryBounds{
			M8StaticPublicBounds: M8StaticPublicBounds{
				RegistryBytes: 4096, CatalogueBytes: 4096, Schemas: 1,
				FieldsPerSchema: 1, EnumMembers: 1, CommitmentProfiles: 1,
				ReferenceProfiles: 1, CompatibilityEdges: 1, Constructions: 1,
				Codecs: 1, CatalogueRules: 1, SymbolsPerEntry: 1, IDBytes: 64,
				DescriptorBytes: 512, SymbolBytes: 64,
			},
			DescriptorDepth: 1, DescriptorGraphNodes: 1,
		},
		ParametersPerRule: 1, ParameterValueBytes: 16,
	}
	got, err := ReadM8PublicCatalogueDeclarations(nil, nil, bounds)
	require.Error(t, err)
	require.Empty(t, got)
}
