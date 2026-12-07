package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/stretchr/testify/require"
)

// This is a detached public projection of a shared document. The other
// member is only a test-scoped opaque placeholder: no policy, authority,
// operation, native contract or actual release member is represented.
func TestQualM8OrdinarySharedCataloguePublicBoundary(t *testing.T) {
	data := ordinaryM8PublicStaticReportFixture(t)
	bounds := M8PublicCatalogueConstructionBounds{
		M8PublicRegistryBounds: M8PublicRegistryBounds{
			M8StaticPublicBounds: M8StaticPublicBounds{
				RegistryBytes: 4096, CatalogueBytes: 4096, Schemas: 1,
				FieldsPerSchema: 1, EnumMembers: 1, CommitmentProfiles: 1,
				ReferenceProfiles: 1, CompatibilityEdges: 1, Constructions: 1,
				Codecs: 1, CatalogueRules: 1, SymbolsPerEntry: 1, IDBytes: 64,
				DescriptorBytes: 256, SymbolBytes: 64,
			}, DescriptorDepth: 1, DescriptorGraphNodes: 1,
		}, ParametersPerRule: 1, ParameterValueBytes: 8,
	}
	members, err := BuildM8PublicMembers(M8PublicMemberDeclaration{Data: data}, bounds)
	require.NoError(t, err)
	pure, err := ReadM8PublicCatalogueDeclarations(members.Registry, members.Catalogue, bounds)
	require.NoError(t, err)
	require.Equal(t, data, pure.Data)

	frame := func(parts ...[]byte) []byte {
		t.Helper()
		wire, frameErr := batch.New(parts...).Marshal()
		require.NoError(t, frameErr)
		return wire
	}
	var top batch.Batch
	require.NoError(t, top.Unmarshal(members.Catalogue))
	require.Len(t, top.Data, 6)
	// A nonpublic discriminator and uninterpreted test bytes are sufficient
	// for the shared projection. They do not define a native rule.
	opaque := frame([]byte("fixture-opaque-section"), []byte{0},
		[]byte("opaque"), []byte("opaque"), []byte("opaque"))
	top.Data[5] = frame(opaque)
	shared, err := top.Marshal()
	require.NoError(t, err)

	publicProjection, err := ConstructM8PublicRegistry(members.Registry, shared, bounds.M8PublicRegistryBounds)
	require.NoError(t, err)
	data.UninterpretedRuleRecords = 1
	require.Equal(t, data, publicProjection.data)
	require.Empty(t, publicProjection.publicRules)

	// The declaration reader is public-only. It must not return the
	// shared projection as a complete public declaration or expose the
	// opaque member, even though the shared framing is valid.
	decl, err := ReadM8PublicCatalogueDeclarations(members.Registry, shared, bounds)
	require.ErrorIs(t, err, errM8StaticPublic)
	require.Empty(t, decl)
}
