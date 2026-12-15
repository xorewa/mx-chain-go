package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// A complete public report can be displayed, but a corrupted or nonpublic
// rule cannot be exported as a partial public declaration.
func TestX64Round46PublicCatalogueReaderRejectsIncompleteRules(t *testing.T) {
	data := ordinaryM8PublicStaticReportFixture(t)
	data.UninterpretedRuleRecords = 1
	bounds := M8PublicCatalogueConstructionBounds{M8PublicRegistryBounds: M8PublicRegistryBounds{
		M8StaticPublicBounds: M8StaticPublicBounds{RegistryBytes: 4096, CatalogueBytes: 4096,
			Schemas: 1, FieldsPerSchema: 1, EnumMembers: 2, CommitmentProfiles: 1,
			ReferenceProfiles: 1, CompatibilityEdges: 1, Constructions: 1, Codecs: 1,
			CatalogueRules: 1, SymbolsPerEntry: 1, IDBytes: 64, DescriptorBytes: 256, SymbolBytes: 64},
		DescriptorDepth: 1, DescriptorGraphNodes: 1}, ParametersPerRule: 2, ParameterValueBytes: 32}
	declaration := M8PublicMemberDeclaration{Data: data, PublicRules: []M8PublicCatalogueRuleDeclaration{
		{ID: "EDITORIAL", Kind: 9, NativeContractID: "DESCRIPTION", OwnerSymbols: []string{"fixture.author"},
			Parameters: []M8PublicParameterDeclaration{{ID: "a", Kind: 1, Value: []byte("LABEL")}}}}}
	material, err := BuildM8PublicMembers(declaration, bounds)
	require.NoError(t, err)
	got, err := ReadM8PublicCatalogueDeclarations(material.Registry, material.Catalogue, bounds)
	require.NoError(t, err)
	require.Equal(t, declaration, got)

	codec := &registrationRecords{marshaller: &marshal.GogoProtoMarshalizer{}, maxBytes: 4096}
	top, err := codec.unframe(material.Catalogue, 6)
	require.NoError(t, err)
	rules, err := codec.unframe(top[5], 1)
	require.NoError(t, err)
	fields, err := codec.unframe(rules[0], 5)
	require.NoError(t, err)
	frame := func(values ...[]byte) []byte {
		t.Helper()
		encoded, frameErr := codec.frameBatch(true, values...)
		require.NoError(t, frameErr)
		return encoded
	}
	for name, rewrite := range map[string]func() []byte{
		"nonpublic rule":     func() []byte { return frame(fields[0], []byte{7}, fields[2], fields[3], fields[4]) },
		"missing rule field": func() []byte { return frame(fields[:4]...) },
		"malformed parameter": func() []byte {
			return frame(fields[0], fields[1], fields[2], fields[3], frame(frame([]byte("a"), []byte{1})))
		},
	} {
		t.Run(name, func(t *testing.T) {
			mutated := append([][]byte(nil), top...)
			mutated[5] = frame(rewrite())
			catalogue := frame(mutated...)
			partial, readErr := ReadM8PublicCatalogueDeclarations(material.Registry, catalogue, bounds)
			require.Error(t, readErr)
			require.Empty(t, partial)
			still, readErr := ReadM8PublicCatalogueDeclarations(material.Registry, material.Catalogue, bounds)
			require.NoError(t, readErr)
			require.Equal(t, declaration, still)
		})
	}
}
