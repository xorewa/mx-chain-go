package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// Detached editorial reference description: parameter kinds are treated only
// as public display representations. No actual reference policy is selected.
func TestOrdinaryM8PublicParameterReport(t *testing.T) {
	d := ordinaryM8PublicStaticReportFixture(t)
	d.UninterpretedRuleRecords = 1
	rule := M8PublicCatalogueRuleDeclaration{
		ID: "EDITORIAL", Kind: 9, NativeContractID: "DESCRIPTION", OwnerSymbols: []string{"fixture.author"},
		Parameters: []M8PublicParameterDeclaration{
			{ID: "a", Kind: 1, Value: []byte("LABEL")},
			{ID: "b", Kind: 2, Value: []byte{12}},
			{ID: "c", Kind: 3, Value: []byte{1}},
			{ID: "d", Kind: 4, IDs: []string{"A", "B"}},
			{ID: "e", Kind: 5, Value: []byte("EDITION")},
		},
	}
	b := M8PublicCatalogueConstructionBounds{M8PublicRegistryBounds: M8PublicRegistryBounds{M8StaticPublicBounds: M8StaticPublicBounds{
		RegistryBytes: 4096, CatalogueBytes: 4096, Schemas: 1, FieldsPerSchema: 1, EnumMembers: 2,
		CommitmentProfiles: 1, ReferenceProfiles: 1, CompatibilityEdges: 1, Constructions: 1, Codecs: 1,
		CatalogueRules: 1, SymbolsPerEntry: 1, IDBytes: 64, DescriptorBytes: 256, SymbolBytes: 64,
	}, DescriptorDepth: 1, DescriptorGraphNodes: 1}, ParametersPerRule: 5, ParameterValueBytes: 32}
	decl := M8PublicMemberDeclaration{Data: d, PublicRules: []M8PublicCatalogueRuleDeclaration{rule}}
	material, err := BuildM8PublicMembers(decl, b)
	require.NoError(t, err)
	report, err := ReadM8PublicCatalogueDeclarations(material.Registry, material.Catalogue, b)
	require.NoError(t, err)
	require.Equal(t, decl, report)

	// An editor has not completed the particular form entry yet. It must
	// never be exported as a complete replacement for the selected document.
	for _, tc := range []struct {
		name string
		edit func(*M8PublicCatalogueRuleDeclaration)
	}{
		{"number not supplied", func(r *M8PublicCatalogueRuleDeclaration) { r.Parameters[1].Value = nil }},
		{"boolean not supplied", func(r *M8PublicCatalogueRuleDeclaration) { r.Parameters[2].Value = nil }},
		{"category list not sorted", func(r *M8PublicCatalogueRuleDeclaration) { r.Parameters[3].IDs = []string{"B", "A"} }},
		{"parameter type not selected", func(r *M8PublicCatalogueRuleDeclaration) { r.Parameters[4].Kind = 0 }},
		{"editor name not supplied", func(r *M8PublicCatalogueRuleDeclaration) { r.OwnerSymbols = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			draft := rule
			draft.Parameters = append([]M8PublicParameterDeclaration(nil), rule.Parameters...)
			tc.edit(&draft)
			got, err := BuildM8PublicMembers(M8PublicMemberDeclaration{Data: d, PublicRules: []M8PublicCatalogueRuleDeclaration{draft}}, b)
			require.Error(t, err)
			require.Empty(t, got)
		})
	}

	// The independent report reader can read each ordinary parameter row
	// and must report that a pending form entry has no selected value.
	reader := m8StaticReader{codec: &registrationRecords{marshaller: &marshal.GogoProtoMarshalizer{}, maxBytes: b.CatalogueBytes}, bounds: b.M8StaticPublicBounds}
	frame := func(items ...[]byte) []byte {
		t.Helper()
		out, err := reader.codec.frameBatch(true, items...)
		require.NoError(t, err)
		return out
	}
	for _, tc := range []struct {
		name              string
		kind              byte
		complete, pending []byte
	}{
		{"label", 1, []byte("LABEL"), nil},
		{"number", 2, []byte{12}, nil},
		{"boolean", 3, []byte{1}, nil},
		{"categories", 4, frame([]byte("A"), []byte("B")), frame([]byte("B"), []byte("A"))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := readM8PublicParameter(reader, [][]byte{[]byte("entry"), {tc.kind}, tc.complete}, b)
			require.NoError(t, err)
			require.Equal(t, "entry", got.ID)
			require.Equal(t, tc.kind, got.Kind)
			got, err = readM8PublicParameter(reader, [][]byte{[]byte("entry"), {tc.kind}, tc.pending}, b)
			require.Error(t, err)
			require.Empty(t, got.Value)
		})
	}

	// These are the detached rule header fields only. A report missing
	// selected editorial descriptions remains incomplete.
	for _, tc := range []struct {
		name            string
		id, desc, owner []byte
	}{
		{"label not selected", nil, []byte("DESCRIPTION"), frame([]byte("fixture.author"))},
		{"description not selected", []byte("EDITORIAL"), nil, frame([]byte("fixture.author"))},
		{"owner not selected", []byte("EDITORIAL"), []byte("DESCRIPTION"), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := readM8PublicRule(reader, [][]byte{tc.id, {9}, tc.desc, tc.owner, nil}, b)
			require.Error(t, err)
		})
	}
	again, err := ReadM8PublicCatalogueDeclarations(material.Registry, material.Catalogue, b)
	require.NoError(t, err)
	require.Equal(t, decl, again)
}

// No partial row collection when independent editorial aggregate space
// is insufficient, even if each individual label fits.
func TestOrdinaryM8PublicReportAggregateBudget(t *testing.T) {
	builder := &m8PublicMemberBuilder{codec: &registrationRecords{marshaller: &marshal.GogoProtoMarshalizer{}, maxBytes: 12}}
	labels := []string{"ALPHA", "BETA", "GAMMA"}
	encoded := m8BuildRows(builder, labels, 3, func(v string) []byte { return []byte(v) })
	require.Error(t, builder.err)
	require.Empty(t, encoded)
	complete := &m8PublicMemberBuilder{codec: &registrationRecords{marshaller: &marshal.GogoProtoMarshalizer{}, maxBytes: 32}}
	encoded = m8BuildRows(complete, labels, 3, func(v string) []byte { return []byte(v) })
	require.NoError(t, complete.err)
	reader := m8StaticReader{codec: complete.codec}
	got, err := reader.texts(encoded, 3, 8)
	require.NoError(t, err)
	require.Equal(t, labels, got)
}
