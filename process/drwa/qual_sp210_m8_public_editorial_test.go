package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// Detached editorial rows have their own publication budgets; failure leaves
// no replacement for the complete public declaration.
func TestQualM8OrdinaryEditorialSections(t *testing.T) {
	bounds := M8PublicCatalogueConstructionBounds{
		M8PublicRegistryBounds: M8PublicRegistryBounds{
			M8StaticPublicBounds: M8StaticPublicBounds{
				CatalogueBytes: 2048, IDBytes: 32, EnumMembers: 3, SymbolsPerEntry: 2, SymbolBytes: 32,
			},
		},
		ParametersPerRule: 2, ParameterValueBytes: 32,
	}
	builder := func(maxBytes int) *m8PublicMemberBuilder {
		return &m8PublicMemberBuilder{bounds: bounds, codec: &registrationRecords{
			marshaller: &marshal.GogoProtoMarshalizer{}, maxBytes: maxBytes,
		}}
	}
	label := M8PublicParameterDeclaration{ID: "label", Kind: 1, Value: []byte("REPORT-LABEL")}
	rule := M8PublicCatalogueRuleDeclaration{ID: "REPORT-DESCRIPTION", Kind: 8, NativeContractID: "REPORT-CONTRACT",
		OwnerSymbols: []string{"report.owner"}, Parameters: []M8PublicParameterDeclaration{label}}
	b := builder(2048)
	raw := b.rule(rule)
	require.NoError(t, b.err)
	var wire batch.Batch
	require.NoError(t, wire.Unmarshal(raw))
	reader := m8StaticReader{bounds: bounds.M8StaticPublicBounds, codec: b.codec}
	got, err := readM8PublicRule(reader, wire.Data, bounds)
	require.NoError(t, err)
	require.Equal(t, rule, got)

	// An editorial draft awaiting its owner attribution cannot be published.
	draft := rule
	draft.OwnerSymbols = nil
	b = builder(2048)
	require.Empty(t, b.rule(draft))
	require.Error(t, b.err)

	// The same valid descriptive label may exceed a compact report's
	// independent identifier display budget.
	short := bounds
	short.IDBytes = 8
	shortReader := reader
	shortReader.bounds = short.M8StaticPublicBounds
	b = builder(2048)
	paramRaw := b.parameter(label)
	require.NoError(t, b.err)
	var param batch.Batch
	require.NoError(t, param.Unmarshal(paramRaw))
	_, err = readM8PublicParameter(shortReader, param.Data, short)
	require.Error(t, err)
	gotParam, err := readM8PublicParameter(reader, param.Data, bounds)
	require.NoError(t, err)
	require.Equal(t, label, gotParam)

	// An incomplete authoring form does not silently pick a number, a
	// Boolean or a type for the public display description.
	for _, draft := range []M8PublicParameterDeclaration{
		{ID: "number", Kind: 2},
		{ID: "switch", Kind: 3},
		{ID: "description"},
	} {
		b := builder(2048)
		require.Empty(t, b.parameter(draft))
		require.Error(t, b.err)
		_, err := readM8PublicParameter(reader, [][]byte{[]byte(draft.ID), {draft.Kind}, draft.Value}, bounds)
		require.Error(t, err)
	}
	for _, supplied := range []M8PublicParameterDeclaration{
		{ID: "number", Kind: 2, Value: []byte{12}},
		{ID: "switch", Kind: 3, Value: []byte{1}},
		{ID: "description", Kind: 1, Value: []byte("LABEL")},
	} {
		b := builder(2048)
		raw := b.parameter(supplied)
		require.NoError(t, b.err)
		var wire batch.Batch
		require.NoError(t, wire.Unmarshal(raw))
		got, err := readM8PublicParameter(reader, wire.Data, bounds)
		require.NoError(t, err)
		require.Equal(t, supplied, got)
	}
	// Report section consumers may have different attribution and label
	// display lengths. They do not alter the already complete source.
	compact := bounds
	compact.IDBytes = 4
	_, err = readM8PublicRule(reader, wire.Data, compact)
	require.Error(t, err)
	shortNameRule := rule
	shortNameRule.ID = "R"
	b = builder(2048)
	raw = b.rule(shortNameRule)
	require.NoError(t, b.err)
	var shortNameWire batch.Batch
	require.NoError(t, shortNameWire.Unmarshal(raw))
	_, err = readM8PublicRule(reader, shortNameWire.Data, compact)
	require.Error(t, err)
	completeRule, err := readM8PublicRule(reader, shortNameWire.Data, bounds)
	require.NoError(t, err)
	require.Equal(t, shortNameRule, completeRule)

	compactSymbols := bounds
	compactSymbols.SymbolBytes = 4
	_, err = readM8PublicRule(reader, wire.Data, compactSymbols)
	require.Error(t, err)
	completeRule, err = readM8PublicRule(reader, wire.Data, bounds)
	require.NoError(t, err)
	require.Equal(t, rule, completeRule)

	// Two ordinary report rows need more total publishing space than a
	// single row; neither is altered to manufacture a shorter publication.
	rows := []string{"ALPHA", "BRAVO"}
	b = builder(12)
	require.Empty(t, b.texts(rows, 2, 8))
	require.Error(t, b.err)
	b = builder(32)
	raw = b.texts(rows, 2, 8)
	require.NoError(t, b.err)
	var list batch.Batch
	require.NoError(t, list.Unmarshal(raw))
	require.Equal(t, [][]byte{[]byte("ALPHA"), []byte("BRAVO")}, list.Data)
}
