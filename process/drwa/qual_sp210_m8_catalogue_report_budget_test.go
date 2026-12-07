package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// The public catalogue section may be rendered independently of the schema
// section. A publisher's complete labels and attribution are never shortened
// to fit a narrow report.
func TestQualM8OrdinaryCatalogueSectionBudgets(t *testing.T) {
	wide := M8StaticPublicBounds{CatalogueBytes: 2048, IDBytes: 40, Constructions: 1, Codecs: 1,
		CatalogueRules: 1, SymbolsPerEntry: 1, SymbolBytes: 40}
	build := func(construction M8PublicConstructionDescriptor, codec M8PublicCodecDescriptor) ([]byte, M8StaticPublicData) {
		d := M8StaticPublicData{Catalogue: M8PublicReference{ID: "PUB", Version: 1},
			Constructions: []M8PublicConstructionDescriptor{construction}, Codecs: []M8PublicCodecDescriptor{codec}}
		b := &m8PublicMemberBuilder{bounds: M8PublicCatalogueConstructionBounds{M8PublicRegistryBounds: M8PublicRegistryBounds{M8StaticPublicBounds: wide}},
			codec: &registrationRecords{marshaller: &marshal.GogoProtoMarshalizer{}, maxBytes: wide.CatalogueBytes}}
		raw := b.catalogue(M8PublicMemberDeclaration{Data: d})
		require.NoError(t, b.err)
		return raw, d
	}
	construction := M8PublicConstructionDescriptor{ID: "FORM", Kind: 4, NativeContractID: "FORM-CONTRACT",
		ProducerSymbols: []string{"pub"}, ConsumerSymbols: []string{"reader.display"}}
	codec := M8PublicCodecDescriptor{ID: "NATIVE-CODEC", NativeContractID: "DISPLAY-CODEC-CONTRACT", OwnerSymbols: []string{"codec.read"}}
	render := func(raw []byte, b M8StaticPublicBounds) (M8StaticPublicData, error) {
		r := m8StaticReader{bounds: b, codec: &registrationRecords{
			marshaller: &marshal.GogoProtoMarshalizer{}, maxBytes: wide.CatalogueBytes}}
		var out M8StaticPublicData
		err := r.catalogue(raw, &out)
		return out, err
	}
	// Each independent source has complete valid labels and symbols. The
	// compact render may not have room for its catalogue section.
	for _, tc := range []struct {
		name         string
		construction M8PublicConstructionDescriptor
		codec        M8PublicCodecDescriptor
		limit        func(*M8StaticPublicBounds)
	}{
		{"no construction section allocated", construction, codec, func(b *M8StaticPublicBounds) { b.Constructions = 0 }},
		{"catalogue heading", construction, codec, func(b *M8StaticPublicBounds) { b.IDBytes = 2 }},
		{"construction label", construction, codec, func(b *M8StaticPublicBounds) { b.IDBytes = 3 }},
		{"construction contract label", construction, codec, func(b *M8StaticPublicBounds) { b.IDBytes = 4 }},
		{"consumer attribution", construction, codec, func(b *M8StaticPublicBounds) { b.SymbolBytes = 3 }},
		{"codec label", M8PublicConstructionDescriptor{ID: "FORM", Kind: 4, NativeContractID: "FORM", ProducerSymbols: []string{"pub"}, ConsumerSymbols: []string{"use"}}, codec, func(b *M8StaticPublicBounds) { b.IDBytes = 4 }},
		{"codec contract label", M8PublicConstructionDescriptor{ID: "FORM", Kind: 4, NativeContractID: "FORM", ProducerSymbols: []string{"pub"}, ConsumerSymbols: []string{"use"}}, codec, func(b *M8StaticPublicBounds) { b.IDBytes = len(codec.ID) }},
		{"codec attribution", M8PublicConstructionDescriptor{ID: "FORM", Kind: 4, NativeContractID: "FORM", ProducerSymbols: []string{"pub"}, ConsumerSymbols: []string{"use"}}, codec, func(b *M8StaticPublicBounds) { b.SymbolBytes = 3 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, want := build(tc.construction, tc.codec)
			small := wide
			tc.limit(&small)
			_, err := render(raw, small)
			require.Error(t, err)
			complete, err := render(raw, wide)
			require.NoError(t, err)
			require.Equal(t, want, complete)
		})
	}
}
