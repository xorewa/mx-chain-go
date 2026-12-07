package drwa

import (
	"cmp"
	"crypto/sha256"
	"slices"

	"github.com/multiversx/mx-chain-go/common/esdtmetadata"
	commonfactory "github.com/multiversx/mx-chain-go/common/factory"
	"github.com/multiversx/mx-chain-go/config"
)

// M8OrdinaryMetadataSelection identifies explicitly selected schema field IDs
// corresponding to the six native metadata members. Empty means unselected;
// no normative field identifier or field type is synthesized from a Go name.
type M8OrdinaryMetadataSelection struct {
	Name, Creator, Royalties, Hash, Attributes, URIs string
	NativeWireBounds                                 *esdtmetadata.NativeMetadataWireBounds `json:",omitempty"`
	PublicDisclosure                                 *M8OrdinaryPublicDisclosureInput       `json:",omitempty"`
	PublicName                                       *M8OrdinaryPublicNameInput             `json:",omitempty"`
	PublicReferences                                 *M8OrdinaryPublicReferenceInput        `json:",omitempty"`
	CreatorMeasurement                               *M8OrdinaryCreatorInput                `json:",omitempty"`
}

// M8OrdinaryMetadataFieldReadback pairs the actual display representation with
// an optional candidate descriptor. A candidate is not a verified codec,
// commitment/reference rule or writer binding; those require their own owners.
type M8OrdinaryMetadataFieldReadback struct {
	Native           esdtmetadata.Representation
	SelectedFieldID  string
	Disposition      string
	Descriptor       *M8PublicFieldDescriptor   `json:",omitempty"`
	DeclaredCodec    *M8PublicCodecDescriptor   `json:",omitempty"`
	DeclaredProfile  *M8PublicProfileDescriptor `json:",omitempty"`
	DeclaredRuleKind uint8                      `json:",omitempty"`
}

// M8OrdinaryMetadataReadback uses exact member digests of the existing owner.
// No display values, account identity, state or origin claim are returned.
type M8OrdinaryMetadataReadback struct {
	Schema                                            M8PublicReference
	RegistryDigest, CatalogueDigest                   [32]byte
	NativeDTO, DetailReader, ListReader, DisplayOwner string
	Fields                                            [6]M8OrdinaryMetadataFieldReadback
	NativeProducers                                   [8]esdtmetadata.NativeProducer
	NativeRoyaltyDomain                               esdtmetadata.RoyaltyDomain
	NativeWireMeasurement                             *M8NativeMetadataWireMeasurement    `json:",omitempty"`
	PublicDisclosure                                  *M8OrdinaryPublicDisclosureMaterial `json:",omitempty"`
	PublicName                                        *M8OrdinaryPublicNameMaterial       `json:",omitempty"`
	PublicReferences                                  *M8OrdinaryPublicReferenceMaterial  `json:",omitempty"`
	CreatorMeasurement                                *M8OrdinaryCreatorMaterial          `json:",omitempty"`
}

// M8NativeMetadataWireMeasurement reports ordinary native-wire arithmetic
// from explicit supplied raw maxima. It is not a schema/codec validation.
type M8NativeMetadataWireMeasurement struct {
	Bounds        esdtmetadata.NativeMetadataWireBounds
	Size          esdtmetadata.NativeMetadataWireSize
	Representable bool
}

// M8OrdinaryPublicDisclosureInput supplies only a candidate revision and
// exact already-public document bytes. It has no publication-origin reader,
// and the caller's assertion of public status is not a policy proof.
type M8OrdinaryPublicDisclosureInput struct {
	Revision          uint64
	PublishedDocument []byte
}

// M8OrdinaryPublicDisclosureMaterial is detached ordinary candidate material
// for the approved semantic direction's Attributes and Hash concepts. The
// SHA-256 byte identity is not a selected normative commitment rule. No
// document bytes, URI, release identity, or publication authority is returned.
type M8OrdinaryPublicDisclosureMaterial struct {
	Revision, PublishedByteCount uint64
	NativeAttributes             []byte
	PublishedByteIdentity        [sha256.Size]byte
}

// M8OrdinaryPublicNameInput supplies a detached caller-selected byte
// vocabulary, independently of any claimed schema or programme.
type M8OrdinaryPublicNameInput struct {
	Labels     []esdtmetadata.NativeLabelEntry
	SelectedID string
	CompareTo  *M8OrdinaryPublicNameComparisonInput `json:",omitempty"`
}

// M8OrdinaryPublicNameMaterial reports the exact candidate mapping and native
// wire maximum. Declaration correspondence is not semantic qualification.
type M8OrdinaryPublicNameMaterial struct {
	Compiled, SelectionFound, DeclaredEnumIDsMatch bool
	EnumIDs                                        []string
	SelectedID                                     string
	NativeValue                                    []byte
	MaximumValueBytes, MaximumFieldBytes           uint64
	Comparison                                     *M8OrdinaryPublicNameComparison `json:",omitempty"`
}

// M8OrdinaryPublicNameComparisonInput identifies the alternate exact
// candidate Name declaration and its supplied native label mapping.
type M8OrdinaryPublicNameComparisonInput struct {
	Schema  M8PublicReference
	FieldID string
	Labels  []esdtmetadata.NativeLabelEntry
}

// M8OrdinaryPublicNameComparison is an independent finite codec comparison.
// It does not declare, validate, or modify a whole-schema compatibility edge.
type M8OrdinaryPublicNameComparison struct {
	From, To                         M8PublicReference
	FromEnumIDsMatch, ToEnumIDsMatch bool
	Compared, NativeValueInclusion   bool
}

func (r *M8PublicRegistry) compareOrdinaryPublicName(from M8PublicReference, sourceField *M8PublicFieldDescriptor, sourceInput M8OrdinaryPublicNameInput, targetInput M8OrdinaryPublicNameComparisonInput) M8OrdinaryPublicNameComparison {
	out := M8OrdinaryPublicNameComparison{From: from, To: targetInput.Schema}
	source, sourceOK := esdtmetadata.CompileNativeLabelVocabulary(sourceInput.Labels)
	out.FromEnumIDsMatch = sourceOK && sourceField != nil && sourceField.Type.Kind == 1 && slices.Equal(source.IDs(), sourceField.Type.EnumIDs)
	target, targetOK := esdtmetadata.CompileNativeLabelVocabulary(targetInput.Labels)
	descriptor, present := r.SchemaReadback(targetInput.Schema)
	if present {
		targetField := r.selectedPublicFieldReadback(descriptor, targetInput.FieldID).Descriptor
		out.ToEnumIDsMatch = targetOK && targetField != nil && targetField.Type.Kind == 1 && slices.Equal(target.IDs(), targetField.Type.EnumIDs)
	}
	out.Compared = out.FromEnumIDsMatch && out.ToEnumIDsMatch
	out.NativeValueInclusion = out.Compared && target.Includes(source)
	return out
}

func readOrdinaryPublicName(input M8OrdinaryPublicNameInput, descriptor *M8PublicFieldDescriptor) M8OrdinaryPublicNameMaterial {
	out := M8OrdinaryPublicNameMaterial{SelectedID: input.SelectedID}
	vocabulary, ok := esdtmetadata.CompileNativeLabelVocabulary(input.Labels)
	if !ok {
		return out
	}
	out.Compiled = true
	out.EnumIDs = vocabulary.IDs()
	out.NativeValue, out.SelectionFound = vocabulary.Encode(input.SelectedID)
	out.MaximumValueBytes = vocabulary.MaximumValueBytes()
	// An existing resident Go byte slice cannot be long enough to overflow
	// the uint64 size of one native bytes field.
	size, _ := esdtmetadata.MeasureNativeMetadataWireBounds(esdtmetadata.NativeMetadataWireBounds{NameBytes: out.MaximumValueBytes})
	out.MaximumFieldBytes = size.Name
	out.DeclaredEnumIDsMatch = descriptor != nil && descriptor.Type.Kind == 1 && slices.Equal(out.EnumIDs, descriptor.Type.EnumIDs)
	return out
}

// M8OrdinaryPublicReferenceInput supplies a candidate mapping and explicit
// versioned reference order; no origin, template or actual source is inferred.
type M8OrdinaryPublicReferenceInput struct {
	Entries  []esdtmetadata.PublicationReferenceEntry
	Selected []esdtmetadata.PublicationReferenceID
}

// M8OrdinaryPublicReferenceMaterial distinguishes mapping/selection results
// and the actual declared reference profile relationship. None is admission
// or a qualification of a reference rule.
type M8OrdinaryPublicReferenceMaterial struct {
	Compiled, SelectionFound bool
	DeclaredReferenceProfile *M8PublicReference `json:",omitempty"`
	Native                   esdtmetadata.PublicationReferenceMaterial
}

func readOrdinaryPublicReferences(input M8OrdinaryPublicReferenceInput, field M8OrdinaryMetadataFieldReadback) M8OrdinaryPublicReferenceMaterial {
	out := M8OrdinaryPublicReferenceMaterial{}
	if field.DeclaredProfile != nil && field.DeclaredRuleKind == 9 {
		ref := field.DeclaredProfile.Identity
		out.DeclaredReferenceProfile = &ref
	}
	vocabulary, ok := esdtmetadata.CompilePublicationReferenceVocabulary(input.Entries)
	out.Compiled = ok
	if ok {
		out.Native, out.SelectionFound = vocabulary.EncodeOrdered(input.Selected)
	}
	return out
}

// M8OrdinaryCreatorInput supplies an explicit candidate converter configuration
// and detached native creator bytes. No node configuration is read.
type M8OrdinaryCreatorInput struct {
	Converter     config.PubkeyConfig
	NativeCreator []byte
}

// M8OrdinaryCreatorMaterial does not return the supplied creator or encoded
// address. Native conversion observations do not establish a selected profile.
type M8OrdinaryCreatorMaterial struct {
	ConverterAvailable bool
	Native             esdtmetadata.CreatorWireMaterial
}

func readOrdinaryCreator(input M8OrdinaryCreatorInput) M8OrdinaryCreatorMaterial {
	converter, err := commonfactory.NewPubkeyConverter(input.Converter)
	if err != nil {
		return M8OrdinaryCreatorMaterial{}
	}
	native, available := esdtmetadata.MeasureNativeCreator(converter, input.NativeCreator)
	return M8OrdinaryCreatorMaterial{ConverterAvailable: available, Native: native}
}

// OrdinaryMetadataReadback joins explicit field selections to a native registry
// snapshot. Unselected and missing descriptors remain distinguishable, and no
// selected descriptor implies that a native public-data rule is implemented.
func (r *M8PublicRegistry) OrdinaryMetadataReadback(schema M8PublicReference, selection M8OrdinaryMetadataSelection) (M8OrdinaryMetadataReadback, bool) {
	var out M8OrdinaryMetadataReadback
	descriptor, ok := r.SchemaReadback(schema)
	if !ok {
		return out, false
	}
	out.Schema = schema
	out.RegistryDigest, out.CatalogueDigest = descriptor.RegistryDigest, descriptor.CatalogueDigest
	out.NativeDTO = "github.com/multiversx/mx-chain-core-go/data/esdt.MetaData"
	out.DetailReader = "github.com/multiversx/mx-chain-go/node.(*Node).GetESDTData"
	out.ListReader = "github.com/multiversx/mx-chain-go/node.(*Node).GetAllESDTTokens"
	out.DisplayOwner = "github.com/multiversx/mx-chain-go/api/groups.buildTokenDataApiResponse"
	out.NativeProducers = esdtmetadata.NativeProducers()
	out.NativeRoyaltyDomain = esdtmetadata.NativeRoyaltyDomain()
	if selection.NativeWireBounds != nil {
		bounds := *selection.NativeWireBounds
		size, ok := esdtmetadata.MeasureNativeMetadataWireBounds(bounds)
		out.NativeWireMeasurement = &M8NativeMetadataWireMeasurement{Bounds: bounds, Size: size, Representable: ok}
	}
	if selection.CreatorMeasurement != nil {
		creator := readOrdinaryCreator(*selection.CreatorMeasurement)
		out.CreatorMeasurement = &creator
	}
	if selection.PublicDisclosure != nil {
		input := selection.PublicDisclosure
		attrs, err := esdtmetadata.EncodeDisclosureRevision(input.Revision)
		if err != nil {
			return M8OrdinaryMetadataReadback{}, false
		}
		out.PublicDisclosure = &M8OrdinaryPublicDisclosureMaterial{
			Revision: input.Revision, PublishedByteCount: uint64(len(input.PublishedDocument)),
			NativeAttributes: attrs, PublishedByteIdentity: sha256.Sum256(input.PublishedDocument),
		}
	}
	ids := map[esdtmetadata.Field]string{
		esdtmetadata.Name: selection.Name, esdtmetadata.Creator: selection.Creator,
		esdtmetadata.Royalties: selection.Royalties, esdtmetadata.Hash: selection.Hash,
		esdtmetadata.Attributes: selection.Attributes, esdtmetadata.URIs: selection.URIs,
	}
	for i, native := range esdtmetadata.Representations() {
		selected := r.selectedPublicFieldReadback(descriptor, ids[native.Field])
		field := M8OrdinaryMetadataFieldReadback{Native: native, SelectedFieldID: selected.SelectedFieldID,
			Disposition: selected.Disposition, Descriptor: selected.Descriptor, DeclaredCodec: selected.DeclaredCodec,
			DeclaredProfile: selected.DeclaredProfile, DeclaredRuleKind: selected.DeclaredRuleKind}
		out.Fields[i] = field
		if native.Field == esdtmetadata.URIs && selection.PublicReferences != nil {
			references := readOrdinaryPublicReferences(*selection.PublicReferences, field)
			out.PublicReferences = &references
		}
		if native.Field == esdtmetadata.Name && selection.PublicName != nil {
			name := readOrdinaryPublicName(*selection.PublicName, field.Descriptor)
			if selection.PublicName.CompareTo != nil {
				comparison := r.compareOrdinaryPublicName(schema, field.Descriptor, *selection.PublicName, *selection.PublicName.CompareTo)
				name.Comparison = &comparison
			}
			out.PublicName = &name
		}
	}
	return out, true
}

// M8SelectedPublicFieldReadback reports a declaration relationship without
// asserting that any native output implements the selected field or codec.
type M8SelectedPublicFieldReadback struct {
	SelectedFieldID  string
	Disposition      string
	Descriptor       *M8PublicFieldDescriptor   `json:",omitempty"`
	DeclaredCodec    *M8PublicCodecDescriptor   `json:",omitempty"`
	DeclaredProfile  *M8PublicProfileDescriptor `json:",omitempty"`
	DeclaredRuleKind uint8                      `json:",omitempty"`
}

func (r *M8PublicRegistry) selectedPublicFieldReadback(descriptor M8PublicSchemaReadback, id string) M8SelectedPublicFieldReadback {
	field := M8SelectedPublicFieldReadback{SelectedFieldID: id, Disposition: "unselected"}
	if id != "" {
		field.Disposition = "selected_field_not_present"
		j, found := slices.BinarySearchFunc(descriptor.Schema.Fields, id, func(f M8PublicFieldDescriptor, selected string) int { return cmp.Compare(f.ID, selected) })
		if found {
			field.Descriptor = &descriptor.Schema.Fields[j]
			field.Disposition = "candidate_descriptor_only"
			// Existing structural qualification has already resolved the
			// descriptor relationships. Return detached declarations only;
			// neither native owner selection nor rule operation is inferred.
			t := field.Descriptor.Type
			if codec, found := r.codecs[t.CodecID]; found {
				codec.OwnerSymbols = slices.Clone(codec.OwnerSymbols)
				field.DeclaredCodec = &codec
			}
			if t.Reference != nil && (t.Kind == 6 || t.Kind == 7) {
				profiles := r.commitments
				if t.Kind == 7 {
					profiles = r.references
				}
				if profile, found := profiles[*t.Reference]; found {
					field.DeclaredProfile = &profile
					field.DeclaredRuleKind = r.publicRules[profile.RuleID]
				}
			}
		}
	}
	return field
}
