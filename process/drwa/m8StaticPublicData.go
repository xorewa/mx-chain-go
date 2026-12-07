package drwa

import (
	"encoding/binary"
	"errors"

	"github.com/multiversx/mx-chain-core-go/marshal"
)

// M8StaticPublicBounds are externally selected construction bounds, not
// release defaults. No policy or support decision follows from this readback.
type M8StaticPublicBounds struct {
	RegistryBytes, CatalogueBytes                             int
	Schemas, FieldsPerSchema, EnumMembers                     int
	CommitmentProfiles, ReferenceProfiles, CompatibilityEdges int
	Constructions, Codecs, CatalogueRules, SymbolsPerEntry    int
	IDBytes, DescriptorBytes, SymbolBytes                     int
}

type M8PublicReference struct {
	ID      string
	Version uint64
}

type M8PublicTypeDescriptor struct {
	Kind                               uint8
	CodecID                            string
	EnumIDs                            []string
	MinimumMagnitude, MaximumMagnitude []byte
	SemanticTypeID                     string
	WidthBytes                         uint64
	Reference                          *M8PublicReference
}

type M8PublicFieldDescriptor struct {
	ID                                   string
	Type                                 M8PublicTypeDescriptor
	MinimumCount, MaximumCount           uint32
	MaximumValueBytes, MaximumFieldBytes uint64
	Indexed, Prohibited                  bool
	MutationClass, FreezeAnchor          uint8
}

type M8PublicSchemaDescriptor struct {
	Identity            M8PublicReference
	ConstructionID      string
	ConstructionKind    uint8
	MaximumEncodedBytes uint64
	Fields              []M8PublicFieldDescriptor
}

type M8PublicProfileDescriptor struct {
	Identity                        M8PublicReference
	ConstructionID, RuleID, CodecID string
	MaximumEncodedBytes             uint64
}

type M8PublicCompatibilityDescriptor struct {
	From, To M8PublicReference
}

type M8PublicConstructionDescriptor struct {
	ID                               string
	Kind                             uint8
	NativeContractID                 string
	ProducerSymbols, ConsumerSymbols []string
}

type M8PublicCodecDescriptor struct {
	ID, NativeContractID string
	OwnerSymbols         []string
}

// M8StaticPublicData is a detached typed snapshot of immutable selected bytes.
// Compatibility edges and symbol names are declarations only, not evidence of
// compatibility, native implementation, admission or authority. The shared
// catalogue's rule bodies are not interpreted or exported by this owner.
type M8StaticPublicData struct {
	Registry, Catalogue                   M8PublicReference
	Schemas                               []M8PublicSchemaDescriptor
	CommitmentProfiles, ReferenceProfiles []M8PublicProfileDescriptor
	CompatibilityEdges                    []M8PublicCompatibilityDescriptor
	Constructions                         []M8PublicConstructionDescriptor
	Codecs                                []M8PublicCodecDescriptor
	UninterpretedRuleRecords              int
}

var errM8StaticPublic = errors.New("invalid bounded M8 P1 public descriptor representation")

type m8StaticReader struct {
	codec  *registrationRecords
	bounds M8StaticPublicBounds
}

func (b M8StaticPublicBounds) valid() bool {
	for _, n := range []int{b.RegistryBytes, b.CatalogueBytes, b.Schemas, b.FieldsPerSchema, b.EnumMembers,
		b.CommitmentProfiles, b.ReferenceProfiles, b.CompatibilityEdges, b.Constructions, b.Codecs, b.CatalogueRules,
		b.SymbolsPerEntry, b.IDBytes, b.DescriptorBytes, b.SymbolBytes} {
		if n <= 0 {
			return false
		}
	}
	return true
}

func (r m8StaticReader) tuple(raw []byte, n int) ([][]byte, error) {
	return r.codec.unframeBatch(true, raw, n)
}

func (r m8StaticReader) rows(raw []byte, max int, maxField int) ([][]byte, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	return registrationBoundedFields(r.codec, raw, 1, max, maxField)
}

func m8DescriptorText(raw []byte, max int) (string, error) {
	if len(raw) == 0 || len(raw) > max {
		return "", errM8StaticPublic
	}
	for _, b := range raw {
		if b < 0x21 || b > 0x7e {
			return "", errM8StaticPublic
		}
	}
	return string(raw), nil
}

func (r m8StaticReader) reference(id, version []byte) (M8PublicReference, error) {
	text, err := m8DescriptorText(id, r.bounds.IDBytes)
	if err != nil || len(version) != 8 {
		return M8PublicReference{}, errM8StaticPublic
	}
	return M8PublicReference{ID: text, Version: binary.BigEndian.Uint64(version)}, nil
}

func (r m8StaticReader) nestedReference(raw []byte) (M8PublicReference, error) {
	f, err := r.tuple(raw, 2)
	if err != nil {
		return M8PublicReference{}, err
	}
	return r.reference(f[0], f[1])
}

func (r m8StaticReader) texts(raw []byte, max, maxField int) ([]string, error) {
	rows, err := r.rows(raw, max, maxField)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, row := range rows {
		val, err := m8DescriptorText(row, maxField)
		if err != nil {
			return nil, err
		}
		out = append(out, val)
	}
	return out, nil
}

func (r m8StaticReader) typeDescriptor(kind []byte, raw []byte) (M8PublicTypeDescriptor, error) {
	var out M8PublicTypeDescriptor
	if len(kind) != 1 || len(raw) > r.bounds.DescriptorBytes {
		return out, errM8StaticPublic
	}
	out.Kind = kind[0]
	var n int
	switch out.Kind {
	case 1, 5, 6, 7:
		n = 2
	case 2, 4:
		n = 3
	case 3:
		n = 1
	default:
		return out, errM8StaticPublic
	}
	f, err := r.tuple(raw, n)
	if err != nil {
		return out, err
	}
	out.CodecID, err = m8DescriptorText(f[0], r.bounds.IDBytes)
	if err != nil {
		return out, err
	}
	switch out.Kind {
	case 1:
		out.EnumIDs, err = r.texts(f[1], r.bounds.EnumMembers, r.bounds.IDBytes)
	case 2:
		// Preserve the exact candidate unsigned magnitude bytes; no native
		// value acceptance or numeric range policy is performed here.
		out.MinimumMagnitude, out.MaximumMagnitude = f[1], f[2]
	case 4:
		out.SemanticTypeID, err = m8DescriptorText(f[1], r.bounds.IDBytes)
		if len(f[2]) != 8 {
			return out, errM8StaticPublic
		}
		out.WidthBytes = binary.BigEndian.Uint64(f[2])
	case 5, 6, 7:
		ref, e := r.nestedReference(f[1])
		err = e
		out.Reference = &ref
	}
	return out, err
}

func (r m8StaticReader) field(raw []byte) (M8PublicFieldDescriptor, error) {
	var out M8PublicFieldDescriptor
	f, err := r.tuple(raw, 11)
	if err != nil {
		return out, err
	}
	out.ID, err = m8DescriptorText(f[0], r.bounds.IDBytes)
	if err != nil {
		return out, err
	}
	if len(f[1]) == 1 && f[1][0] == 0 && len(f[2]) == 0 {
		// P1 explicit prohibited descriptor has an empty type tuple.
		out.Type = M8PublicTypeDescriptor{}
	} else {
		out.Type, err = r.typeDescriptor(f[1], f[2])
		if err != nil {
			return out, err
		}
	}
	if len(f[3]) != 4 || len(f[4]) != 4 || len(f[5]) != 8 || len(f[6]) != 8 ||
		len(f[7]) != 1 || f[7][0] > 1 || len(f[8]) != 1 || len(f[9]) != 1 || len(f[10]) != 1 || f[10][0] > 1 {
		return out, errM8StaticPublic
	}
	out.MinimumCount = binary.BigEndian.Uint32(f[3])
	out.MaximumCount = binary.BigEndian.Uint32(f[4])
	out.MaximumValueBytes = binary.BigEndian.Uint64(f[5])
	out.MaximumFieldBytes = binary.BigEndian.Uint64(f[6])
	out.Indexed = f[7][0] == 1
	out.MutationClass = f[8][0]
	out.FreezeAnchor = f[9][0]
	out.Prohibited = f[10][0] == 1
	return out, nil
}

func (r m8StaticReader) schema(raw []byte) (M8PublicSchemaDescriptor, error) {
	var out M8PublicSchemaDescriptor
	f, err := r.tuple(raw, 7)
	if err != nil {
		return out, err
	}
	if string(f[0]) != "DRWA/PUBLIC_DATA_SCHEMA/v1" || len(f[4]) != 1 || len(f[5]) != 8 {
		return out, errM8StaticPublic
	}
	out.Identity, err = r.reference(f[1], f[2])
	if err != nil {
		return out, err
	}
	out.ConstructionID, err = m8DescriptorText(f[3], r.bounds.IDBytes)
	if err != nil {
		return out, err
	}
	out.ConstructionKind = f[4][0]
	out.MaximumEncodedBytes = binary.BigEndian.Uint64(f[5])
	rows, err := r.rows(f[6], r.bounds.FieldsPerSchema, r.bounds.DescriptorBytes)
	if err != nil {
		return out, err
	}
	for _, row := range rows {
		field, err := r.field(row)
		if err != nil {
			return out, err
		}
		out.Fields = append(out.Fields, field)
	}
	return out, nil
}

func (r m8StaticReader) profile(raw []byte, tag string) (M8PublicProfileDescriptor, error) {
	var out M8PublicProfileDescriptor
	f, err := r.tuple(raw, 7)
	if err != nil {
		return out, err
	}
	if string(f[0]) != tag || len(f[6]) != 8 {
		return out, errM8StaticPublic
	}
	out.Identity, err = r.reference(f[1], f[2])
	if err != nil {
		return out, err
	}
	for i, dest := range []*string{&out.ConstructionID, &out.RuleID, &out.CodecID} {
		*dest, err = m8DescriptorText(f[i+3], r.bounds.IDBytes)
		if err != nil {
			return out, err
		}
	}
	out.MaximumEncodedBytes = binary.BigEndian.Uint64(f[6])
	return out, nil
}

func (r m8StaticReader) registry(raw []byte, out *M8StaticPublicData) error {
	f, err := r.tuple(raw, 7)
	if err != nil {
		return err
	}
	if string(f[0]) != "DRWA/PUBLIC_DATA_SCHEMA_REGISTRY/v1" {
		return errM8StaticPublic
	}
	out.Registry, err = r.reference(f[1], f[2])
	if err != nil {
		return err
	}
	rows, err := r.rows(f[3], r.bounds.Schemas, r.codec.maxBytes)
	if err != nil {
		return err
	}
	for _, row := range rows {
		schema, err := r.schema(row)
		if err != nil {
			return err
		}
		out.Schemas = append(out.Schemas, schema)
	}
	for _, p := range []struct {
		raw  []byte
		max  int
		tag  string
		dest *[]M8PublicProfileDescriptor
	}{
		{f[4], r.bounds.CommitmentProfiles, "DRWA/PUBLIC_COMMITMENT_PROFILE/v1", &out.CommitmentProfiles},
		{f[5], r.bounds.ReferenceProfiles, "DRWA/PUBLIC_REFERENCE_PROFILE/v1", &out.ReferenceProfiles},
	} {
		rows, err := r.rows(p.raw, p.max, r.codec.maxBytes)
		if err != nil {
			return err
		}
		for _, row := range rows {
			profile, err := r.profile(row, p.tag)
			if err != nil {
				return err
			}
			*p.dest = append(*p.dest, profile)
		}
	}
	rows, err = r.rows(f[6], r.bounds.CompatibilityEdges, r.codec.maxBytes)
	if err != nil {
		return err
	}
	for _, row := range rows {
		edge, err := r.tuple(row, 2)
		if err != nil {
			return err
		}
		from, err := r.nestedReference(edge[0])
		if err != nil {
			return err
		}
		to, err := r.nestedReference(edge[1])
		if err != nil {
			return err
		}
		out.CompatibilityEdges = append(out.CompatibilityEdges, M8PublicCompatibilityDescriptor{From: from, To: to})
	}
	return nil
}

func (r m8StaticReader) catalogue(raw []byte, out *M8StaticPublicData) error {
	f, err := r.tuple(raw, 6)
	if err != nil {
		return err
	}
	if string(f[0]) != "DRWA/M8_NORMATIVE_CATALOGUE/v1" {
		return errM8StaticPublic
	}
	out.Catalogue, err = r.reference(f[1], f[2])
	if err != nil {
		return err
	}
	rows, err := r.rows(f[3], r.bounds.Constructions, r.codec.maxBytes)
	if err != nil {
		return err
	}
	for _, row := range rows {
		c, err := r.tuple(row, 5)
		if err != nil {
			return err
		}
		if len(c[1]) != 1 {
			return errM8StaticPublic
		}
		id, err := m8DescriptorText(c[0], r.bounds.IDBytes)
		if err != nil {
			return err
		}
		contract, err := m8DescriptorText(c[2], r.bounds.IDBytes)
		if err != nil {
			return err
		}
		producers, err := r.texts(c[3], r.bounds.SymbolsPerEntry, r.bounds.SymbolBytes)
		if err != nil {
			return err
		}
		consumers, err := r.texts(c[4], r.bounds.SymbolsPerEntry, r.bounds.SymbolBytes)
		if err != nil {
			return err
		}
		out.Constructions = append(out.Constructions, M8PublicConstructionDescriptor{id, c[1][0], contract, producers, consumers})
	}
	rows, err = r.rows(f[4], r.bounds.Codecs, r.codec.maxBytes)
	if err != nil {
		return err
	}
	for _, row := range rows {
		c, err := r.tuple(row, 3)
		if err != nil {
			return err
		}
		id, err := m8DescriptorText(c[0], r.bounds.IDBytes)
		if err != nil {
			return err
		}
		contract, err := m8DescriptorText(c[1], r.bounds.IDBytes)
		if err != nil {
			return err
		}
		owners, err := r.texts(c[2], r.bounds.SymbolsPerEntry, r.bounds.SymbolBytes)
		if err != nil {
			return err
		}
		out.Codecs = append(out.Codecs, M8PublicCodecDescriptor{id, contract, owners})
	}
	// Keep shared catalogue rule records opaque. Only their bounded count is
	// observed, never their policy, parameters, symbols or effectivity.
	out.UninterpretedRuleRecords, err = registrationFrameFieldCount(f[5], r.bounds.CatalogueRules, r.codec.maxBytes)
	return err
}

// ReadM8StaticPublicData constructs typed P1 candidate readback using the
// existing bounded native Batch codec without state, policy or runtime.
func ReadM8StaticPublicData(registry, catalogue []byte, bounds M8StaticPublicBounds) (M8StaticPublicData, error) {
	var out M8StaticPublicData
	if !bounds.valid() || len(registry) > bounds.RegistryBytes || len(catalogue) > bounds.CatalogueBytes {
		return out, errM8StaticPublic
	}
	r := m8StaticReader{codec: &registrationRecords{marshaller: &marshal.GogoProtoMarshalizer{}, maxBytes: bounds.RegistryBytes}, bounds: bounds}
	if err := r.registry(registry, &out); err != nil {
		return M8StaticPublicData{}, err
	}
	r.codec.maxBytes = bounds.CatalogueBytes
	if err := r.catalogue(catalogue, &out); err != nil {
		return M8StaticPublicData{}, err
	}
	return out, nil
}
