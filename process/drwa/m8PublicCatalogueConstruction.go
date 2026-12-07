package drwa

import (
	"cmp"
	"encoding/binary"
	"reflect"

	"github.com/multiversx/mx-chain-core-go/marshal"
)

// M8PublicCatalogueRuleDeclaration describes only the public commitment or
// reference catalogue member. It does not implement the named native rule.
type M8PublicCatalogueRuleDeclaration struct {
	ID               string
	Kind             uint8
	NativeContractID string
	OwnerSymbols     []string
	Parameters       []M8PublicParameterDeclaration
}

// M8PublicParameterDeclaration retains the selected P1 public parameter
// representation. No meaning or admissibility of the parameter is inferred.
type M8PublicParameterDeclaration struct {
	ID    string
	Kind  uint8
	Value []byte
	IDs   []string
}

// M8PublicMemberDeclaration is a caller-supplied candidate public catalogue,
// not the complete shared root/public release catalogue. No root rule is
// accepted by this constructor.
type M8PublicMemberDeclaration struct {
	Data        M8StaticPublicData
	PublicRules []M8PublicCatalogueRuleDeclaration
}

type M8PublicCatalogueConstructionBounds struct {
	M8PublicRegistryBounds
	ParametersPerRule, ParameterValueBytes int
}

type M8PublicMemberBytes struct{ Registry, Catalogue []byte }

// BuildM8PublicMembers constructs the exact native P1 member bytes of an
// explicitly supplied, public-only declaration. It uses the same immutable
// registry owner to check the result; no release-specific content is defaulted.
func BuildM8PublicMembers(d M8PublicMemberDeclaration, bounds M8PublicCatalogueConstructionBounds) (M8PublicMemberBytes, error) {
	var out M8PublicMemberBytes
	if !bounds.M8StaticPublicBounds.valid() || bounds.ParametersPerRule <= 0 || bounds.ParameterValueBytes <= 0 ||
		d.Data.UninterpretedRuleRecords != len(d.PublicRules) {
		return out, errM8StaticPublic
	}
	b := m8PublicMemberBuilder{bounds: bounds, codec: &registrationRecords{marshaller: &marshal.GogoProtoMarshalizer{}, maxBytes: bounds.RegistryBytes}}
	out.Registry = b.registry(d.Data)
	b.codec.maxBytes = bounds.CatalogueBytes
	out.Catalogue = b.catalogue(d)
	if b.err != nil {
		return M8PublicMemberBytes{}, b.err
	}
	readback, err := ReadM8PublicCatalogueDeclarations(out.Registry, out.Catalogue, bounds)
	if err != nil {
		return M8PublicMemberBytes{}, err
	}
	// No irrelevant descriptor or public parameter data can disappear.
	// Empty logical sequences are represented by nil slices on readback.
	if !reflect.DeepEqual(readback, d) {
		return M8PublicMemberBytes{}, errM8StaticPublic
	}
	return out, nil
}

type m8PublicMemberBuilder struct {
	bounds M8PublicCatalogueConstructionBounds
	codec  *registrationRecords
	err    error
}

func (b *m8PublicMemberBuilder) frame(fields ...[]byte) []byte {
	if b.err != nil {
		return nil
	}
	raw, err := b.codec.frameBatch(true, fields...)
	b.err = err
	return raw
}

func (b *m8PublicMemberBuilder) text(id string, limit int) []byte {
	if b.err != nil {
		return nil
	}
	if _, err := m8DescriptorText([]byte(id), limit); err != nil {
		b.err = err
		return nil
	}
	return []byte(id)
}

func (b *m8PublicMemberBuilder) id(id string) []byte { return b.text(id, b.bounds.IDBytes) }
func m8PublicU64(v uint64) []byte                    { return binary.BigEndian.AppendUint64(nil, v) }
func m8PublicU32(v uint32) []byte                    { return binary.BigEndian.AppendUint32(nil, v) }
func m8PublicBool(v bool) []byte {
	if v {
		return []byte{1}
	}
	return []byte{0}
}

func (b *m8PublicMemberBuilder) ref(r M8PublicReference) []byte {
	return b.frame(b.id(r.ID), m8PublicU64(r.Version))
}

func m8BuildRows[T any](b *m8PublicMemberBuilder, values []T, limit int, encode func(T) []byte) []byte {
	if b.err != nil {
		return nil
	}
	if len(values) > limit || len(values) > b.codec.maxBytes/2 {
		b.err = errM8StaticPublic
		return nil
	}
	rows := make([][]byte, 0, len(values))
	// Bound the aggregate before holding all encoded rows.
	remaining := b.codec.maxBytes
	for _, v := range values {
		row := encode(v)
		if b.err != nil {
			return nil
		}
		if remaining < 2 || len(row) > remaining-2 {
			b.err = errM8StaticPublic
			return nil
		}
		remaining -= len(row) + 2
		rows = append(rows, row)
	}
	return b.frame(rows...)
}

func (b *m8PublicMemberBuilder) texts(values []string, count, limit int) []byte {
	return m8BuildRows(b, values, count, func(v string) []byte { return b.text(v, limit) })
}

func (b *m8PublicMemberBuilder) descriptor(t M8PublicTypeDescriptor) []byte {
	if t.Kind == 0 {
		return nil
	}
	codec := b.id(t.CodecID)
	switch t.Kind {
	case 1:
		return b.frame(codec, b.texts(t.EnumIDs, b.bounds.EnumMembers, b.bounds.IDBytes))
	case 2:
		return b.frame(codec, t.MinimumMagnitude, t.MaximumMagnitude)
	case 3:
		return b.frame(codec)
	case 4:
		return b.frame(codec, b.id(t.SemanticTypeID), m8PublicU64(t.WidthBytes))
	case 5, 6, 7:
		if t.Reference != nil {
			return b.frame(codec, b.ref(*t.Reference))
		}
	}
	b.err = errM8StaticPublic
	return nil
}

func (b *m8PublicMemberBuilder) field(f M8PublicFieldDescriptor) []byte {
	typeData := b.descriptor(f.Type)
	if len(typeData) > b.bounds.DescriptorBytes {
		b.err = errM8StaticPublic
		return nil
	}
	raw := b.frame(b.id(f.ID), []byte{f.Type.Kind}, typeData, m8PublicU32(f.MinimumCount), m8PublicU32(f.MaximumCount), m8PublicU64(f.MaximumValueBytes),
		m8PublicU64(f.MaximumFieldBytes), m8PublicBool(f.Indexed), []byte{f.MutationClass}, []byte{f.FreezeAnchor}, m8PublicBool(f.Prohibited))
	if len(raw) > b.bounds.DescriptorBytes {
		b.err = errM8StaticPublic
		return nil
	}
	return raw
}

func (b *m8PublicMemberBuilder) schema(s M8PublicSchemaDescriptor) []byte {
	return b.frame([]byte("DRWA/PUBLIC_DATA_SCHEMA/v1"), b.id(s.Identity.ID), m8PublicU64(s.Identity.Version), b.id(s.ConstructionID), []byte{s.ConstructionKind},
		m8PublicU64(s.MaximumEncodedBytes), m8BuildRows(b, s.Fields, b.bounds.FieldsPerSchema, b.field))
}

func (b *m8PublicMemberBuilder) profile(tag string, p M8PublicProfileDescriptor) []byte {
	return b.frame([]byte(tag), b.id(p.Identity.ID), m8PublicU64(p.Identity.Version), b.id(p.ConstructionID), b.id(p.RuleID), b.id(p.CodecID), m8PublicU64(p.MaximumEncodedBytes))
}

func (b *m8PublicMemberBuilder) registry(d M8StaticPublicData) []byte {
	return b.frame([]byte("DRWA/PUBLIC_DATA_SCHEMA_REGISTRY/v1"), b.id(d.Registry.ID), m8PublicU64(d.Registry.Version),
		m8BuildRows(b, d.Schemas, b.bounds.Schemas, b.schema),
		m8BuildRows(b, d.CommitmentProfiles, b.bounds.CommitmentProfiles, func(p M8PublicProfileDescriptor) []byte { return b.profile("DRWA/PUBLIC_COMMITMENT_PROFILE/v1", p) }),
		m8BuildRows(b, d.ReferenceProfiles, b.bounds.ReferenceProfiles, func(p M8PublicProfileDescriptor) []byte { return b.profile("DRWA/PUBLIC_REFERENCE_PROFILE/v1", p) }),
		m8BuildRows(b, d.CompatibilityEdges, b.bounds.CompatibilityEdges, func(e M8PublicCompatibilityDescriptor) []byte { return b.frame(b.ref(e.From), b.ref(e.To)) }))
}

func (b *m8PublicMemberBuilder) construction(c M8PublicConstructionDescriptor) []byte {
	return b.frame(b.id(c.ID), []byte{c.Kind}, b.id(c.NativeContractID), b.texts(c.ProducerSymbols, b.bounds.SymbolsPerEntry, b.bounds.SymbolBytes),
		b.texts(c.ConsumerSymbols, b.bounds.SymbolsPerEntry, b.bounds.SymbolBytes))
}
func (b *m8PublicMemberBuilder) codecDeclaration(c M8PublicCodecDescriptor) []byte {
	return b.frame(b.id(c.ID), b.id(c.NativeContractID), b.texts(c.OwnerSymbols, b.bounds.SymbolsPerEntry, b.bounds.SymbolBytes))
}

func (b *m8PublicMemberBuilder) parameter(p M8PublicParameterDeclaration) []byte {
	var value []byte
	switch p.Kind {
	case 1:
		value = b.id(string(p.Value))
	case 2:
		if !m8Magnitude(p.Value) {
			b.err = errM8StaticPublic
		}
		value = p.Value
	case 3:
		if len(p.Value) != 1 || p.Value[0] > 1 {
			b.err = errM8StaticPublic
		}
		value = p.Value
	case 4:
		if len(p.Value) != 0 || !m8Ordered(p.IDs, cmp.Compare[string]) {
			b.err = errM8StaticPublic
		}
		value = b.texts(p.IDs, b.bounds.EnumMembers, b.bounds.IDBytes)
	case 5:
		value = p.Value
	default:
		b.err = errM8StaticPublic
	}
	if len(value) > b.bounds.ParameterValueBytes || (p.Kind != 4 && len(p.IDs) != 0) {
		b.err = errM8StaticPublic
	}
	return b.frame(b.id(p.ID), []byte{p.Kind}, value)
}

func (b *m8PublicMemberBuilder) rule(r M8PublicCatalogueRuleDeclaration) []byte {
	if (r.Kind != 8 && r.Kind != 9) || len(r.OwnerSymbols) == 0 || !m8Ordered(r.OwnerSymbols, cmp.Compare[string]) ||
		!m8Ordered(r.Parameters, func(a, c M8PublicParameterDeclaration) int { return cmp.Compare(a.ID, c.ID) }) {
		b.err = errM8StaticPublic
		return nil
	}
	return b.frame(b.id(r.ID), []byte{r.Kind}, b.id(r.NativeContractID), b.texts(r.OwnerSymbols, b.bounds.SymbolsPerEntry, b.bounds.SymbolBytes),
		m8BuildRows(b, r.Parameters, b.bounds.ParametersPerRule, b.parameter))
}
func (b *m8PublicMemberBuilder) catalogue(d M8PublicMemberDeclaration) []byte {
	return b.frame([]byte("DRWA/M8_NORMATIVE_CATALOGUE/v1"), b.id(d.Data.Catalogue.ID), m8PublicU64(d.Data.Catalogue.Version),
		m8BuildRows(b, d.Data.Constructions, b.bounds.Constructions, b.construction),
		m8BuildRows(b, d.Data.Codecs, b.bounds.Codecs, b.codecDeclaration),
		m8BuildRows(b, d.PublicRules, b.bounds.CatalogueRules, b.rule))
}

// ReadM8PublicCatalogueDeclarations supplies the exact typed public-only
// member declarations to a non-operational consumer. It does not provide a
// rule evaluator or inspect the payload of a nonpublic rule.
func ReadM8PublicCatalogueDeclarations(registry, catalogue []byte, bounds M8PublicCatalogueConstructionBounds) (M8PublicMemberDeclaration, error) {
	var out M8PublicMemberDeclaration
	if bounds.ParametersPerRule <= 0 || bounds.ParameterValueBytes <= 0 {
		return out, errM8StaticPublic
	}
	r, err := ConstructM8PublicRegistry(registry, catalogue, bounds.M8PublicRegistryBounds)
	if err != nil {
		return out, err
	}
	reader := m8StaticReader{codec: &registrationRecords{marshaller: &marshal.GogoProtoMarshalizer{}, maxBytes: bounds.CatalogueBytes}, bounds: bounds.M8StaticPublicBounds}
	top, err := reader.tuple(catalogue, 6)
	if err != nil {
		return out, err
	}
	rows, err := reader.rows(top[5], bounds.CatalogueRules, bounds.CatalogueBytes)
	if err != nil {
		return out, err
	}
	out.Data = r.data
	for _, raw := range rows {
		fields, err := reader.tuple(raw, 5)
		if err != nil {
			return M8PublicMemberDeclaration{}, err
		}
		// The public-only construction has no representation of root
		// rule bodies. The caller must select public-only members.
		if len(fields[1]) != 1 || (fields[1][0] != 8 && fields[1][0] != 9) {
			return M8PublicMemberDeclaration{}, errM8StaticPublic
		}
		rule, err := readM8PublicRule(reader, fields, bounds)
		if err != nil {
			return M8PublicMemberDeclaration{}, err
		}
		out.PublicRules = append(out.PublicRules, rule)
	}
	return out, nil
}

func readM8PublicRule(reader m8StaticReader, fields [][]byte, bounds M8PublicCatalogueConstructionBounds) (M8PublicCatalogueRuleDeclaration, error) {
	var rule M8PublicCatalogueRuleDeclaration
	rule.Kind = fields[1][0]
	var err error
	rule.ID, err = m8DescriptorText(fields[0], bounds.IDBytes)
	if err != nil {
		return rule, err
	}
	rule.NativeContractID, err = m8DescriptorText(fields[2], bounds.IDBytes)
	if err != nil {
		return rule, err
	}
	rule.OwnerSymbols, err = reader.texts(fields[3], bounds.SymbolsPerEntry, bounds.SymbolBytes)
	if err != nil || len(rule.OwnerSymbols) == 0 || !m8Ordered(rule.OwnerSymbols, cmp.Compare[string]) {
		return rule, errM8StaticPublic
	}
	rows, err := reader.rows(fields[4], bounds.ParametersPerRule, bounds.CatalogueBytes)
	if err != nil {
		return rule, err
	}
	for _, raw := range rows {
		fields, err := reader.tuple(raw, 3)
		if err != nil {
			return rule, err
		}
		p, err := readM8PublicParameter(reader, fields, bounds)
		if err != nil {
			return rule, err
		}
		rule.Parameters = append(rule.Parameters, p)
	}
	if !m8Ordered(rule.Parameters, func(a, b M8PublicParameterDeclaration) int { return cmp.Compare(a.ID, b.ID) }) {
		return rule, errM8StaticPublic
	}
	return rule, nil
}

func readM8PublicParameter(reader m8StaticReader, fields [][]byte, bounds M8PublicCatalogueConstructionBounds) (M8PublicParameterDeclaration, error) {
	var p M8PublicParameterDeclaration
	var err error
	p.ID, err = m8DescriptorText(fields[0], bounds.IDBytes)
	if err != nil || len(fields[1]) != 1 || len(fields[2]) > bounds.ParameterValueBytes {
		return p, errM8StaticPublic
	}
	p.Kind = fields[1][0]
	value := fields[2]
	switch p.Kind {
	case 1:
		if _, err = m8DescriptorText(value, bounds.IDBytes); err != nil {
			return p, err
		}
	case 2:
		if !m8Magnitude(value) {
			return p, errM8StaticPublic
		}
	case 3:
		if len(value) != 1 || value[0] > 1 {
			return p, errM8StaticPublic
		}
	case 4:
		p.IDs, err = reader.texts(value, bounds.EnumMembers, bounds.IDBytes)
		if err != nil || !m8Ordered(p.IDs, cmp.Compare[string]) {
			return p, errM8StaticPublic
		}
		return p, nil
	case 5:
		// Named semantic identity stays exact opaque public bytes.
	default:
		return p, errM8StaticPublic
	}
	p.Value = value
	return p, nil
}
