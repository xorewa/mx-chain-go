package drwa

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"slices"

	"github.com/multiversx/mx-chain-core-go/marshal"
)

// M8PublicRegistryBounds are supplied by the independent construction
// qualifier. This is not a release schedule or the limit of a protected owner.
type M8PublicRegistryBounds struct {
	M8StaticPublicBounds
	DescriptorDepth, DescriptorGraphNodes int
}

// M8PublicRegistry is a read-only P1 development construct. Its private
// snapshot is created from the selected member bytes, never from caller
// supplied descriptor objects. It grants neither support nor permission.
type M8PublicRegistry struct {
	data                            M8StaticPublicData
	registryDigest, catalogueDigest [32]byte
	schemas                         map[M8PublicReference]int
	constructions                   map[string]M8PublicConstructionDescriptor
	codecs                          map[string]M8PublicCodecDescriptor
	commitments, references         map[M8PublicReference]M8PublicProfileDescriptor
	publicRules                     map[string]uint8
}

func m8RefCmp(a, b M8PublicReference) int {
	if c := cmp.Compare(a.ID, b.ID); c != 0 {
		return c
	}
	return cmp.Compare(a.Version, b.Version)
}

func m8ValidRef(r M8PublicReference) bool { return r.ID != "" && r.Version > 0 }

func m8Ordered[T any](items []T, compare func(T, T) int) bool {
	for i := 1; i < len(items); i++ {
		if compare(items[i-1], items[i]) >= 0 {
			return false
		}
	}
	return true
}

func m8MagnitudeCmp(a, b []byte) int {
	if n := cmp.Compare(len(a), len(b)); n != 0 {
		return n
	}
	return bytes.Compare(a, b)
}

func m8Magnitude(v []byte) bool { return len(v) > 0 && (len(v) == 1 || v[0] != 0) }

// ConstructM8PublicRegistry checks the selected P1 structural representation
// and materializes exact version lookup. There is deliberately no metadata
// mutation, policy evaluator, runtime resolver or supported-release flag.
func ConstructM8PublicRegistry(registry, catalogue []byte, bounds M8PublicRegistryBounds) (*M8PublicRegistry, error) {
	if bounds.DescriptorDepth <= 0 || bounds.DescriptorGraphNodes <= 0 || len(registry) > bounds.RegistryBytes || len(catalogue) > bounds.CatalogueBytes {
		return nil, errM8StaticPublic
	}
	d, err := ReadM8StaticPublicData(bytes.Clone(registry), bytes.Clone(catalogue), bounds.M8StaticPublicBounds)
	if err != nil {
		return nil, err
	}
	publicRules, err := m8PublicRuleIdentities(catalogue, bounds.M8StaticPublicBounds)
	if err != nil {
		return nil, err
	}
	r := &M8PublicRegistry{publicRules: publicRules, data: d, registryDigest: sha256.Sum256(registry), catalogueDigest: sha256.Sum256(catalogue),
		schemas: make(map[M8PublicReference]int), constructions: make(map[string]M8PublicConstructionDescriptor),
		codecs: make(map[string]M8PublicCodecDescriptor), commitments: make(map[M8PublicReference]M8PublicProfileDescriptor),
		references: make(map[M8PublicReference]M8PublicProfileDescriptor)}
	if !r.index() || !r.structure(bounds) {
		return nil, errM8StaticPublic
	}
	return r, nil
}

// m8PublicRuleIdentities projects only kind and ID for declared public
// commitment/reference rules. Parameters, root rules and policies stay opaque;
// the existence of a public declaration is not its native qualification.
func m8PublicRuleIdentities(raw []byte, bounds M8StaticPublicBounds) (map[string]uint8, error) {
	reader := m8StaticReader{codec: &registrationRecords{marshaller: &marshal.GogoProtoMarshalizer{}, maxBytes: bounds.CatalogueBytes}, bounds: bounds}
	top, err := reader.tuple(raw, 6)
	if err != nil {
		return nil, err
	}
	rows, err := reader.rows(top[5], bounds.CatalogueRules, bounds.CatalogueBytes)
	if err != nil {
		return nil, err
	}
	out := make(map[string]uint8)
	previous := ""
	for _, raw := range rows {
		fields, err := reader.tuple(raw, 5)
		if err != nil {
			return nil, err
		}
		// Shared catalogue entries are bounded frames. For nonpublic types,
		// nothing else is interpreted, retained or exported.
		if len(fields[1]) != 1 {
			return nil, errM8StaticPublic
		}
		kind := fields[1][0]
		if kind != 8 && kind != 9 {
			continue
		}
		id, err := m8DescriptorText(fields[0], bounds.IDBytes)
		if err != nil || id <= previous {
			return nil, errM8StaticPublic
		}
		previous = id
		out[id] = kind
	}
	return out, nil
}

func (r *M8PublicRegistry) index() bool {
	d := r.data
	if !m8ValidRef(d.Registry) || !m8ValidRef(d.Catalogue) ||
		!m8Ordered(d.Schemas, func(a, b M8PublicSchemaDescriptor) int { return m8RefCmp(a.Identity, b.Identity) }) ||
		!m8Ordered(d.Constructions, func(a, b M8PublicConstructionDescriptor) int { return cmp.Compare(a.ID, b.ID) }) ||
		!m8Ordered(d.Codecs, func(a, b M8PublicCodecDescriptor) int { return cmp.Compare(a.ID, b.ID) }) {
		return false
	}
	for _, c := range d.Constructions {
		if c.Kind < 1 || c.Kind > 4 || len(c.ProducerSymbols) == 0 || len(c.ConsumerSymbols) == 0 ||
			!m8Ordered(c.ProducerSymbols, cmp.Compare[string]) || !m8Ordered(c.ConsumerSymbols, cmp.Compare[string]) {
			return false
		}
		r.constructions[c.ID] = c
	}
	for _, c := range d.Codecs {
		if len(c.OwnerSymbols) == 0 || !m8Ordered(c.OwnerSymbols, cmp.Compare[string]) {
			return false
		}
		r.codecs[c.ID] = c
	}
	for i, s := range d.Schemas {
		c, ok := r.constructions[s.ConstructionID]
		if !m8ValidRef(s.Identity) || !ok || c.Kind != s.ConstructionKind || s.MaximumEncodedBytes == 0 {
			return false
		}
		r.schemas[s.Identity] = i
	}
	for _, group := range []struct {
		src      []M8PublicProfileDescriptor
		dest     map[M8PublicReference]M8PublicProfileDescriptor
		ruleKind uint8
	}{
		{d.CommitmentProfiles, r.commitments, 8}, {d.ReferenceProfiles, r.references, 9}} {
		if !m8Ordered(group.src, func(a, b M8PublicProfileDescriptor) int { return m8RefCmp(a.Identity, b.Identity) }) {
			return false
		}
		for _, p := range group.src {
			_, hasConstruction := r.constructions[p.ConstructionID]
			_, hasCodec := r.codecs[p.CodecID]
			if !m8ValidRef(p.Identity) || !hasConstruction || !hasCodec || r.publicRules[p.RuleID] != group.ruleKind || p.MaximumEncodedBytes == 0 {
				return false
			}
			group.dest[p.Identity] = p
		}
	}
	return m8Ordered(d.CompatibilityEdges, func(a, b M8PublicCompatibilityDescriptor) int {
		if c := m8RefCmp(a.From, b.From); c != 0 {
			return c
		}
		return m8RefCmp(a.To, b.To)
	})
}

func (r *M8PublicRegistry) structure(bounds M8PublicRegistryBounds) bool {
	if len(r.data.Schemas) > bounds.DescriptorGraphNodes {
		return false
	}
	for _, s := range r.data.Schemas {
		if !m8Ordered(s.Fields, func(a, b M8PublicFieldDescriptor) int { return cmp.Compare(a.ID, b.ID) }) {
			return false
		}
		for _, f := range s.Fields {
			if !r.fieldShape(s, f) {
				return false
			}
		}
	}
	state := make(map[M8PublicReference]uint8, len(r.schemas))
	heights := make(map[M8PublicReference]int, len(r.schemas))
	for _, s := range r.data.Schemas {
		if !r.graph(s.Identity, state, heights, bounds.DescriptorDepth) {
			return false
		}
	}
	for _, e := range r.data.CompatibilityEdges {
		if e.From == e.To {
			return false
		}
		if _, ok := r.schemas[e.From]; !ok {
			return false
		}
		if _, ok := r.schemas[e.To]; !ok {
			return false
		}
	}
	return true
}

func (r *M8PublicRegistry) fieldShape(s M8PublicSchemaDescriptor, f M8PublicFieldDescriptor) bool {
	t := f.Type
	if f.Prohibited {
		return t.Kind == 0 && f.MinimumCount == 0 && f.MaximumCount == 0 && f.MaximumValueBytes == 0 && f.MaximumFieldBytes == 0 && !f.Indexed && f.MutationClass == 0 && f.FreezeAnchor == 0
	}
	if f.MaximumCount == 0 || f.MinimumCount > f.MaximumCount || f.MaximumValueBytes == 0 || f.MaximumFieldBytes < f.MaximumValueBytes || f.MaximumFieldBytes > s.MaximumEncodedBytes ||
		f.MutationClass < 1 || f.MutationClass > 2 || f.FreezeAnchor < 1 || f.FreezeAnchor > 3 {
		return false
	}
	// These are descriptor shape constraints, not mutation authorization.
	if s.ConstructionKind == 1 {
		if (f.MutationClass == 1 && f.FreezeAnchor == 3) || (f.MutationClass == 2 && f.FreezeAnchor != 3) {
			return false
		}
	} else if f.MutationClass != 1 || f.FreezeAnchor != 3 {
		return false
	}
	if _, ok := r.codecs[t.CodecID]; !ok {
		return false
	}
	switch t.Kind {
	case 1:
		return len(t.EnumIDs) > 0 && m8Ordered(t.EnumIDs, cmp.Compare[string])
	case 2:
		return m8Magnitude(t.MinimumMagnitude) && m8Magnitude(t.MaximumMagnitude) && m8MagnitudeCmp(t.MinimumMagnitude, t.MaximumMagnitude) <= 0
	case 3:
		return true
	case 4:
		return t.WidthBytes > 0 && t.WidthBytes <= f.MaximumValueBytes
	case 5:
		if t.Reference == nil {
			return false
		}
		_, ok := r.schemas[*t.Reference]
		return ok
	case 6, 7:
		if t.Reference == nil {
			return false
		}
		profiles := r.commitments
		if t.Kind == 7 {
			profiles = r.references
		}
		p, ok := profiles[*t.Reference]
		return ok && p.ConstructionID == s.ConstructionID && p.CodecID == t.CodecID && p.MaximumEncodedBytes <= f.MaximumValueBytes
	}
	return false
}

// graph verifies the bounded public descriptor dependency graph only. It
// never interprets a descriptor, reference or rule as an operation.
func (r *M8PublicRegistry) graph(id M8PublicReference, state map[M8PublicReference]uint8, heights map[M8PublicReference]int, remaining int) bool {
	if remaining <= 0 || state[id] == 1 {
		return false
	}
	if state[id] == 2 {
		return heights[id] <= remaining
	}
	state[id] = 1
	height := 1
	for _, f := range r.data.Schemas[r.schemas[id]].Fields {
		if f.Type.Kind != 5 {
			continue
		}
		next := *f.Type.Reference
		if !r.graph(next, state, heights, remaining-1) {
			return false
		}
		height = max(height, heights[next]+1)
	}
	state[id] = 2
	heights[id] = height
	return true
}

// M8PublicSchemaReadback is descriptive public data, not native acceptance.
type M8PublicSchemaReadback struct {
	Registry, Catalogue             M8PublicReference
	RegistryDigest, CatalogueDigest [32]byte
	Schema                          M8PublicSchemaDescriptor
	Construction                    M8PublicConstructionDescriptor
}

// SchemaReadback resolves only an exact selected version and supplies a
// detached copy for the ordinary public descriptor consumer.
func (r *M8PublicRegistry) SchemaReadback(id M8PublicReference) (M8PublicSchemaReadback, bool) {
	if r == nil {
		return M8PublicSchemaReadback{}, false
	}
	i, ok := r.schemas[id]
	if !ok {
		return M8PublicSchemaReadback{}, false
	}
	s := r.data.Schemas[i]
	s.Fields = slices.Clone(s.Fields)
	for i := range s.Fields {
		t := &s.Fields[i].Type
		t.EnumIDs = slices.Clone(t.EnumIDs)
		t.MinimumMagnitude = bytes.Clone(t.MinimumMagnitude)
		t.MaximumMagnitude = bytes.Clone(t.MaximumMagnitude)
		if t.Reference != nil {
			copy := *t.Reference
			t.Reference = &copy
		}
	}
	c := r.constructions[s.ConstructionID]
	c.ProducerSymbols = slices.Clone(c.ProducerSymbols)
	c.ConsumerSymbols = slices.Clone(c.ConsumerSymbols)
	return M8PublicSchemaReadback{r.data.Registry, r.data.Catalogue, r.registryDigest, r.catalogueDigest, s, c}, true
}

// M8PublicCompatibilityReadback reports only explicit declared structural
// inclusion. Native semantic/rule qualification is not derived from it.
type M8PublicCompatibilityReadback struct {
	From, To                      M8PublicReference
	Declared, StructuralInclusion bool
}

func (r *M8PublicRegistry) CompatibilityReadback(from, to M8PublicReference) M8PublicCompatibilityReadback {
	out := M8PublicCompatibilityReadback{From: from, To: to}
	if r == nil {
		return out
	}
	for _, e := range r.data.CompatibilityEdges {
		if e.From != from || e.To != to {
			continue
		}
		out.Declared = true
		out.StructuralInclusion = r.includes(from, to, make(map[M8PublicCompatibilityDescriptor]bool))
		break
	}
	return out
}

func (r *M8PublicRegistry) includes(from, to M8PublicReference, memo map[M8PublicCompatibilityDescriptor]bool) bool {
	pair := M8PublicCompatibilityDescriptor{From: from, To: to}
	if v, ok := memo[pair]; ok {
		return v
	}
	a, b := r.data.Schemas[r.schemas[from]], r.data.Schemas[r.schemas[to]]
	if a.ConstructionID != b.ConstructionID || a.ConstructionKind != b.ConstructionKind || a.MaximumEncodedBytes > b.MaximumEncodedBytes {
		return false
	}
	for _, f := range a.Fields {
		if f.Prohibited {
			continue
		}
		i, found := slices.BinarySearchFunc(b.Fields, f.ID, func(x M8PublicFieldDescriptor, id string) int { return cmp.Compare(x.ID, id) })
		if !found || !r.includesField(f, b.Fields[i], memo) {
			return false
		}
	}
	for _, g := range b.Fields {
		if g.Prohibited || g.MinimumCount == 0 {
			continue
		}
		i, found := slices.BinarySearchFunc(a.Fields, g.ID, func(x M8PublicFieldDescriptor, id string) int { return cmp.Compare(x.ID, id) })
		if !found || a.Fields[i].Prohibited {
			return false
		}
	}
	memo[pair] = true
	return true
}

func (r *M8PublicRegistry) includesField(a, b M8PublicFieldDescriptor, memo map[M8PublicCompatibilityDescriptor]bool) bool {
	if b.Prohibited || b.MinimumCount > a.MinimumCount || b.MaximumCount < a.MaximumCount || b.MaximumValueBytes < a.MaximumValueBytes || b.MaximumFieldBytes < a.MaximumFieldBytes ||
		a.Indexed != b.Indexed || a.MutationClass != b.MutationClass || a.FreezeAnchor != b.FreezeAnchor || a.Type.Kind != b.Type.Kind || a.Type.CodecID != b.Type.CodecID {
		return false
	}
	x, y := a.Type, b.Type
	switch x.Kind {
	case 1:
		for _, id := range x.EnumIDs {
			if _, ok := slices.BinarySearch(y.EnumIDs, id); !ok {
				return false
			}
		}
		return true
	case 2:
		return m8MagnitudeCmp(y.MinimumMagnitude, x.MinimumMagnitude) <= 0 && m8MagnitudeCmp(y.MaximumMagnitude, x.MaximumMagnitude) >= 0
	case 3:
		return true
	case 4:
		return x.SemanticTypeID == y.SemanticTypeID && x.WidthBytes == y.WidthBytes
	case 5:
		return r.includes(*x.Reference, *y.Reference, memo)
	case 6, 7:
		return *x.Reference == *y.Reference
	}
	return false
}
