package main

import (
	"encoding/hex"
	"encoding/json"

	"github.com/multiversx/mx-chain-go/process/drwa"
)

// drwaStartupPublicDataCandidate is a typed immutable P1 construction
// readback. Detached candidate selections are not a supported release,
// admitted schema, startup input registration or policy binding.
type drwaStartupPublicDataCandidate struct {
	ReleaseDigest, ProfileDigest, RegistryDigest, CatalogueDigest [32]byte
	Data                                                          drwa.M8StaticPublicData
}

// readDRWAStartupPublicDataCandidate is maintained by the existing pinned
// startup member owner. It consumes only the explicitly selected public
// members with external construction bounds, and checks the same
// release/profile identity chain. No new startup record fields are
// installed; the operational loader and native genesis stay unchanged.
func readDRWAStartupPublicDataCandidate(record drwaStartupRecordInput, registry, catalogue drwaStartupMember,
	bounds drwa.M8StaticPublicBounds) (drwaStartupPublicDataCandidate, error) {
	out, registryRaw, catalogueRaw, _, err := readDRWAStartupPublicDataMembers(record, registry, catalogue, bounds)
	if err != nil {
		return out, err
	}
	out.Data, err = drwa.ReadM8StaticPublicData(registryRaw, catalogueRaw, bounds)
	if err != nil {
		return drwaStartupPublicDataCandidate{}, err
	}
	return out, nil
}

// readDRWAStartupPublicDataMembers binds the public members to the existing
// immutable release and profile owner without operating startup or genesis.
func readDRWAStartupPublicDataMembers(record drwaStartupRecordInput, registry, catalogue drwaStartupMember,
	bounds drwa.M8StaticPublicBounds) (drwaStartupPublicDataCandidate, []byte, []byte, []byte, error) {
	var out drwaStartupPublicDataCandidate
	if registry.Bytes <= 0 || catalogue.Bytes <= 0 ||
		registry.Bytes > int64(bounds.RegistryBytes) || catalogue.Bytes > int64(bounds.CatalogueBytes) {
		return out, nil, nil, nil, errDRWAStartupRecord
	}

	profile, profileDigest, err := readDRWAStartupMember(record.Profile)
	if err != nil {
		return out, nil, nil, nil, err
	}
	release, releaseDigest, err := readDRWAStartupMember(record.Release)
	if err != nil {
		return out, nil, nil, nil, err
	}
	if checkDRWAStartupDeclaration(release, "profile_sha256") != nil ||
		checkDRWAStartupDeclaration(profile, "public_schema_registry", "m8_normative_catalogue") != nil {
		return out, nil, nil, nil, errDRWAStartupRecord
	}

	var linked struct {
		ProfileSHA256 string `json:"profile_sha256"`
	}
	if json.Unmarshal(release, &linked) != nil || linked.ProfileSHA256 != hex.EncodeToString(profileDigest[:]) {
		return out, nil, nil, nil, errDRWAStartupRecord
	}
	var references map[string]json.RawMessage
	if json.Unmarshal(profile, &references) != nil ||
		!matchesDRWAPublicDataMember(references["public_schema_registry"], registry) ||
		!matchesDRWAPublicDataMember(references["m8_normative_catalogue"], catalogue) {
		return out, nil, nil, nil, errDRWAStartupRecord
	}

	registryRaw, registryDigest, err := readDRWAStartupMember(registry)
	if err != nil {
		return out, nil, nil, nil, err
	}
	catalogueRaw, catalogueDigest, err := readDRWAStartupMember(catalogue)
	if err != nil {
		return out, nil, nil, nil, err
	}
	return drwaStartupPublicDataCandidate{
		ReleaseDigest: releaseDigest, ProfileDigest: profileDigest,
		RegistryDigest: registryDigest, CatalogueDigest: catalogueDigest,
	}, registryRaw, catalogueRaw, profile, nil
}

func matchesDRWAPublicDataMember(raw json.RawMessage, member drwaStartupMember) bool {
	if checkDRWAStartupDeclaration(raw, "sha256", "bytes") != nil {
		return false
	}
	var members map[string]json.RawMessage
	if json.Unmarshal(raw, &members) != nil || len(members) != 2 {
		return false
	}
	var ref struct {
		SHA256 string `json:"sha256"`
		Bytes  int64  `json:"bytes"`
	}
	if json.Unmarshal(raw, &ref) != nil {
		return false
	}
	return ref.SHA256 == member.SHA256 && ref.Bytes == member.Bytes
}

// readDRWAStartupPublicRegistryCandidate constructs the P1 development
// registry from the exact existing pinned member owner. It cannot make the
// profile an accepted production release or start the node.
func readDRWAStartupPublicRegistryCandidate(record drwaStartupRecordInput, registry, catalogue drwaStartupMember,
	bounds drwa.M8PublicRegistryBounds) (drwaStartupPublicDataCandidate, *drwa.M8PublicRegistry, error) {
	out, registryRaw, catalogueRaw, profile, err := readDRWAStartupPublicDataMembers(record, registry, catalogue, bounds.M8StaticPublicBounds)
	if err != nil {
		return out, nil, err
	}
	selected, err := readM8PublicFormatLimits(profile, bounds)
	if err != nil {
		return drwaStartupPublicDataCandidate{}, nil, err
	}
	reg, err := drwa.ConstructM8PublicRegistry(registryRaw, catalogueRaw, selected)
	if err != nil {
		return drwaStartupPublicDataCandidate{}, nil, err
	}
	return out, reg, nil
}

// readM8PublicFormatLimits uses only the public descriptor subset of P1's
// exact selected profile schedule. The independent preallocation ceilings
// remain authoritative; unselected root/policy values are never interpreted
// here. EnumMembers remains the independent construction-only bound since P1
// names no separate profile schedule parameter for that list.
func readM8PublicFormatLimits(profile []byte, ceiling drwa.M8PublicRegistryBounds) (drwa.M8PublicRegistryBounds, error) {
	var out drwa.M8PublicRegistryBounds
	if checkDRWAStartupDeclaration(profile, "m8_format_limits") != nil {
		return out, errDRWAStartupRecord
	}
	var outer map[string]json.RawMessage
	if json.Unmarshal(profile, &outer) != nil {
		return out, errDRWAStartupRecord
	}
	raw := outer["m8_format_limits"]
	out = ceiling
	slots := []struct {
		name string
		dest *int
	}{
		{"schema_registry_bytes", &out.RegistryBytes}, {"normative_catalogue_bytes", &out.CatalogueBytes},
		{"catalog_constructions", &out.Constructions}, {"catalog_codecs", &out.Codecs}, {"catalog_rules", &out.CatalogueRules}, {"catalog_symbols_per_entry", &out.SymbolsPerEntry},
		{"registry_schemas", &out.Schemas}, {"fields_per_schema", &out.FieldsPerSchema}, {"commitment_profiles", &out.CommitmentProfiles},
		{"reference_profiles", &out.ReferenceProfiles}, {"compatibility_edges", &out.CompatibilityEdges},
		{"descriptor_depth", &out.DescriptorDepth}, {"descriptor_graph_nodes", &out.DescriptorGraphNodes}, {"id_bytes", &out.IDBytes},
		{"field_descriptor_bytes", &out.DescriptorBytes}, {"symbol_bytes", &out.SymbolBytes},
	}
	required := make([]string, 0, len(slots))
	for _, s := range slots {
		required = append(required, s.name)
	}
	if checkDRWAStartupDeclaration(raw, required...) != nil {
		return drwa.M8PublicRegistryBounds{}, errDRWAStartupRecord
	}
	var selected map[string]json.RawMessage
	if json.Unmarshal(raw, &selected) != nil {
		return drwa.M8PublicRegistryBounds{}, errDRWAStartupRecord
	}
	for _, s := range slots {
		var n int
		if json.Unmarshal(selected[s.name], &n) != nil || n <= 0 || n > *s.dest {
			return drwa.M8PublicRegistryBounds{}, errDRWAStartupRecord
		}
		*s.dest = n
	}
	return out, nil
}

// readDRWAStartupPublicCatalogueCandidate reads the exact selected public-only
// catalogue declaration and its public format bounds. It has no operational
// startup caller and cannot admit a release or its rule semantics.
func readDRWAStartupPublicCatalogueCandidate(record drwaStartupRecordInput, registry, catalogue drwaStartupMember,
	ceiling drwa.M8PublicCatalogueConstructionBounds) (drwaStartupPublicDataCandidate, drwa.M8PublicMemberDeclaration, error) {
	out, registryRaw, catalogueRaw, profile, err := readDRWAStartupPublicDataMembers(record, registry, catalogue, ceiling.M8StaticPublicBounds)
	if err != nil {
		return out, drwa.M8PublicMemberDeclaration{}, err
	}
	selected, err := readM8PublicCatalogueLimits(profile, ceiling)
	if err != nil {
		return drwaStartupPublicDataCandidate{}, drwa.M8PublicMemberDeclaration{}, err
	}
	decl, err := drwa.ReadM8PublicCatalogueDeclarations(registryRaw, catalogueRaw, selected)
	if err != nil {
		return drwaStartupPublicDataCandidate{}, drwa.M8PublicMemberDeclaration{}, err
	}
	out.Data = decl.Data
	return out, decl, nil
}

func readM8PublicCatalogueLimits(profile []byte, ceiling drwa.M8PublicCatalogueConstructionBounds) (drwa.M8PublicCatalogueConstructionBounds, error) {
	var out drwa.M8PublicCatalogueConstructionBounds
	selected, err := readM8PublicFormatLimits(profile, ceiling.M8PublicRegistryBounds)
	if err != nil {
		return out, err
	}
	var outer map[string]json.RawMessage
	// readM8PublicFormatLimits already checks the same exact profile and
	// non-aliased enclosing declaration.
	if json.Unmarshal(profile, &outer) != nil {
		return out, errDRWAStartupRecord
	}
	raw := outer["m8_format_limits"]
	if checkDRWAStartupDeclaration(raw, "catalog_parameters_per_rule", "parameter_value_bytes") != nil {
		return out, errDRWAStartupRecord
	}
	var limits struct {
		ParametersPerRule   int `json:"catalog_parameters_per_rule"`
		ParameterValueBytes int `json:"parameter_value_bytes"`
	}
	if json.Unmarshal(raw, &limits) != nil || limits.ParametersPerRule <= 0 || limits.ParametersPerRule > ceiling.ParametersPerRule ||
		limits.ParameterValueBytes <= 0 || limits.ParameterValueBytes > ceiling.ParameterValueBytes {
		return out, errDRWAStartupRecord
	}
	return drwa.M8PublicCatalogueConstructionBounds{M8PublicRegistryBounds: selected, ParametersPerRule: limits.ParametersPerRule, ParameterValueBytes: limits.ParameterValueBytes}, nil
}
