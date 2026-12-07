//go:build drwa_d16_qualification

package drwa

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
)

// This is the detached Decision222 proposal document, not a consensus format,
// genesis input, roster enrollment or an authority/schema registry loader.
type m8PreparationDocument struct {
	Format       string             `json:"fixture_format"`
	Disposition  string             `json:"disposition"`
	Decision     uint64             `json:"owner_decision"`
	SourceLocks  map[string]string  `json:"source_locks"`
	RootSets     []m8RootSet        `json:"root_sets"`
	Ceremonies   []m8Ceremony       `json:"root_ceremonies"`
	RecoveryLoss string             `json:"recovery_authority_loss"`
	Profile      m8Profile          `json:"public_data_schema_profile"`
	Reference    m8ReferenceCheck   `json:"detached_profile_reference_check"`
	Unresolved   map[string]*string `json:"unresolved_native_bindings"`
}

type m8RootSet struct {
	Lineage   string `json:"lineage"`
	ID        string `json:"fixture_set_id"`
	Version   uint64 `json:"proposed_version"`
	Threshold uint64 `json:"proposed_threshold"`
	Purpose   string `json:"technical_purpose"`
	Members   []struct {
		Handle string `json:"handle"`
		Cold   bool   `json:"cold_label"`
	} `json:"members"`
}

type m8Ceremony struct {
	Lineage        string   `json:"lineage"`
	Mode           string   `json:"mode"`
	Authorities    []string `json:"current_authorities"`
	Schedule       string   `json:"schedule_class"`
	Successor      bool     `json:"successor_control_proof"`
	Proposal       bool     `json:"public_proposal_commitment"`
	Constitutional bool     `json:"constitutional_release_evidence"`
}

type m8Profile struct {
	Reference            string     `json:"fixture_profile_reference"`
	Version              uint64     `json:"proposed_version"`
	Scope                string     `json:"scope"`
	Schemas              []m8Schema `json:"schemas"`
	CompatibilityEdges   []string   `json:"compatibility_edges"`
	ProhibitedCategories []string   `json:"prohibited_categories"`
}

type m8Schema struct {
	ID                 string    `json:"id"`
	Version            uint64    `json:"proposed_version"`
	Construction       string    `json:"construction"`
	MaxFields          uint64    `json:"maximum_fields"`
	UnlistedProhibited bool      `json:"unlisted_fields_prohibited"`
	Fields             []m8Field `json:"fields"`
	Commitments        []string  `json:"permitted_commitments"`
	URIShapes          []string  `json:"permitted_uri_shapes"`
}

type m8Field struct {
	ID          string   `json:"id"`
	Type        string   `json:"type"`
	MaxBytes    uint64   `json:"maximum_bytes"`
	MaxCount    uint64   `json:"maximum_count"`
	Indexed     bool     `json:"indexed"`
	Mutation    string   `json:"mutation_class"`
	Prohibited  bool     `json:"prohibited"`
	Enum        []string `json:"enum_values"`
	MaxUnsigned *uint64  `json:"maximum_unsigned"`
}

type m8ReferenceCheck struct {
	Authority   string `json:"authority_bundle_digest_hex"`
	Creation    string `json:"creation_profile_value"`
	Network     string `json:"network_profile_value"`
	RecordBound int    `json:"record_bound_bytes"`
	Expected    string `json:"expected_reference_commitment_hex"`
}

var errM8Preparation = errors.New("M8 detached proposed fixture unavailable")

// M8PreparationReadback records only detached document semantics. No field
// is canonical native genesis state or evidence of an installed authority.
type M8PreparationReadback struct {
	FixtureSHA256                  string
	RootCounts                     map[RootLineage]uint64
	ProposedThresholds             map[RootLineage]uint64
	RootCeremoniesMatched          uint64
	ProposedProfileReference       string
	ProposedSchemaCount            uint64
	DetachedReferenceCommitmentHex string
}

var m8Lineages = map[string]RootLineage{
	"DrwaAuthAdmin":                RootDrwaAuthAdmin,
	"Recovery Authority":           RootRecoveryAuthority,
	"Network Governance Authority": RootNetworkGovernance,
}
var m8Modes = map[string]RootSuccessionMode{
	"normal_rotation":           RootNormalRotation,
	"recovery_rotation":         RootRecoveryRotation,
	"constitutional_succession": RootConstitutionalSuccession,
}
var m8Schedules = map[string]RootTimelockClass{
	"root_rotation":      RootRotationTimelock,
	"root_recovery":      RootRecoveryTimelock,
	"cold_root_rotation": RootColdRotationTimelock,
	"release_activation": RootReleaseActivation,
}

// ReadM8SyntheticPreparation checks the exact proposed source artifact with
// the existing logical root owner and existing opaque bootstrap reference
// owner. It cannot install it or turn it into a selected native genesis input.
func ReadM8SyntheticPreparation(raw []byte, expectedSHA256 string) (M8PreparationReadback, error) {
	digest := sha256.Sum256(raw)
	if expectedSHA256 != hex.EncodeToString(digest[:]) {
		return M8PreparationReadback{}, errM8Preparation
	}
	var doc m8PreparationDocument
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&doc) != nil || dec.Decode(new(any)) != io.EOF ||
		doc.Format != "sp210-m8-synthetic-preparation-v1" ||
		doc.Disposition != "PROPOSED-FOR-EXACT-OWNER-ACCEPTANCE" || doc.Decision != 222 ||
		doc.RecoveryLoss != "BASE_CHAIN_CONSTITUTION_ONLY_NO_SECOND_DRWA_RECOVERY_KEY" ||
		len(doc.Unresolved) != 7 {
		return M8PreparationReadback{}, errM8Preparation
	}
	for _, selected := range doc.Unresolved {
		if selected != nil {
			return M8PreparationReadback{}, errM8Preparation
		}
	}
	counts, thresholds, err := m8RootReadback(doc.RootSets)
	if err != nil {
		return M8PreparationReadback{}, err
	}
	ceremonies, err := m8CeremonyReadback(doc.Ceremonies)
	if err != nil {
		return M8PreparationReadback{}, err
	}
	if err = m8ProfileShape(doc.Profile); err != nil {
		return M8PreparationReadback{}, err
	}
	commitment, err := m8ReferenceReadback(doc.Profile.Reference, doc.Reference)
	if err != nil {
		return M8PreparationReadback{}, err
	}
	return M8PreparationReadback{
		FixtureSHA256: expectedSHA256, RootCounts: counts, ProposedThresholds: thresholds,
		RootCeremoniesMatched: ceremonies, ProposedProfileReference: doc.Profile.Reference,
		ProposedSchemaCount: uint64(len(doc.Profile.Schemas)), DetachedReferenceCommitmentHex: commitment,
	}, nil
}

// These are symbolic counts, not an authority threshold validator. The
// distinct technical-root threshold rules are not selected by this fixture.
func m8RootReadback(roots []m8RootSet) (map[RootLineage]uint64, map[RootLineage]uint64, error) {
	counts, thresholds := make(map[RootLineage]uint64), make(map[RootLineage]uint64)
	handles, sets := make(map[string]bool), make(map[string]bool)
	for _, root := range roots {
		lineage := m8Lineages[root.Lineage]
		n := uint64(len(root.Members))
		if !lineage.valid() || counts[lineage] != 0 || root.Version == 0 || root.Threshold == 0 ||
			root.Threshold > n || root.Purpose == "" || !strings.HasPrefix(root.ID, "m8-fixture-") || sets[root.ID] {
			return nil, nil, errM8Preparation
		}
		sets[root.ID] = true
		for _, member := range root.Members {
			if !strings.HasPrefix(member.Handle, "m8-fixture-") || handles[member.Handle] ||
				member.Cold != (lineage == RootRecoveryAuthority) {
				return nil, nil, errM8Preparation
			}
			handles[member.Handle] = true
		}
		counts[lineage], thresholds[lineage] = n, root.Threshold
	}
	if len(counts) != len(m8Lineages) {
		return nil, nil, errM8Preparation
	}
	return counts, thresholds, nil
}

func m8CeremonyReadback(ceremonies []m8Ceremony) (uint64, error) {
	seen := make(map[[2]uint8]bool)
	for _, ceremony := range ceremonies {
		lineage, mode := m8Lineages[ceremony.Lineage], m8Modes[ceremony.Mode]
		key := [2]uint8{uint8(lineage), uint8(mode)}
		owner, err := DescribeRootSuccession(lineage, mode)
		if err != nil || seen[key] {
			return 0, errM8Preparation
		}
		seen[key] = true
		authorities := make([]RootLineage, len(ceremony.Authorities))
		for i, authority := range ceremony.Authorities {
			authorities[i] = m8Lineages[authority]
		}
		if !slices.Equal(authorities, owner.CurrentAuthorities) || m8Schedules[ceremony.Schedule] != owner.Schedule ||
			ceremony.Successor != owner.SuccessorControlProof || ceremony.Proposal != owner.PublicProposalCommitment ||
			ceremony.Constitutional != owner.ConstitutionalReleaseEvidence {
			return 0, errM8Preparation
		}
	}
	if len(seen) != 4 {
		return 0, errM8Preparation
	}
	return uint64(len(seen)), nil
}

// This shape check is only for the narrow proposal, never the normative
// metadata/schema validator or the complete release's public schema registry.
func m8ProfileShape(profile m8Profile) error {
	if profile.Reference == "" || profile.Version == 0 ||
		profile.Scope != "DETACHED-SYNTHETIC-METADATA-AND-COARSE-DENIAL-ONLY" ||
		len(profile.Schemas) != 2 || len(profile.CompatibilityEdges) != 0 || len(profile.ProhibitedCategories) == 0 {
		return errM8Preparation
	}
	schemas := make(map[string]bool)
	for _, schema := range profile.Schemas {
		if schema.ID == "" || schema.Version == 0 || schema.Construction == "" || schemas[schema.ID] ||
			!schema.UnlistedProhibited || schema.MaxFields != uint64(len(schema.Fields)) ||
			len(schema.Fields) == 0 || len(schema.Commitments) != 0 || len(schema.URIShapes) != 0 {
			return errM8Preparation
		}
		schemas[schema.ID] = true
		fields := make(map[string]bool)
		for _, field := range schema.Fields {
			if fields[field.ID] || !m8FieldShape(field) {
				return errM8Preparation
			}
			fields[field.ID] = true
		}
	}
	return nil
}

func m8FieldShape(field m8Field) bool {
	if field.ID == "" || field.MaxBytes == 0 || field.MaxCount != 1 || field.Indexed || field.Prohibited ||
		(field.Mutation != "IMMUTABLE" && field.Mutation != "PROGRAM_ADMIN_MUTABLE") {
		return false
	}
	switch field.Type {
	case "closed_enum":
		if len(field.Enum) == 0 || field.MaxUnsigned != nil {
			return false
		}
		for _, value := range field.Enum {
			if value == "" || uint64(len(value)) > field.MaxBytes {
				return false
			}
		}
		return true
	case "uint64":
		return field.MaxBytes == 8 && field.MaxUnsigned != nil && len(field.Enum) == 0
	default:
		return false
	}
}

// Invoke the existing native reference commitment precisely as Decision76
// permits: the fixture reference is committed as given, NOT content-verified.
// The detached codec holds no state owner and does not perform any write.
func m8ReferenceReadback(reference string, check m8ReferenceCheck) (string, error) {
	authority, err := hex.DecodeString(check.Authority)
	if err != nil || check.RecordBound <= 0 || check.Creation == "" || check.Network == "" {
		return "", errM8Preparation
	}
	records := &registrationRecords{
		marshaller: &marshal.GogoProtoMarshalizer{}, hasher: blake2b.NewBlake2b(), maxBytes: check.RecordBound,
	}
	observed, err := bootstrapDependencyCommitment(records, authority, []byte(check.Creation), []byte(reference), []byte(check.Network))
	if err != nil || hex.EncodeToString(observed) != check.Expected {
		return "", errM8Preparation
	}
	return hex.EncodeToString(observed), nil
}
