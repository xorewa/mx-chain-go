// Package d16qualification encodes only aggregate observations made by the
// existing native owner. It does not acquire state, grant admission or serve
// an API. A fresh qualification package must bind its local output separately.
package d16qualification

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"strings"

	"github.com/multiversx/mx-chain-go/config"
)

const Schema = "drwa-d16-native-owner-qualification-v1"
const Prefix = "DRWA_D16_QUALIFICATION_V1 "

func validRole(role string) bool {
	var digits string
	switch {
	case strings.HasPrefix(role, "validator"):
		digits = strings.TrimPrefix(role, "validator")
	case strings.HasPrefix(role, "observer"):
		digits = strings.TrimPrefix(role, "observer")
	default:
		return false
	}
	if len(digits) == 0 || len(digits) > 6 {
		return false
	}
	for _, digit := range digits {
		if digit < '0' || digit > '9' {
			return false
		}
	}
	return true
}

// Binding is the native owner's existing immutable startup selection. The
// admitted external package joins this role, startup record, role main config
// and executable pin to its exact manifest/native identity/source tree.
// A manifest cannot be embedded in a binary that is itself a sealed member.
type Binding struct {
	Role                string `json:"role"`
	StartupRecordSHA256 string `json:"startup_record_sha256"`
	MainConfigSHA256    string `json:"main_config_sha256"`
	ReleaseBinarySHA256 string `json:"release_binary_sha256"`
}

// Count distinguishes an actually observed count, including zero, from absence
// of a complete entitled aggregate source.
type Count struct {
	Count        *uint64 `json:"count"`
	Present      *bool   `json:"present"`
	Availability string  `json:"availability"`
	Reason       string  `json:"reason,omitempty"`
}

// Root captures the native value as observed; empty native encoding is
// distinct from an unavailable root. No normalization or guessed zero hash.
type Root struct {
	Hex      *string `json:"hex"`
	Encoding string  `json:"encoding"`
}

// ClassScopeCount is a complete observation of the named owner scope only.
// It is never a claim that every owner of the D16 class was observed.
type ClassScopeCount struct {
	ClassID   string `json:"class_id"`
	Owner     string `json:"native_owner"`
	Scope     string `json:"scope"`
	CountUnit string `json:"count_unit"`
	ShardID   uint32 `json:"shard_id"`
	RootField string `json:"root_field"`
	Basis     string `json:"basis"`
	Complete  bool   `json:"scope_complete"`
	Count     Count  `json:"observation"`
}

// ObservedScope encodes a complete count supplied by its native owner.
func ObservedScope(classID, owner, scope, unit string, shard uint32, rootField, basis string, n uint64) ClassScopeCount {
	return ClassScopeCount{ClassID: classID, Owner: owner, Scope: scope, CountUnit: unit, ShardID: shard,
		RootField: rootField, Basis: basis, Complete: true, Count: *valueCount(n)}
}

// Classes represents whole-class totals. ClassScopes independently reports
// complete counts of named native owner scopes, not global class totals.
type Classes struct {
	Intents                  Count `json:"intents"`
	CEBs                     Count `json:"CEBs"`
	AuthorityVersions        Count `json:"authority_versions_and_threshold_effectivity"`
	ImmutableCreation        Count `json:"immutable_creation_properties"`
	PendingWork              Count `json:"pending_work"`
	Restrictions             Count `json:"restrictions"`
	ACKs                     Count `json:"ACKs"`
	Replay                   Count `json:"replay"`
	ParserReferences         Count `json:"parser_references"`
	ContinuationEntitlements Count `json:"continuation_entitlements"`
}

// MinimumGenesisEvidence projects only the existing public minimum-genesis
// inputs read from the actual committed native metachain owner.
type MinimumGenesisEvidence struct {
	ProfileSHA256           string                 `json:"profile_sha256"`
	ReleaseSHA256           string                 `json:"release_sha256"`
	MaxEverTokens           uint64                 `json:"max_ever_regulated_tokens"`
	RegistryProofBytes      uint64                 `json:"registry_proof_bytes"`
	PublicOperandsMatch     bool                   `json:"public_operands_match"`
	PlaneNormalAtZero       *bool                  `json:"plane_normal_at_zero"`
	LocalMembershipCount    *uint64                `json:"local_membership_count"`
	ActionClassCount        *uint64                `json:"action_class_count"`
	ActionClassesMatch      *bool                  `json:"action_classes_match"`
	ReservedManagerVerified *bool                  `json:"reserved_manager_verified"`
	BudgetLimits            *MinimumBudgetEvidence `json:"budget_limits,omitempty"`
}

type MinimumBudgetEvidence struct {
	Records            uint64 `json:"records"`
	RetainedBytes      uint64 `json:"retained_bytes"`
	NewRecordsPerEpoch uint64 `json:"new_records_per_epoch"`
	MatchesSelection   bool   `json:"matches_selection"`
}

// EffectiveActivationEvidence is the native processing owner's loaded
// configuration observation, not an execution or first enforcement receipt.
type EffectiveActivationEvidence struct {
	EnforcementEpoch           uint32               `json:"enforcement_epoch"`
	SupernovaEpoch             uint32               `json:"supernova_epoch"`
	SupernovaRound             uint64               `json:"supernova_round"`
	RelayedV3Selected          bool                 `json:"relayed_v3_selected"`
	RelayFlags                 []EffectiveEpochFlag `json:"relay_flags"`
	JointPredicateAtCoordinate bool                 `json:"joint_predicate_at_coordinate"`
	ConsumerAcceptsCoordinate  bool                 `json:"consumer_accepts_coordinate"`
	ProcessorV1Supported       bool                 `json:"processor_v1_supported"`
	SCProcessorV2Epoch         uint32               `json:"sc_processor_v2_epoch"`
	SCProcessorV2AtEnforcement bool                 `json:"sc_processor_v2_at_enforcement"`
	HeaderTimeOwnerPredicate   *bool                `json:"header_time_owner_predicate"`
}

// RetainedACKEvidence binds the existing durable retention owner's complete
// canonical envelope digest, not the chain's state root.
type RetainedACKEvidence struct {
	Snapshot *Root
	Scope    ClassScopeCount
}

func RetentionSnapshotDigest(digest [32]byte) *Root { return root(digest[:], false) }

type EffectiveEpochFlag struct {
	Name                 string `json:"name"`
	ActivationEpoch      uint32 `json:"activation_epoch"`
	EnabledAtEnforcement bool   `json:"enabled_at_enforcement"`
	ConfigField          string `json:"config_field"`
}

// Observation contains no account, token, record or state identifiers. The only
// identities are the existing role/configuration binding and public chain hashes.
type Observation struct {
	Schema                  string                            `json:"schema"`
	Phase                   string                            `json:"phase"`
	Binding                 Binding                           `json:"binding"`
	ObservedUnixMS          int64                             `json:"observed_unix_ms"`
	Classes                 Classes                           `json:"classes"`
	ClassScopes             []ClassScopeCount                 `json:"class_scopes,omitempty"`
	OriginalOwnership       *OriginalOwnershipDeclaration     `json:"original_ownership,omitempty"`
	RetentionInstallation   *RetentionInstallationDeclaration `json:"retention_installation,omitempty"`
	MinimumGenesis          *MinimumGenesisEvidence           `json:"minimum_genesis,omitempty"`
	EffectiveActivation     *EffectiveActivationEvidence      `json:"effective_activation,omitempty"`
	RetentionSnapshotSHA256 *Root                             `json:"retention_snapshot_sha256,omitempty"`
	OriginalEntries         *Count                            `json:"original_directory_entries,omitempty"`
	AccountJournal          *Count                            `json:"account_journal_entries,omitempty"`
	AccountRoot             *Root                             `json:"account_root,omitempty"`
	CanonicalGenesis        *Root                             `json:"canonical_genesis_hash,omitempty"`
	CanonicalMetaRoot       *Root                             `json:"canonical_meta_root,omitempty"`
	FinalBlockNonce         *uint64                           `json:"final_block_nonce,omitempty"`
	FinalBlockHash          *Root                             `json:"final_block_hash,omitempty"`
	FinalBlockRoot          *Root                             `json:"final_block_root,omitempty"`
	FinalBlockBasis         string                            `json:"final_block_basis,omitempty"`
	LastExecutedNonce       *uint64                           `json:"last_executed_nonce,omitempty"`
	LastExecutedHash        *Root                             `json:"last_executed_hash,omitempty"`
	LastExecutedRoot        *Root                             `json:"last_executed_root,omitempty"`
	LastExecutedBasis       string                            `json:"last_executed_basis,omitempty"`
}

// NativeBinding projects existing selected startup fields only, never opens a
// file and never uses a path as an emitted role identity.
func NativeBinding(startup *config.DRWAInitialProgrammeStartup, workingDir string) (Binding, bool) {
	if startup == nil || startup.Persisted || startup.SelectedConfiguration == nil {
		return Binding{}, false
	}
	selected := startup.SelectedConfiguration
	role := filepath.Base(workingDir)
	if !validRole(role) || startup.RecordDigest == ([32]byte{}) ||
		selected.RecordDigest != startup.RecordDigest || selected.MainConfigDigest == ([32]byte{}) ||
		!startup.ReleaseBinary.Present() || selected.ReleaseBinary != startup.ReleaseBinary {
		return Binding{}, false
	}
	return Binding{
		Role: role, StartupRecordSHA256: hex.EncodeToString(startup.RecordDigest[:]),
		MainConfigSHA256:    hex.EncodeToString(selected.MainConfigDigest[:]),
		ReleaseBinarySHA256: hex.EncodeToString(startup.ReleaseBinary.Digest[:]),
	}, true
}

func unobservedClasses() Classes {
	return Classes{
		Intents:                  Count{Availability: "unavailable", Reason: "no_entitled_complete_intent_count"},
		CEBs:                     Count{Availability: "unavailable", Reason: "no_entitled_complete_ceb_count"},
		AuthorityVersions:        Count{Availability: "unavailable", Reason: "no_entitled_complete_authority_version_and_effectivity_count"},
		ImmutableCreation:        Count{Availability: "unavailable", Reason: "registry_count_is_not_immutable_creation_inventory"},
		PendingWork:              Count{Availability: "unavailable", Reason: "no_entitled_complete_pending_work_count"},
		Restrictions:             Count{Availability: "unavailable", Reason: "no_entitled_complete_restriction_count"},
		ACKs:                     Count{Availability: "unavailable", Reason: "no_entitled_complete_ack_generation_count"},
		Replay:                   Count{Availability: "unavailable", Reason: "no_entitled_complete_replay_count"},
		ParserReferences:         Count{Availability: "unavailable", Reason: "activation_inventory_is_not_persisted_parser_reference_inventory"},
		ContinuationEntitlements: Count{Availability: "unavailable", Reason: "no_entitled_complete_continuation_entitlement_count"},
	}
}

// ObservationInstant is an already sampled diagnostic timestamp. Its only
// use is encoding qualification evidence; it is not an evaluated-header
// capability, an admission coordinate, or a clock exposed to execution.
type ObservationInstant interface {
	UnixMilli() int64
}

func base(binding Binding, phase string, now ObservationInstant) Observation {
	return Observation{Schema: Schema, Phase: phase, Binding: binding, ObservedUnixMS: now.UnixMilli(), Classes: unobservedClasses()}
}

func valueCount(n uint64) *Count {
	present := n != 0
	return &Count{Count: &n, Present: &present, Availability: "observed"}
}

func root(value []byte, emptyEncodingObserved bool) *Root {
	if len(value) == 0 && emptyEncodingObserved {
		empty := ""
		return &Root{Hex: &empty, Encoding: "native_empty"}
	}
	if len(value) != 32 {
		return &Root{Encoding: "unavailable"}
	}
	encoded := hex.EncodeToString(value)
	return &Root{Hex: &encoded, Encoding: "hex32"}
}

// OriginalStore accepts the already verified native original-store result.
// The existing owner only returns success after the actual directory is empty.
func OriginalStore(binding Binding, now ObservationInstant, entries uint64) Observation {
	o := base(binding, "pre_genesis_original_store", now)
	o.OriginalEntries = valueCount(entries)
	return o
}

// PreGenesis uses the actual account adapter results of the existing owner,
// not directory absence or a derived class count.
func PreGenesis(binding Binding, now ObservationInstant, accountRoot []byte, journalEntries uint64) Observation {
	o := base(binding, "pre_genesis_account", now)
	o.AccountRoot = root(accountRoot, true)
	o.AccountJournal = valueCount(journalEntries)
	return o
}

// CanonicalGenesis consumes the actual validated metachain header values after
// the native identity owner accepted that header.
func CanonicalGenesis(binding Binding, now ObservationInstant, genesisHash, metaRoot []byte) Observation {
	o := base(binding, "canonical_genesis", now)
	o.CanonicalGenesis = root(genesisHash, false)
	o.CanonicalMetaRoot = root(metaRoot, false)
	return o
}

// ChainTuple is one native owner's atomic nonce/hash/root observation.
type ChainTuple struct {
	Nonce      uint64
	Hash, Root []byte
}

// PostStartup reports the final and last-executed tuples supplied by their
// distinct native owner getters. Each getter returns nonce/hash/root together;
// the two calls are independent and may observe different coordinates. An
// executed root never replaces unavailable finality. Neither tuple is guessed
// from the genesis input.
func PostStartup(binding Binding, now ObservationInstant, final, executed ChainTuple) Observation {
	o := base(binding, "post_startup", now)
	o.FinalBlockBasis = "native_final_block_info"
	o.FinalBlockHash = root(final.Hash, false)
	o.FinalBlockRoot = root(final.Root, false)
	if o.FinalBlockHash.Hex != nil && o.FinalBlockRoot.Hex != nil {
		o.FinalBlockNonce = &final.Nonce
	}
	o.LastExecutedBasis = "native_last_executed_block_info"
	o.LastExecutedHash = root(executed.Hash, false)
	o.LastExecutedRoot = root(executed.Root, false)
	if o.LastExecutedHash.Hex != nil && o.LastExecutedRoot.Hex != nil {
		o.LastExecutedNonce = &executed.Nonce
	}
	return o
}

// Write writes one local, count/root-only line. It intentionally has no logger,
// filesystem or network discovery and no effect on native decisions.
func Write(w io.Writer, o Observation) error {
	if w == nil {
		return errors.New("D16 qualification output unavailable")
	}
	m, _ := message(o)
	_, err := io.WriteString(w, m+"\n")
	return err
}

func message(o Observation) (string, error) {
	// Observation has only JSON-safe fields and no custom marshal methods.
	data, _ := json.Marshal(o)
	return Prefix + string(data), nil
}
