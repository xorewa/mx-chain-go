package d16qualification

import (
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
)

// FreshInventorySchema v2 replaces the single technical-root "no writer"
// census of v1 with separate writer-code and writer-installation censuses.
const FreshInventorySchema = "drwa-d16-fresh-inventory-disposition-v2"

// FreshInventoryDisposition has the same closed ten class fields as the
// native public observation. Its values are declared owner evidence, not
// authenticated origin, admission, path selection or a live-state count.
type FreshInventoryDisposition struct {
	Schema                string                `json:"schema"`
	ManifestSHA256        string                `json:"manifest_sha256"`
	NativePackageSHA256   string                `json:"native_package_sha256"`
	NodeCommit            string                `json:"node_commit"`
	NodeTree              string                `json:"node_tree"`
	DeployCommit          string                `json:"deploy_commit"`
	RequiredRoles         uint64                `json:"required_roles"`
	Classes               Classes               `json:"classes"`
	AuthorityVersionParts AuthorityVersionParts `json:"authority_version_parts"`
	AllClassesDeclared    bool                  `json:"all_classes_declared"`
}

// AuthorityVersionParts preserves the distinction between the observed
// programme authority owners and the canonical technical-root effectivity,
// whose writer code is present in the candidate but is not installed.
// Writer code presence and installation are reported separately; neither
// is a count, and technical-root effectivity stays unavailable, never zero.
type AuthorityVersionParts struct {
	ProgrammeVersions               Count        `json:"programme_authority_versions"`
	TechnicalRootEffectivity        Count        `json:"technical_root_effectivity"`
	TechnicalRootWriterCode         WriterCensus `json:"technical_root_writer_code_census"`
	TechnicalRootWriterInstallation WriterCensus `json:"technical_root_writer_installation_census"`
}

// WriterCensus is a static candidate source census, not a runtime state read.
// Each command excludes test-only suppliers; its exact output digest is
// re-executed against the source tree by the package tests.
type WriterCensus struct {
	Command      string `json:"command"`
	OutputSHA256 string `json:"output_sha256"`
	Result       string `json:"result"`
	DueRow       string `json:"due_row"`
}

const (
	technicalRootWriterCodePresent   = "writer code present"
	technicalRootWriterNotInstalled  = "writer not installed; not reachable from a production path"
	technicalRootEffectivityNotReady = "canonical_technical_root_effectivity_writer_not_installed"
)

// technicalRootWriterCode lists every account-storage write of the SP2-56
// native root owners (RootNativeWriter, RootNativeReplicaWriter,
// RootNativeAckCredit, RootGasPhaseOwner). The package tests locate every
// production technical-root record writer by the record types it persists,
// independently of names, and refuse one outside this census.
var technicalRootWriterCode = WriterCensus{
	Command:      "git grep -E 'SaveKeyValue\\(' -- 'process/drwa/root*.go' ':!*_test.go'",
	OutputSHA256: "87d2288a21e5a60cfa30e163890258a0e03bfa50e68b580321d3d63d6da84431",
	Result:       technicalRootWriterCodePresent,
	DueRow:       "SP2-56",
}

// technicalRootWriterInstallation uses the SP2-56 root writer installation
// census pattern: every constructor call, literal, install, attach and bind
// site, including the convergence root-writer attach and its owner binding.
// Its output has only declarations, the owners' own compositions and the
// factory install and bind hooks, whose attach methods have no production
// caller.
// Owner decisions 268 and 324: a changed output requires the D16 re-run.
var technicalRootWriterInstallation = WriterCensus{
	Command:      "git grep -E '" + technicalRootInstallationPattern + "' -- '*.go' ':!*_test.go'",
	OutputSHA256: "e91ba89a7209c8d6ac6dd84e612c109e1535a6393582245ff6dd3ae4c518daa5",
	Result:       technicalRootWriterNotInstalled,
	DueRow:       "SP2-56",
}

const technicalRootInstallationPattern = `NewRoot(NativeWriter|NativeReplicaWriter|GasPhaseOwner|GasPhaseAckOutcome|NativeAckCredit|PaidAckCarrier|NativeReplicaCarrier|StartFundingOwner)\(` +
	`|&Root(NativeWriter|NativeReplicaWriter|GasPhaseOwner|GasPhaseAckOutcome|NativeAckCredit|PaidAckCarrier|NativeReplicaCarrier|StartFundingOwner)\{` +
	`|InstallRoot[A-Za-z]*\(|AttachDRWARoot[A-Za-z]*\(|installDRWARoot[A-Za-z]*\(` +
	`|AttachDRWAConvergenceRootWriter\(|BindAuthenticatedRootWriter\(`

// FreshACKRoleScope is the existing native original root/store owner's
// coverage of canonical ACK applications and their retained evidence. The
// metachain role includes the distinct convergence/emergency credit owners.
// Execution roles include local bootstrap, lifecycle, convergence, plane
// and registration application sources. Credits, witness references and
// retained proof are not summed as additional canonical applications.
func FreshACKRoleScope(shard uint32) ClassScopeCount {
	owner, scope := "BootstrapState_LifecycleSeal_ConvergenceHost_networkPlaneCodec", "native_local_canonical_ACK_applications_and_retention"
	if shard == core.MetachainShardId {
		owner, scope = "convergenceRecords_emergencyReplication_ConvergenceHost", "native_metachain_canonical_ACK_sources_and_retention"
	}
	return ObservedScope("ACKs", owner, scope, "canonical_ack_records", shard, "account_root",
		"complete_empty_native_accounts_trie_and_original_store", 0)
}

func unavailableFresh(reason string) Count { return Count{Availability: "unavailable", Reason: reason} }

// scopeExactlyOnce reads only public count metadata. Distinct owner proof
// rows are required, never synthesized from a class label or directory count.
func scopeExactlyOnce(scopes []ClassScopeCount, expected ClassScopeCount) bool {
	matches := 0
	for _, scope := range scopes {
		if sameFreshScope(scope, expected) {
			matches++
		}
	}
	return matches == 1
}

func freshACKCoverage(pair freshOwnerRolePair) (uint32, Count, bool) {
	if !freshOriginalRole(pair) {
		return 0, Count{}, false
	}
	var shard uint32
	var observed Count
	joined, ackScopes := 0, 0
	for _, scope := range pair.account.ClassScopes {
		if scope.ClassID == "ACKs" {
			ackScopes++
		}
		if sameFreshScope(scope, FreshACKRoleScope(scope.ShardID)) {
			shard, observed = scope.ShardID, scope.Count
			joined++
		}
	}
	if joined != 1 {
		return 0, Count{}, false
	}
	if shard != core.MetachainShardId {
		return shard, observed, ackScopes == 1
	}
	credits := ObservedScope("ACKs", "convergenceRecords", "native_metachain_convergence_ACK_credits", "credited_entries", shard,
		"account_root", "complete_empty_native_accounts_trie", 0)
	proofs := ObservedScope("ACKs", "emergencyReplication", "native_retained_emergency_ACK_proof_entries", "credited_proof_entries", shard,
		"account_root", "complete_empty_native_accounts_trie", 0)
	return shard, observed, ackScopes == 3 &&
		scopeExactlyOnce(pair.account.ClassScopes, credits) && scopeExactlyOnce(pair.account.ClassScopes, proofs)
}

// markFreshShard tracks the approved three execution domains and metachain;
// duplicates provide corroborating coverage, not additional record counts.
func markFreshShard(coverage *[4]bool, shard uint32) bool {
	if shard == core.MetachainShardId {
		coverage[3] = true
		return true
	}
	if shard >= 3 {
		return false
	}
	coverage[shard] = true
	return true
}

func allFreshShards(coverage [4]bool) bool {
	return coverage[0] && coverage[1] && coverage[2] && coverage[3]
}

func freshACKs(manifest packageManifest, pairs map[string]freshOwnerRolePair) Count {
	unknown := unavailableFresh("complete_fresh_ack_owner_join_unavailable")
	var coverage [4]bool
	var canonical Count
	for _, role := range manifest.Roles {
		pair := pairs[role.ID]
		shard, observed, complete := freshACKCoverage(pair)
		if !complete || !markFreshShard(&coverage, shard) {
			return unknown
		}
		if !freshDeclaredClass(pair, shard, "ACKs", true) {
			if !freshRetentionInstallation(pair, shard) {
				return unavailableFresh("complete_fresh_ack_retention_installation_unavailable")
			}
			return unavailableFresh("complete_fresh_ack_origin_ownership_unavailable")
		}
		// Every canonical source domain has an observed empty set.
		// Retain that representation, never sum credits or witnesses.
		canonical = observed
	}
	if !allFreshShards(coverage) {
		return unknown
	}
	return canonical
}

// freshRoleShard derives the native owner's actual shard from its complete
// public account scopes, not manifest naming/order or a new nomination.
// This identifies the role; it is not evidence of class completeness.
func freshRoleShard(pair freshOwnerRolePair) (uint32, bool) {
	if !freshOriginalRole(pair) {
		return 0, false
	}
	var shard uint32
	found := false
	for _, scope := range pair.account.ClassScopes {
		if scope.RootField != "account_root" || !scope.Complete || !isObservedZero(&scope.Count) {
			continue
		}
		if found && shard != scope.ShardID {
			return 0, false
		}
		shard, found = scope.ShardID, true
	}
	return shard, found
}

// These are the already implemented canonical metachain class declarations,
// not new counts. The complete original role roster identifies every meta
// source; no execution projections contribute to the canonical total.
func freshIntentsFromMeta(o *Observation) bool {
	shard := core.MetachainShardId
	body := ObservedScope("intents", "registrationRecords", "native_metachain_bootstrap_intents", "intent_records", shard,
		"account_root", "complete_empty_native_accounts_trie", 0)
	association := ObservedScope("intents", "registrationRecords", "native_metachain_retained_intent_associations", "association_records", shard,
		"account_root", "complete_empty_native_accounts_trie", 0)
	return isObservedZero(&o.Classes.Intents) && scopeExactlyOnce(o.ClassScopes, body) && scopeExactlyOnce(o.ClassScopes, association)
}

func freshCreationFromMeta(o *Observation) bool {
	shard := core.MetachainShardId
	if !isObservedZero(&o.Classes.ImmutableCreation) {
		return false
	}
	for _, scope := range []ClassScopeCount{
		ObservedScope("immutable_creation_properties", "RegistryRegistration", "native_registered_regulated_token_property_subjects",
			"registered_token_subjects", shard, "account_root", "complete_empty_native_accounts_trie", 0),
		ObservedScope("immutable_creation_properties", "registrationRecords", "native_metachain_intent_creation_commitment_bodies",
			"intent_body_records", shard, "account_root", "complete_empty_native_accounts_trie", 0),
		ObservedScope("immutable_creation_properties", "registrationRecords", "native_metachain_registered_creation_associations",
			"association_records", shard, "account_root", "complete_empty_native_accounts_trie", 0),
	} {
		if !scopeExactlyOnce(o.ClassScopes, scope) {
			return false
		}
	}
	for _, family := range []string{core.FungibleESDT, core.NonFungibleESDTv2, core.SemiFungibleESDT,
		core.MetaESDT, core.DynamicNFTESDT, core.DynamicSFTESDT, core.DynamicMetaESDT} {
		scope := ObservedScope("immutable_creation_properties", "esdt", "native_metachain_esdt_creation_definition_"+family,
			"token_definition_records", shard, "account_root", "complete_empty_native_accounts_trie", 0)
		if !scopeExactlyOnce(o.ClassScopes, scope) {
			return false
		}
	}
	return true
}

// Account scope presence selects which roles have a local projection.
// The declaration must still match all sources (including any extra origin).
func hasAccountClassScope(o *Observation, class string) bool {
	for _, scope := range o.ClassScopes {
		if scope.ClassID == class && scope.RootField == "account_root" {
			return true
		}
	}
	return false
}

func freshMetaClasses(manifest packageManifest, pairs map[string]freshOwnerRolePair) (Count, Count) {
	intentUnknown := unavailableFresh("complete_fresh_intent_owner_join_unavailable")
	creationUnknown := unavailableFresh("complete_fresh_creation_owner_join_unavailable")
	intents, creation := intentUnknown, creationUnknown
	intentsComplete, creationComplete := true, true
	var coverage [4]bool
	for _, role := range manifest.Roles {
		pair := pairs[role.ID]
		shard, complete := freshRoleShard(pair)
		if !complete || !markFreshShard(&coverage, shard) {
			return intentUnknown, creationUnknown
		}
		// Check declared origins in every role, including projections on
		// execution shards; their records are not added to canonical totals.
		if !freshDeclaredClass(pair, shard, "intents", shard == core.MetachainShardId || hasAccountClassScope(pair.account, "intents")) {
			intentsComplete = false
		}
		if !freshDeclaredClass(pair, shard, "immutable_creation_properties", shard == core.MetachainShardId || hasAccountClassScope(pair.account, "immutable_creation_properties")) {
			creationComplete = false
		}
		if shard != core.MetachainShardId {
			continue
		}
		if freshIntentsFromMeta(pair.account) {
			intents = pair.account.Classes.Intents
		} else {
			intentsComplete = false
		}
		if freshCreationFromMeta(pair.account) {
			creation = pair.account.Classes.ImmutableCreation
		} else {
			creationComplete = false
		}
	}
	if !allFreshShards(coverage) {
		return intentUnknown, creationUnknown
	}
	if !intentsComplete {
		intents = intentUnknown
	}
	if !creationComplete {
		creation = creationUnknown
	}
	return intents, creation
}

func allFreshClassesDeclared(c Classes) bool {
	for _, count := range []Count{c.Intents, c.CEBs, c.AuthorityVersions, c.ImmutableCreation, c.PendingWork,
		c.Restrictions, c.ACKs, c.Replay, c.ParserReferences, c.ContinuationEntitlements} {
		if !isObservedZero(&count) {
			return false
		}
	}
	return true
}

// FreshInventoryFromOwners is the stable, single ten-class declaration. It
// reuses the existing class-specific native joins and their actual counts.
// Missing source owners remain explicitly unavailable; no origin is inferred.
func FreshInventoryFromOwners(raw []byte, expectedManifest, expectedNative string, observations []Observation) (FreshInventoryDisposition, error) {
	manifest, pairs, err := freshOwnerPairs(raw, expectedManifest, expectedNative, observations, true,
		errors.New("D16 fresh inventory owner binding unavailable"))
	if err != nil {
		return FreshInventoryDisposition{}, err
	}
	classes := unobservedClasses()
	// Programme authority sets and retained purpose versions have native
	// observations, but the distinct canonical technical-root effectivity
	// writer owed by SP2-56 is present in source and not installed, and no
	// native observation reads its records. Their counts cannot establish
	// the complete authority/threshold class.
	classes.AuthorityVersions = unavailableFresh(technicalRootEffectivityNotReady)
	classes.PendingWork = freshEmptyOwnerClass(manifest, pairs, "pending_work", pendingWorkScopes)
	classes.Replay = freshEmptyOwnerClass(manifest, pairs, "replay", replayScopes)
	classes.ParserReferences = freshEmptyOwnerClass(manifest, pairs, "parser_references", parserReferenceScopes)
	classes.ContinuationEntitlements = freshEmptyOwnerClass(manifest, pairs, "continuation_entitlements", continuationScopes)
	classes.Intents, classes.ImmutableCreation = freshMetaClasses(manifest, pairs)
	classes.CEBs = freshCEBDisposition(manifest, pairs, expectedManifest, expectedNative).DeclaredCanonicalVersions
	classes.Restrictions = freshRestrictionDisposition(manifest, pairs, expectedManifest, expectedNative).DeclaredCanonicalRestrictions
	classes.ACKs = freshACKs(manifest, pairs)
	return FreshInventoryDisposition{
		Schema: FreshInventorySchema, ManifestSHA256: expectedManifest, NativePackageSHA256: expectedNative,
		NodeCommit: manifest.Node.Commit, NodeTree: manifest.Node.Tree, DeployCommit: manifest.FrozenOperator.DeployCommit,
		RequiredRoles: uint64(len(manifest.Roles)), Classes: classes, AllClassesDeclared: allFreshClassesDeclared(classes),
		AuthorityVersionParts: AuthorityVersionParts{
			ProgrammeVersions:               freshEmptyOwnerClass(manifest, pairs, "authority_versions_and_threshold_effectivity", programmeAuthorityScopes),
			TechnicalRootEffectivity:        classes.AuthorityVersions,
			TechnicalRootWriterCode:         technicalRootWriterCode,
			TechnicalRootWriterInstallation: technicalRootWriterInstallation,
		},
	}, nil
}
