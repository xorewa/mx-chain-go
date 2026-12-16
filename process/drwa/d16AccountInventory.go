package drwa

import (
	"bytes"
	"encoding/hex"
	"reflect"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/drwa/d16qualification"
	"github.com/multiversx/mx-chain-go/state"
)

// D16OriginalAccountInventory is invoked by the successful original-genesis
// accounts owner, on its actual native trie root before any genesis writes.
// A complete explicitly empty native trie contains no system account or child
// data trie's records. Each scope below is wholly inside that native account
// owner as identified by its typed record writer or decoder. A class scope can
// count a subset of a native namespace (for example parser references in
// retained CEB bodies) when the entire containing native namespace is empty.
// The unique canonical BootstrapIntent and immutable token creation definition
// classes are complete on the original metachain owner only with its
// same-runner original-store observation. Other classes retain scope counts.
func D16OriginalAccountInventory(shard uint32, accountRoot []byte, originalStoreEmpty bool) ([]d16qualification.ClassScopeCount, *d16qualification.Count, *d16qualification.Count) {
	if len(accountRoot) != len(common.EmptyTrieHash) || !bytes.Equal(accountRoot, common.EmptyTrieHash) {
		return nil, nil, nil
	}
	var completeIntents, completeCreation *d16qualification.Count
	// Both the native ESDT creator and immutable creation-profile owner
	// support exactly these seven families. The root covers each typed
	// account namespace even before any family record exists.
	creationFamilies := [...]string{core.FungibleESDT, core.NonFungibleESDTv2,
		core.SemiFungibleESDT, core.MetaESDT, core.DynamicNFTESDT, core.DynamicSFTESDT, core.DynamicMetaESDT}
	scopes := []d16qualification.ClassScopeCount{
		d16qualification.ObservedScope("CEBs", "currentLocalDependencies", "native_local_CEB_bodies", "body_records", shard, "account_root", "complete_empty_native_accounts_trie", 0),
		d16qualification.ObservedScope("pending_work", "pendingFinalRecords", "native_pending_final_heads", "head_records", shard, "account_root", "complete_empty_native_accounts_trie", 0),
		d16qualification.ObservedScope("restrictions", "EmergencyHeadOwner", "native_local_emergency_restriction_heads", "restriction_head_records", shard, "account_root", "complete_empty_native_accounts_trie", 0),
		d16qualification.ObservedScope("parser_references", "cebDecoder", "native_retained_CEB_parser_references", "parser_reference_occurrences", shard, "account_root", "complete_empty_native_accounts_trie", 0),
		d16qualification.ObservedScope("CEBs", "LocalDependencyGate", "native_local_current_CEB_pointers", "pointer_records", shard, "account_root", "complete_empty_native_accounts_trie", 0),
		// Both native recovery and requalification write their own local
		// system-account heads, including authenticated shard replicas; the
		// separate retained histories are written by LocalDependencyGate in
		// that same account domain. Each named subset is empty by the explicit
		// complete root, not inferred from the absence of a sampled head.
		d16qualification.ObservedScope("continuation_entitlements", "programmeRecoveryRecords", "native_local_pending_programme_recovery_heads", "pending_head_records", shard, "account_root", "complete_empty_native_accounts_trie", 0),
		d16qualification.ObservedScope("continuation_entitlements", "programmeRecoveryRecords", "native_local_terminal_programme_recovery_heads", "terminal_head_records", shard, "account_root", "complete_empty_native_accounts_trie", 0),
		d16qualification.ObservedScope("continuation_entitlements", "programmeRecoveryRecords", "native_local_retained_programme_recovery_predecessor_history", "history_records", shard, "account_root", "complete_empty_native_accounts_trie", 0),
		d16qualification.ObservedScope("continuation_entitlements", "requalificationRecords", "native_local_unresumed_requalification_action_heads", "unresumed_head_records", shard, "account_root", "complete_empty_native_accounts_trie", 0),
		d16qualification.ObservedScope("continuation_entitlements", "requalificationRecords", "native_local_resumed_requalification_outcome_heads", "resumed_head_records", shard, "account_root", "complete_empty_native_accounts_trie", 0),
		d16qualification.ObservedScope("continuation_entitlements", "requalificationRecords", "native_retained_resumed_requalification_entitlement_history", "resumed_history_records", shard, "account_root", "complete_empty_native_accounts_trie", 0),
	}
	if shard == core.MetachainShardId {
		// All OPEN/CONSUMED/CANCELLED canonical intent records belong to
		// registrationRecords on the metachain system account. The consumed
		// association body is retained in that same account, not a new intent.
		// Shard activation references and historical finality witnesses do not
		// create additional canonical intents. The original store observation
		// also covers retained units beneath the role's original database.
		intents := d16qualification.ObservedScope("intents", "registrationRecords", "native_metachain_bootstrap_intents", "intent_records", shard, "account_root", "complete_empty_native_accounts_trie", 0)
		scopes = append(scopes, intents,
			d16qualification.ObservedScope("intents", "registrationRecords", "native_metachain_retained_intent_associations", "association_records", shard, "account_root", "complete_empty_native_accounts_trie", 0),
			d16qualification.ObservedScope("authority_versions_and_threshold_effectivity", "ProgrammeAuthorityInstallation", "native_installed_programme_authority_sets", "installed_set_records", shard, "account_root", "complete_empty_native_accounts_trie", 0),
			d16qualification.ObservedScope("ACKs", "convergenceRecords", "native_metachain_convergence_ACK_credits", "credited_entries", shard, "account_root", "complete_empty_native_accounts_trie", 0),
			d16qualification.ObservedScope("replay", "governedActionRecords", "native_metachain_governed_action_nonce_counters", "counter_records", shard, "account_root", "complete_empty_native_accounts_trie", 0),
			d16qualification.ObservedScope("authority_versions_and_threshold_effectivity", "scopedAdmissionRecords", "native_retained_authority_purpose_versions", "authority_version_records", shard, "account_root", "complete_empty_native_accounts_trie", 0),
			d16qualification.ObservedScope("immutable_creation_properties", "RegistryRegistration", "native_registered_regulated_token_property_subjects", "registered_token_subjects", shard, "account_root", "complete_empty_native_accounts_trie", 0),
			d16qualification.ObservedScope("restrictions", "emergencyReplication", "native_retained_emergency_restriction_history", "retained_version_records", shard, "account_root", "complete_empty_native_accounts_trie", 0),
			d16qualification.ObservedScope("continuation_entitlements", "ConvergenceHost", "native_consumed_continuation_entitlements", "consumed_entitlement_records", shard, "account_root", "complete_empty_native_accounts_trie", 0),
			d16qualification.ObservedScope("replay", "ConvergenceHost", "native_retained_convergence_creation_receipts", "creation_receipt_records", shard, "account_root", "complete_empty_native_accounts_trie", 0),
			// The canonical GAS action owner retains started work and terminal
			// requalification/recovery outcomes. Convergence independently
			// retains the parent receipt that a successor may reference.
			d16qualification.ObservedScope("pending_work", "governedActionRecords", "native_metachain_pending_governed_action_records", "pending_action_records", shard, "account_root", "complete_empty_native_accounts_trie", 0),
			d16qualification.ObservedScope("continuation_entitlements", "governedActionRecords", "native_metachain_terminal_requalification_and_recovery_actions", "terminal_action_records", shard, "account_root", "complete_empty_native_accounts_trie", 0),
			d16qualification.ObservedScope("continuation_entitlements", "ConvergenceHost", "native_metachain_retained_convergence_parent_receipts", "parent_receipt_records", shard, "account_root", "complete_empty_native_accounts_trie", 0),
			// Epoch reservations and high-water records are persisted by the
			// metachain GAS owner and retain non-reuse across all outcomes.
			d16qualification.ObservedScope("replay", "requalificationRecords", "native_metachain_requalification_epoch_high_water", "high_water_records", shard, "account_root", "complete_empty_native_accounts_trie", 0),
			d16qualification.ObservedScope("replay", "requalificationRecords", "native_metachain_retained_requalification_epoch_reservations", "reservation_records", shard, "account_root", "complete_empty_native_accounts_trie", 0),
			d16qualification.ObservedScope("authority_versions_and_threshold_effectivity", "PrepareInitialProgrammeGenesis", "native_retained_initial_programme_authority_bodies", "appointment_authority_body_records", shard, "account_root", "complete_empty_native_accounts_trie", 0),
			d16qualification.ObservedScope("pending_work", "registrationRecords", "native_bootstrap_deny_activation_records", "bootstrap_deny_records", shard, "account_root", "complete_empty_native_accounts_trie", 0),
			d16qualification.ObservedScope("ACKs", "emergencyReplication", "native_retained_emergency_ACK_proof_entries", "credited_proof_entries", shard, "account_root", "complete_empty_native_accounts_trie", 0),
		)
		// The canonical ESDT definition is stored in the ESDT system
		// contract's own metachain account, not the registry account.
		// registrationRecords independently retains immutable original
		// creation commitments (including unused intents) and registered
		// token/intent associations. These are not registry-size proxies.
		scopes = append(scopes,
			d16qualification.ObservedScope("immutable_creation_properties", "registrationRecords", "native_metachain_intent_creation_commitment_bodies", "intent_body_records", shard, "account_root", "complete_empty_native_accounts_trie", 0),
			d16qualification.ObservedScope("immutable_creation_properties", "registrationRecords", "native_metachain_registered_creation_associations", "association_records", shard, "account_root", "complete_empty_native_accounts_trie", 0),
		)
		for _, family := range creationFamilies {
			scopes = append(scopes, d16qualification.ObservedScope("immutable_creation_properties", "esdt", "native_metachain_esdt_creation_definition_"+family, "token_definition_records", shard, "account_root", "complete_empty_native_accounts_trie", 0))
		}
		if originalStoreEmpty {
			completeIntents = &intents.Count
			// Architecture 4.1: one canonical token definition per regulated
			// identifier, created together with its permanent registry entry and
			// immutable association. The ESDT owner and registration owner are
			// both here in the explicitly complete empty metachain account
			// trie, and the same-runner original store was observed empty.
			// Unconsumed intents, historical proof references, shard type
			// projections and bootstrap receipts are not additional definitions.
			// The whole-class count is the empty canonical definition set,
			// not a sum of family, registry, association or replica scopes.
			zero, present := uint64(0), false
			completeCreation = &d16qualification.Count{Count: &zero, Present: &present, Availability: "observed"}
		}
	} else {
		scopes = append(scopes,
			// The registry settlement owner is installed only in the shard
			// block processor, and persists both keys in its local account.
			d16qualification.ObservedScope("pending_work", "registrySettlement", "native_local_pending_registry_ordinals", "pending_ordinal_records", shard, "account_root", "complete_empty_native_accounts_trie", 0),
			d16qualification.ObservedScope("replay", "registrySettlement", "native_local_registry_non_reuse_anchors", "non_reuse_anchor_records", shard, "account_root", "complete_empty_native_accounts_trie", 0),
			d16qualification.ObservedScope("pending_work", "sourceReceiptRecords", "native_pending_source_receipts", "pending_receipt_records", shard, "account_root", "complete_empty_native_accounts_trie", 0),
			d16qualification.ObservedScope("pending_work", "sourceGrantRecords", "native_open_source_grants", "open_grant_records", shard, "account_root", "complete_empty_native_accounts_trie", 0),
			d16qualification.ObservedScope("replay", "sourceGrantRecords", "native_retained_consumed_or_closed_source_grant_facts", "terminal_grant_records", shard, "account_root", "complete_empty_native_accounts_trie", 0),
		)
		// Each execution shard owns its native global-settings token-type
		// projection and retained bootstrap binding/ACK. Those are related
		// immutable creation bindings, not copies of the complete property
		// body; mutable instance metadata is not a token creation property.
		scopes = append(scopes, d16qualification.ObservedScope("immutable_creation_properties", "BootstrapState", "native_local_bootstrap_creation_binding_receipts", "bootstrap_binding_records", shard, "account_root", "complete_empty_native_accounts_trie", 0))
		for _, family := range creationFamilies {
			scopes = append(scopes, d16qualification.ObservedScope("immutable_creation_properties", "GlobalMetadataHandler", "native_local_global_token_family_projection_"+family, "family_projection_records", shard, "account_root", "complete_empty_native_accounts_trie", 0))
		}
	}
	// CEB versions are authoritative only on metachain (activation and
	// requalification); local bodies and pointers on execution shards are
	// projections of those versions. The independently acquired original
	// database also contains the native finality/application retention
	// owners, not a second collection of authoritative CEB versions.
	// This joined observation covers one role only; it must not publish a
	// deployment class total before the complete sealed role join.
	if originalStoreEmpty {
		// Token emergency restrictions are canonical on metachain, holder
		// emergency heads and holder eligibility/financial-crime decisions
		// on their owning execution shard. HolderNativeWriter uses the
		// original native system-account pending/final owner; the complete
		// account root covers those decision and profile namespaces. The
		// original database covers retained native finality/history material.
		// Token replicas, prior proofs and profile compatibility records do
		// not create additional canonical restriction records.
		// Canonical ACK application records reside in the existing native
		// account domain (convergence, bootstrap, lifecycle and network
		// plane); metachain independently owns convergence credit and
		// emergency proof entries. Registration application, source
		// witness and durable finality retention owners use this role's
		// existing acquired original database. These retained/credited
		// views are not independent copies of the canonical applications.
		scopes = append(scopes, d16qualification.FreshCEBRoleScope(shard),
			d16qualification.FreshRestrictionRoleScope(shard),
			d16qualification.FreshACKRoleScope(shard))
	}
	return scopes, completeIntents, completeCreation
}

// D16CanonicalRegistryInventory uses the existing protected-account typed
// registry population reader only at the actual committed metachain owner.
// The native registry count is already an owned read.
// Only an observed empty registry establishes zero registered regulated token
// immutable-property subjects. A nonempty registry count by itself cannot
// establish the immutable-property inventory. No token identifiers are read.
func D16CanonicalRegistryInventory(accounts state.AccountsAdapter, canonicalRoot []byte) []d16qualification.ClassScopeCount {
	if check.IfNil(accounts) || len(canonicalRoot) != 32 || common.IsEmptyTrie(canonicalRoot) || accounts.JournalLen() != 0 {
		return nil
	}
	before, err := accounts.RootHash()
	if err != nil || !bytes.Equal(before, canonicalRoot) {
		return nil
	}
	protected, err := newProtectedState(accounts)
	if err != nil {
		return nil
	}
	account, err := protected.systemAccount()
	if err != nil {
		return nil
	}
	count, err := registrationCount(account)
	if err != nil || count != 0 {
		return nil
	}
	after, err := accounts.RootHash()
	if err != nil || !bytes.Equal(after, canonicalRoot) || accounts.JournalLen() != 0 {
		return nil
	}
	return []d16qualification.ClassScopeCount{
		d16qualification.ObservedScope("immutable_creation_properties", "RegistryRegistration", "native_registered_regulated_token_property_subjects", "registered_token_subjects", core.MetachainShardId, "canonical_meta_root", "observed_empty_native_registry", count),
	}
}

// D16CanonicalMinimumGenesis reads the existing minimum-genesis owner at the
// same actual committed metachain root accepted by the identity owner. It
// compares the four effective public operands to the selected sealed input;
// any action-class list is read through its existing canonical owner and only
// its count and exact comparison are disclosed. It grants no authority.
func D16CanonicalMinimumGenesis(accounts state.AccountsAdapter, canonicalRoot []byte, selected config.DRWAMinimumGenesis,
	marshaller marshal.Marshalizer, hasher hashing.Hasher, limits config.DRWAInitialProgrammeLimits) *d16qualification.MinimumGenesisEvidence {
	if check.IfNil(accounts) || len(canonicalRoot) != 32 || common.IsEmptyTrie(canonicalRoot) || accounts.JournalLen() != 0 {
		return nil
	}
	before, err := accounts.RootHash()
	if err != nil || !bytes.Equal(before, canonicalRoot) {
		return nil
	}
	protected, err := newProtectedState(accounts)
	if err != nil {
		return nil
	}
	account, err := protected.systemAccount()
	if err != nil {
		return nil
	}
	observed, err := readMinimumGenesisItems(account.RetrieveValue)
	if err != nil {
		return nil
	}
	// The existing minimum-genesis decoder has verified the exact NORMAL
	// state and zero transition coordinate. The local membership index is a
	// distinct genesis-owned count, read by its own existing native decoder.
	normalAtZero := true
	out := &d16qualification.MinimumGenesisEvidence{
		ProfileSHA256:       hex.EncodeToString(observed.profileDigest[:]),
		ReleaseSHA256:       hex.EncodeToString(observed.releaseDigest[:]),
		MaxEverTokens:       observed.maxEverTokens,
		RegistryProofBytes:  observed.registryProofBytes,
		PublicOperandsMatch: observed == initialProgrammeMinimum(selected),
		PlaneNormalAtZero:   &normalAtZero,
	}
	if count, e := readLocalMembershipCount(account); e == nil {
		out.LocalMembershipCount = &count
	}
	if len(selected.ActionClasses) != 0 {
		classes, e := CommittedActionClasses(accounts, marshaller, hasher, limits.RecordBytes)
		if e == nil {
			n := uint64(len(classes))
			matches := reflect.DeepEqual(classes, selected.ActionClasses)
			out.ActionClassCount, out.ActionClassesMatch = &n, &matches
		}
	}
	if _, e := CommittedReservedManager(accounts); e == nil {
		verified := true
		out.ReservedManagerVerified = &verified
	}
	if committed, e := CommittedBudgetLimits(accounts); e == nil {
		out.BudgetLimits = &d16qualification.MinimumBudgetEvidence{
			Records: committed.Records, RetainedBytes: committed.RetainedBytes,
			NewRecordsPerEpoch: committed.NewRecordsPerEpoch,
			MatchesSelection: committed == (RegistrationResourceLimits{Records: limits.Records,
				RetainedBytes: limits.RetainedBytes, NewRecordsPerEpoch: limits.NewRecordsPerEpoch}),
		}
	}
	after, err := accounts.RootHash()
	if err != nil || !bytes.Equal(after, canonicalRoot) || accounts.JournalLen() != 0 {
		return nil
	}
	return out
}
