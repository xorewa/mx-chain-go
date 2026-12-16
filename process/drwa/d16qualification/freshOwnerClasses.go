package d16qualification

import "github.com/multiversx/mx-chain-core-go/core"

// The original accounts owner declares these exact scopes only at its
// observed complete empty trie. Original-store acquisition covers the
// retained native units as well. These are coverage conditions, not
// additive records: replicas, heads, receipts, and history may overlap.
// A populated root needs an entitled complete count from the native owner;
// no count can be reconstructed from a root hash or a missing scope.
func emptyOwnerScope(class, owner, scope, unit string, shard uint32) ClassScopeCount {
	return ObservedScope(class, owner, scope, unit, shard, "account_root", "complete_empty_native_accounts_trie", 0)
}

func programmeAuthorityScopes(shard uint32) []ClassScopeCount {
	if shard != core.MetachainShardId {
		return nil
	}
	const class = "authority_versions_and_threshold_effectivity"
	return []ClassScopeCount{
		emptyOwnerScope(class, "ProgrammeAuthorityInstallation", "native_installed_programme_authority_sets", "installed_set_records", shard),
		emptyOwnerScope(class, "scopedAdmissionRecords", "native_retained_authority_purpose_versions", "authority_version_records", shard),
		emptyOwnerScope(class, "PrepareInitialProgrammeGenesis", "native_retained_initial_programme_authority_bodies", "appointment_authority_body_records", shard),
	}
}

func pendingWorkScopes(shard uint32) []ClassScopeCount {
	const class = "pending_work"
	scopes := []ClassScopeCount{
		emptyOwnerScope(class, "pendingFinalRecords", "native_pending_final_heads", "head_records", shard),
	}
	if shard == core.MetachainShardId {
		return append(scopes,
			emptyOwnerScope(class, "governedActionRecords", "native_metachain_pending_governed_action_records", "pending_action_records", shard),
			emptyOwnerScope(class, "registrationRecords", "native_bootstrap_deny_activation_records", "bootstrap_deny_records", shard))
	}
	return append(scopes,
		emptyOwnerScope(class, "registrySettlement", "native_local_pending_registry_ordinals", "pending_ordinal_records", shard),
		emptyOwnerScope(class, "sourceReceiptRecords", "native_pending_source_receipts", "pending_receipt_records", shard),
		emptyOwnerScope(class, "sourceGrantRecords", "native_open_source_grants", "open_grant_records", shard))
}

func replayScopes(shard uint32) []ClassScopeCount {
	const class = "replay"
	if shard == core.MetachainShardId {
		return []ClassScopeCount{
			emptyOwnerScope(class, "governedActionRecords", "native_metachain_governed_action_nonce_counters", "counter_records", shard),
			emptyOwnerScope(class, "ConvergenceHost", "native_retained_convergence_creation_receipts", "creation_receipt_records", shard),
			emptyOwnerScope(class, "requalificationRecords", "native_metachain_requalification_epoch_high_water", "high_water_records", shard),
			emptyOwnerScope(class, "requalificationRecords", "native_metachain_retained_requalification_epoch_reservations", "reservation_records", shard),
		}
	}
	return []ClassScopeCount{
		emptyOwnerScope(class, "registrySettlement", "native_local_registry_non_reuse_anchors", "non_reuse_anchor_records", shard),
		emptyOwnerScope(class, "sourceGrantRecords", "native_retained_consumed_or_closed_source_grant_facts", "terminal_grant_records", shard),
	}
}

func parserReferenceScopes(shard uint32) []ClassScopeCount {
	return []ClassScopeCount{
		emptyOwnerScope("parser_references", "cebDecoder", "native_retained_CEB_parser_references", "parser_reference_occurrences", shard),
	}
}

func continuationScopes(shard uint32) []ClassScopeCount {
	const class = "continuation_entitlements"
	scopes := []ClassScopeCount{
		emptyOwnerScope(class, "programmeRecoveryRecords", "native_local_pending_programme_recovery_heads", "pending_head_records", shard),
		emptyOwnerScope(class, "programmeRecoveryRecords", "native_local_terminal_programme_recovery_heads", "terminal_head_records", shard),
		emptyOwnerScope(class, "programmeRecoveryRecords", "native_local_retained_programme_recovery_predecessor_history", "history_records", shard),
		emptyOwnerScope(class, "requalificationRecords", "native_local_unresumed_requalification_action_heads", "unresumed_head_records", shard),
		emptyOwnerScope(class, "requalificationRecords", "native_local_resumed_requalification_outcome_heads", "resumed_head_records", shard),
		emptyOwnerScope(class, "requalificationRecords", "native_retained_resumed_requalification_entitlement_history", "resumed_history_records", shard),
	}
	if shard == core.MetachainShardId {
		scopes = append(scopes,
			emptyOwnerScope(class, "ConvergenceHost", "native_consumed_continuation_entitlements", "consumed_entitlement_records", shard),
			emptyOwnerScope(class, "governedActionRecords", "native_metachain_terminal_requalification_and_recovery_actions", "terminal_action_records", shard),
			emptyOwnerScope(class, "ConvergenceHost", "native_metachain_retained_convergence_parent_receipts", "parent_receipt_records", shard))
	}
	return scopes
}

func freshReplayArchiveEmpty(pair freshOwnerRolePair, class string) bool {
	if pair.account == nil || pair.account.OriginalOwnership == nil {
		return false
	}
	matches := 0
	for _, origin := range pair.account.OriginalOwnership.Origins {
		if origin.UnitKind != "DRWAReplayHistory" {
			continue
		}
		for _, id := range origin.ClassIDs {
			if id == class {
				matches++
			}
		}
		if origin.Owner != "nativeDRWAReplayHistory" || origin.Applicability != "observed_owner" ||
			origin.Disposition != "observed_empty_replay_archive_scope" || origin.ClassRelationship != "source_mapped_scopes" {
			return false
		}
	}
	return matches == 1
}

// freshEmptyOwnerClass uses neither a default count nor a shard-name
// inference. Every sealed role must contribute its actual observed count
// in every declared scope, with the complete original root/store evidence.
// The complete empty root also covers the other records of these native
// account owners (e.g. retained funding and accumulator members); they are
// not separately counted as additional pending work or entitlements.
func freshEmptyOwnerClass(manifest packageManifest, pairs map[string]freshOwnerRolePair, class string, expected func(uint32) []ClassScopeCount) Count {
	unknown := unavailableFresh("complete_fresh_" + class + "_owner_join_unavailable")
	var coverage [4]bool
	var observed Count
	for _, role := range manifest.Roles {
		pair := pairs[role.ID]
		shard, complete := freshRoleShard(pair)
		if !complete || !markFreshShard(&coverage, shard) {
			return unknown
		}
		want := expected(shard)
		seen := 0
		for _, scope := range pair.account.ClassScopes {
			if scope.ClassID != class {
				continue
			}
			seen++
			observed = scope.Count
		}
		if seen != len(want) || !freshDeclaredClass(pair, shard, class, len(want) != 0) ||
			((class == "pending_work" || class == "replay") && !freshReplayArchiveEmpty(pair, class)) {
			return unknown
		}
		for _, scope := range want {
			if !scopeExactlyOnce(pair.account.ClassScopes, scope) {
				return unknown
			}
		}
	}
	if !allFreshShards(coverage) || !isObservedZero(&observed) {
		return unknown
	}
	return observed
}
