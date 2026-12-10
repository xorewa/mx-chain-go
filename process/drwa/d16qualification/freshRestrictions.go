package d16qualification

import (
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
)

// FreshRestrictionRoleScope represents the count of the canonical native
// restriction domain covered by the existing complete account owner and
// independently joined original store. Metachain owns token emergency
// restrictions; execution shards own holder restrictions and holder
// decision state. Token replicas and native historical proofs on those
// shards are coverage, not additional canonical restrictions.
func FreshRestrictionRoleScope(shard uint32) ClassScopeCount {
	owner, scope := "HolderNativeWriter_EmergencyHeadOwner", "native_shard_canonical_holder_restrictions_and_retention"
	if shard == core.MetachainShardId {
		owner, scope = "EmergencyHeadOwner", "native_metachain_canonical_token_restrictions_and_retention"
	}
	return ObservedScope("restrictions", owner, scope, "canonical_restriction_records", shard, "account_root",
		"complete_empty_native_accounts_trie_and_original_store", 0)
}

// FreshRestrictionDisposition is a conditional calculation across public
// independently associated original owner observations, not a state read,
// admission, or count of a populated deployment.
type FreshRestrictionDisposition struct {
	ManifestSHA256                string `json:"manifest_sha256"`
	NativePackageSHA256           string `json:"native_package_sha256"`
	DeclaredCanonicalRestrictions Count  `json:"declared_canonical_restrictions"`
	CanonicalSourceShards         uint64 `json:"canonical_source_shards"`
	RequiredRoles                 uint64 `json:"required_roles"`
}

func freshRestrictionCoverage(pair freshOwnerRolePair) (uint32, Count, bool) {
	if !freshOriginalRole(pair) {
		return 0, Count{}, false
	}
	var shard uint32
	var observed Count
	joined, restrictionScopes := 0, 0
	for _, scope := range pair.account.ClassScopes {
		if scope.ClassID == "restrictions" {
			restrictionScopes++
		}
		if sameFreshScope(scope, FreshRestrictionRoleScope(scope.ShardID)) {
			shard, observed = scope.ShardID, scope.Count
			joined++
		}
	}
	if joined != 1 || !freshDeclaredClass(pair, shard, "restrictions", true) {
		return 0, Count{}, false
	}
	// Existing emergency scope covers both token projections and canonical
	// holder heads at each execution shard, and canonical token heads at meta.
	heads := ObservedScope("restrictions", "EmergencyHeadOwner", "native_local_emergency_restriction_heads",
		"restriction_head_records", shard, "account_root", "complete_empty_native_accounts_trie", 0)
	history := ObservedScope("restrictions", "emergencyReplication", "native_retained_emergency_restriction_history",
		"retained_version_records", shard, "account_root", "complete_empty_native_accounts_trie", 0)
	headMatches, historyMatches := 0, 0
	for _, scope := range pair.account.ClassScopes {
		if sameFreshScope(scope, heads) {
			headMatches++
		}
		if sameFreshScope(scope, history) {
			historyMatches++
		}
	}
	if shard == core.MetachainShardId {
		return shard, observed, restrictionScopes == 3 && headMatches == 1 && historyMatches == 1
	}
	return shard, observed, restrictionScopes == 2 && headMatches == 1
}

// FreshRestrictionsFromOwners joins all original role observations using the
// existing CEB phase/package binding. Canonical restriction domains are
// distinct by shard; duplicate observers of each domain agree (empty) and
// cannot add to the count. Retained proof and replica populations are not
// independently counted as restrictions. Only the complete fresh original
// topology supplies the empty canonical union; no populated total is inferred.
func FreshRestrictionsFromOwners(raw []byte, expectedManifest, expectedNative string, observations []Observation) (FreshRestrictionDisposition, error) {
	manifest, pairs, err := freshOwnerPairs(raw, expectedManifest, expectedNative, observations, false,
		errors.New("D16 fresh restriction owner binding unavailable"))
	if err != nil {
		return FreshRestrictionDisposition{}, err
	}
	return freshRestrictionDisposition(manifest, pairs, expectedManifest, expectedNative), nil
}

func freshRestrictionDisposition(manifest packageManifest, pairs map[string]freshOwnerRolePair, expectedManifest, expectedNative string) FreshRestrictionDisposition {
	result := FreshRestrictionDisposition{ManifestSHA256: expectedManifest, NativePackageSHA256: expectedNative,
		DeclaredCanonicalRestrictions: Count{Availability: "unavailable", Reason: "complete_fresh_restriction_owner_join_unavailable"},
		RequiredRoles:                 uint64(len(manifest.Roles))}
	var coverage [4]bool // three execution shards and metachain
	var canonical Count
	for _, role := range manifest.Roles {
		shard, observed, complete := freshRestrictionCoverage(pairs[role.ID])
		if !complete {
			return result
		}
		if shard == core.MetachainShardId {
			coverage[3] = true
		} else {
			if shard >= 3 {
				return result
			}
			coverage[shard] = true
		}
		// Every role in each disjoint canonical domain has actually declared
		// empty. Retain the common observed empty representation; no replica
		// or cross-domain arithmetic (and no inferred nonempty totals).
		canonical = observed
	}
	for _, complete := range coverage {
		if !complete {
			return result
		}
	}
	result.CanonicalSourceShards = uint64(len(coverage))
	result.DeclaredCanonicalRestrictions = canonical
	return result
}
