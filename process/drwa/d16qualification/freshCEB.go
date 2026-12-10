package d16qualification

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
)

// FreshCEBRoleScope is only called by the existing native account owner after
// its exact complete empty root and same-runner original acquisition agree.
// The metachain version count is canonical; shard and retained observations
// are coverage conditions, never additional canonical versions.
func FreshCEBRoleScope(shard uint32) ClassScopeCount {
	owner, scope, unit := "LocalDependencyGate", "native_execution_CEB_projection_and_retention", "replica_body_records"
	if shard == core.MetachainShardId {
		owner, scope, unit = "activationRecords_requalificationRecords", "native_metachain_canonical_CEB_versions_and_retention", "canonical_version_records"
	}
	return ObservedScope("CEBs", owner, scope, unit, shard, "account_root", "complete_empty_native_accounts_trie_and_original_store", 0)
}

// FreshCEBDisposition is a conditional evidence calculation over independently
// supplied public owner observations. It is not a source-origin attestation,
// admission, a fresh-path selection, or a count from a populated deployment.
type FreshCEBDisposition struct {
	ManifestSHA256            string `json:"manifest_sha256"`
	NativePackageSHA256       string `json:"native_package_sha256"`
	DeclaredCanonicalVersions Count  `json:"declared_canonical_versions"`
	CanonicalOwnerRoles       uint64 `json:"canonical_owner_roles"`
	ReplicaOwnerRoles         uint64 `json:"replica_owner_roles"`
	RequiredRoles             uint64 `json:"required_roles"`
}

type freshOwnerRolePair struct {
	original  *Observation
	account   *Observation
	retention *Observation
}

func isObservedZero(c *Count) bool {
	return c != nil && c.Availability == "observed" && c.Count != nil && *c.Count == 0 &&
		c.Present != nil && !*c.Present && c.Reason == ""
}

func sameFreshScope(a, b ClassScopeCount) bool {
	return a.ClassID == b.ClassID && a.Owner == b.Owner && a.Scope == b.Scope &&
		a.CountUnit == b.CountUnit && a.ShardID == b.ShardID && a.RootField == b.RootField &&
		a.Basis == b.Basis && a.Complete && isObservedZero(&a.Count)
}

// freshOriginalRole verifies the same public original acquisition and exact
// complete native account-root inputs before any class-specific scope join.
func freshOriginalRole(pair freshOwnerRolePair) bool {
	if pair.original == nil || pair.account == nil {
		return false
	}
	a, o := pair.account, pair.original
	if a.Binding != o.Binding || o.ObservedUnixMS <= 0 || a.ObservedUnixMS < o.ObservedUnixMS ||
		!isObservedZero(o.OriginalEntries) || !isObservedZero(a.AccountJournal) ||
		a.AccountRoot == nil || a.AccountRoot.Encoding != "hex32" || a.AccountRoot.Hex == nil ||
		*a.AccountRoot.Hex != hex.EncodeToString(common.EmptyTrieHash) {
		return false
	}
	return true
}

// freshCEBCoverage checks the existing two local CEB observations as well as
// the explicitly joined same-runner source role scope; only the latter
// distinguishes canonical source from execution projection. No role is
// selected by list position, naming convention, or repeated replica count.
func freshCEBCoverage(pair freshOwnerRolePair) (uint32, Count, bool) {
	if !freshOriginalRole(pair) {
		return 0, Count{}, false
	}
	a := pair.account
	var shard uint32
	var observed Count
	joined, cebScopes := 0, 0
	for _, scope := range a.ClassScopes {
		if scope.ClassID == "CEBs" {
			cebScopes++
		}
		if sameFreshScope(scope, FreshCEBRoleScope(scope.ShardID)) {
			shard = scope.ShardID
			observed = scope.Count
			joined++
		}
	}
	if joined != 1 || cebScopes != 3 || !freshDeclaredClass(pair, shard, "CEBs", true) {
		return 0, Count{}, false
	}
	bodies := ObservedScope("CEBs", "currentLocalDependencies", "native_local_CEB_bodies", "body_records", shard,
		"account_root", "complete_empty_native_accounts_trie", 0)
	pointers := ObservedScope("CEBs", "LocalDependencyGate", "native_local_current_CEB_pointers", "pointer_records", shard,
		"account_root", "complete_empty_native_accounts_trie", 0)
	bodyMatches, pointerMatches := 0, 0
	for _, scope := range a.ClassScopes {
		if sameFreshScope(scope, bodies) {
			bodyMatches++
		}
		if sameFreshScope(scope, pointers) {
			pointerMatches++
		}
	}
	return shard, observed, bodyMatches == 1 && pointerMatches == 1
}

// freshOwnerPairs checks the existing exact immutable package binding for
// every supplied owner phase. It does not authenticate observation origins.
func freshOwnerPairs(raw []byte, expectedManifest, expectedNative string, observations []Observation, acceptRetention bool, refused error) (packageManifest, map[string]freshOwnerRolePair, error) {
	digest := sha256.Sum256(raw)
	var manifest packageManifest
	if hex.EncodeToString(digest[:]) != expectedManifest || json.Unmarshal(raw, &manifest) != nil ||
		manifest.Schema != "f3-sealed-localnet-manifest-v1" || manifest.NativeIdentity.SHA256 != expectedNative ||
		!isHex(expectedNative, 32) || !isHex(manifest.Node.Commit, 20) || !isHex(manifest.Node.Tree, 20) ||
		!isHex(manifest.FrozenOperator.DeployCommit, 20) || len(manifest.Roles) == 0 {
		return packageManifest{}, nil, refused
	}
	pairs := make(map[string]freshOwnerRolePair, len(manifest.Roles))
	for _, role := range manifest.Roles {
		if _, exists := pairs[role.ID]; exists || !validRole(role.ID) {
			return packageManifest{}, nil, refused
		}
		pairs[role.ID] = freshOwnerRolePair{}
	}
	for i := range observations {
		o := &observations[i]
		if _, err := BindManifest(raw, expectedManifest, expectedNative, *o); err != nil {
			return packageManifest{}, nil, refused
		}
		pair := pairs[o.Binding.Role]
		switch o.Phase {
		case "pre_genesis_original_store":
			if pair.original != nil {
				return packageManifest{}, nil, refused
			}
			pair.original = o
		case "pre_genesis_account":
			if pair.account != nil {
				return packageManifest{}, nil, refused
			}
			pair.account = o
		case RetentionInstallationPhase:
			if !acceptRetention || pair.retention != nil {
				return packageManifest{}, nil, refused
			}
			pair.retention = o
		default:
			return packageManifest{}, nil, refused
		}
		pairs[o.Binding.Role] = pair
	}
	return manifest, pairs, nil
}

// FreshCEBFromOwners consumes only existing public native observations and
// exact sealed manifest bytes. All sealed roles must supply both original
// phase observations; the approved three-execution-shard plus metachain
// qualification geometry must actually be covered. The count is the one
// canonical set (empty), not a sum of agreeing sources or replicas.
// Independent role/source association and actual qualification remain external.
func FreshCEBFromOwners(raw []byte, expectedManifest, expectedNative string, observations []Observation) (FreshCEBDisposition, error) {
	manifest, pairs, err := freshOwnerPairs(raw, expectedManifest, expectedNative, observations, false,
		errors.New("D16 fresh CEB owner binding unavailable"))
	if err != nil {
		return FreshCEBDisposition{}, err
	}
	return freshCEBDisposition(manifest, pairs, expectedManifest, expectedNative), nil
}

func freshCEBDisposition(manifest packageManifest, pairs map[string]freshOwnerRolePair, expectedManifest, expectedNative string) FreshCEBDisposition {
	result := FreshCEBDisposition{ManifestSHA256: expectedManifest, NativePackageSHA256: expectedNative,
		DeclaredCanonicalVersions: Count{Availability: "unavailable", Reason: "complete_fresh_ceb_owner_join_unavailable"},
		RequiredRoles:             uint64(len(manifest.Roles))}
	var coverage [3]bool
	var canonicalRoles, replicaRoles uint64
	var canonicalCount Count
	for _, role := range manifest.Roles {
		shard, observed, complete := freshCEBCoverage(pairs[role.ID])
		if !complete {
			return result
		}
		if shard == core.MetachainShardId {
			// Every complete canonical role has independently declared the
			// same observed empty set. Retain that source value, never sum it.
			canonicalCount = observed
			canonicalRoles++
		} else {
			if shard >= uint32(len(coverage)) {
				return result
			}
			coverage[shard] = true
			replicaRoles++
		}
	}
	if canonicalRoles == 0 || !coverage[0] || !coverage[1] || !coverage[2] {
		return result
	}
	result.CanonicalOwnerRoles, result.ReplicaOwnerRoles = canonicalRoles, replicaRoles
	result.DeclaredCanonicalVersions = canonicalCount
	return result
}
