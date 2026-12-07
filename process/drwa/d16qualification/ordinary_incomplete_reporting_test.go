package d16qualification

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/stretchr/testify/require"
)

// This test-only report fixture is not an authenticated package or an
// observation of any current deployment. Missing report pieces remain missing.
func TestOrdinaryD16ReportAwaitingSource(t *testing.T) {
	binding := fixtureBinding(t, "validator0")
	native := strings.Repeat("a", 64)
	at := time.UnixMilli(1720000000000)
	original := OriginalStore(binding, at, 0)
	account := PreGenesis(binding, at.Add(time.Second), common.EmptyTrieHash, 0)
	manifest := packageManifest{Schema: "f3-sealed-localnet-manifest-v1"}
	manifest.Node.Commit = strings.Repeat("b", 40)
	manifest.Node.Tree = strings.Repeat("c", 40)
	manifest.FrozenOperator.DeployCommit = strings.Repeat("d", 40)
	manifest.NativeIdentity.SHA256 = native
	manifest.Roles = append(manifest.Roles, struct {
		ID string `json:"id"`
	}{ID: binding.Role})
	manifest.Members = map[string]manifestMember{
		"node/config/drwa-startup-record.json": {SHA256: binding.StartupRecordSHA256, Bytes: 3},
		"node/config/config_validator.toml":    {SHA256: binding.MainConfigSHA256, Bytes: 5},
		"node/node":                            {SHA256: binding.ReleaseBinarySHA256, Bytes: 7},
	}
	encode := func(m packageManifest) ([]byte, string) {
		t.Helper()
		raw, err := json.Marshal(m)
		require.NoError(t, err)
		hash := sha256.Sum256(raw)
		return raw, hex.EncodeToString(hash[:])
	}
	raw, digest := encode(manifest)
	bound, err := BindManifest(raw, digest, native, original)
	require.NoError(t, err)
	require.Equal(t, original, bound.Observation)
	noSource, err := FreshInventoryFromOwners(raw, digest, native, nil)
	require.NoError(t, err)
	require.False(t, noSource.AllClassesDeclared)
	require.Nil(t, noSource.Classes.CEBs.Count)
	require.Nil(t, noSource.Classes.AuthorityVersions.Count)

	for _, tc := range []struct {
		name    string
		records []Observation
	}{
		{"repeat original report", []Observation{original, original}},
		{"repeat account report", []Observation{account, account}},
		{"later report supplied before original collection", []Observation{PostStartup(binding, at, ChainTuple{}, ChainTuple{})}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ceb, err := FreshCEBFromOwners(raw, digest, native, tc.records)
			require.Error(t, err)
			require.Empty(t, ceb)
			restrictions, err := FreshRestrictionsFromOwners(raw, digest, native, tc.records)
			require.Error(t, err)
			require.Empty(t, restrictions)
			inventory, err := FreshInventoryFromOwners(raw, digest, native, tc.records)
			require.Error(t, err)
			require.Empty(t, inventory)
		})
	}
	t.Run("manifest not yet supplied", func(t *testing.T) {
		got, err := BindManifest(nil, "", native, original)
		require.Error(t, err)
		require.Empty(t, got)
		ceb, err := FreshCEBFromOwners(nil, "", native, nil)
		require.Error(t, err)
		require.Empty(t, ceb)
	})
	t.Run("source membership not yet listed", func(t *testing.T) {
		draft := manifest
		draft.Roles = nil
		serialized, expected := encode(draft)
		got, err := BindManifest(serialized, expected, native, original)
		require.Error(t, err)
		require.Empty(t, got)
		ceb, err := FreshCEBFromOwners(serialized, expected, native, nil)
		require.Error(t, err)
		require.Empty(t, ceb)
	})
	t.Run("source description not yet complete", func(t *testing.T) {
		draft := manifest
		draft.Members = nil
		serialized, expected := encode(draft)
		got, err := BindManifest(serialized, expected, native, original)
		require.Error(t, err)
		require.Empty(t, got)
		ceb, err := FreshCEBFromOwners(serialized, expected, native, []Observation{original})
		require.Error(t, err)
		require.Empty(t, ceb)
	})
	t.Run("manifest roster is not final", func(t *testing.T) {
		draft := manifest
		draft.Roles = append(append([]struct {
			ID string `json:"id"`
		}{}, manifest.Roles...), manifest.Roles[0])
		serialized, expected := encode(draft)
		ceb, err := FreshCEBFromOwners(serialized, expected, native, nil)
		require.Error(t, err)
		require.Empty(t, ceb)
	})
	t.Run("digest still a placeholder", func(t *testing.T) {
		got, err := BindManifest(raw, digest, strings.Repeat("?", 64), original)
		require.Error(t, err)
		require.Empty(t, got)
	})
	// The available report remains usable, but missing source observations
	// have not acquired a class count.
	got, err := BindManifest(raw, digest, native, original)
	require.NoError(t, err)
	require.Equal(t, original, got.Observation)
}

func TestOrdinaryD16ReportShardAndOutputAvailability(t *testing.T) {
	b := fixtureBinding(t, "observer0")
	at := time.UnixMilli(1720000000000)
	original := OriginalStore(b, at, 0)
	account := PreGenesis(b, at.Add(time.Second), common.EmptyTrieHash, 0)
	scope := ObservedScope("CEBs", "fixture", "fixture", "records", 1, "account_root", "fixture-count", 0)
	account.ClassScopes = []ClassScopeCount{{}}
	shard, available := freshRoleShard(freshOwnerRolePair{original: &original, account: &account})
	require.False(t, available)
	require.Zero(t, shard)
	account.ClassScopes = append(account.ClassScopes, scope)
	shard, available = freshRoleShard(freshOwnerRolePair{original: &original, account: &account})
	require.True(t, available)
	require.EqualValues(t, 1, shard)
	other := scope
	other.ShardID = 2
	account.ClassScopes = append(account.ClassScopes, other)
	_, available = freshRoleShard(freshOwnerRolePair{original: &original, account: &account})
	require.False(t, available)

	var recorded [4]bool
	require.True(t, markFreshShard(&recorded, 1))
	before := recorded
	require.False(t, markFreshShard(&recorded, 9))
	require.Equal(t, before, recorded)

	// Absent caller-selected output does not write a synthetic line.
	require.Error(t, Write(nil, original))
	var out bytes.Buffer
	require.NoError(t, Write(&out, original))
	require.True(t, strings.HasPrefix(out.String(), Prefix))
	require.Equal(t, 1, strings.Count(out.String(), "\n"))
}

func TestOrdinaryD16DisplayRoleNotSelected(t *testing.T) {
	for _, name := range []string{"", "unnamed", "validator", "observerDraft"} {
		t.Run(name, func(t *testing.T) {
			require.False(t, validRole(name))
		})
	}
	require.True(t, validRole("validator12"))
	require.True(t, validRole("observer3"))
	for _, startup := range []*config.DRWAInitialProgrammeStartup{nil, {}} {
		got, available := NativeBinding(startup, "/ordinary-fixture/observer3")
		require.False(t, available)
		require.Empty(t, got)
	}
}
