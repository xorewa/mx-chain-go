package drwa

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process/drwa/d16qualification"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// Synthetic in-process owner observations only; real AccountsDB roots and
// the existing native count-only producer. Neither the manifest fixture nor
// the empty synthetic original-store fixture is a runtime admission.
func TestQualSP210FreshOwnerClassesFromNativeStores(t *testing.T) {
	shards := []uint32{core.MetachainShardId, 0, 1, 2, 0}
	names := []string{"validator0", "validator1", "validator2", "validator3", "observer0"}
	digest := strings.Repeat("a", 64)
	binding := d16qualification.Binding{
		StartupRecordSHA256: digest, MainConfigSHA256: digest, ReleaseBinarySHA256: digest,
	}
	var roles []map[string]string
	var observations []d16qualification.Observation
	at := time.UnixMilli(1720000000000)
	accountObservation := func(role int, db state.AccountsAdapter) d16qualification.Observation {
		t.Helper()
		root, err := db.RootHash()
		require.NoError(t, err)
		b := binding
		b.Role = names[role]
		o := d16qualification.PreGenesis(b, at.Add(time.Second), root, uint64(db.JournalLen()))
		scopes, intents, creation := D16OriginalAccountInventory(shards[role], root, true)
		o.ClassScopes = scopes
		if intents != nil {
			o.Classes.Intents = *intents
		}
		if creation != nil {
			o.Classes.ImmutableCreation = *creation
		}
		return o
	}
	for i, name := range names {
		db := qualGenesisAccountsFromArgs(t, qualReaderArgs(false))
		root, err := db.RootHash()
		require.NoError(t, err)
		require.Equal(t, common.EmptyTrieHash, root)
		roles = append(roles, map[string]string{"id": name})
		b := binding
		b.Role = name
		observations = append(observations, d16qualification.OriginalStore(b, at, 0), accountObservation(i, db))
	}
	member := map[string]any{"sha256": digest, "bytes": 1}
	raw, err := json.Marshal(map[string]any{
		"schema":                  "f3-sealed-localnet-manifest-v1",
		"node":                    map[string]string{"commit": strings.Repeat("b", 40), "tree": strings.Repeat("c", 40)},
		"native_package_identity": map[string]string{"sha256": digest},
		"frozen_operator":         map[string]string{"canonical_deploy_commit": strings.Repeat("d", 40)},
		"roles":                   roles,
		"members": map[string]any{
			"node/config/drwa-startup-record.json": member,
			"node/config/config_validator.toml":    member,
			"node/config/config_observer.toml":     member,
			"node/node":                            member,
		},
	})
	require.NoError(t, err)
	hash := sha256.Sum256(raw)
	inventory := func(input []d16qualification.Observation) d16qualification.Classes {
		t.Helper()
		got, e := d16qualification.FreshInventoryFromOwners(raw, hex.EncodeToString(hash[:]), digest, input)
		require.NoError(t, e)
		// Technical root effectivity is unavailable, even at empty roots.
		require.False(t, got.AllClassesDeclared)
		require.Equal(t, "canonical_technical_root_effectivity_writer_unavailable", got.Classes.AuthorityVersions.Reason)
		require.Nil(t, got.Classes.AuthorityVersions.Count)
		return got.Classes
	}
	classCount := func(c d16qualification.Classes, class string) d16qualification.Count {
		t.Helper()
		switch class {
		case "pending_work":
			return c.PendingWork
		case "replay":
			return c.Replay
		case "parser_references":
			return c.ParserReferences
		case "continuation_entitlements":
			return c.ContinuationEntitlements
		default:
			t.Fatal("unknown test class")
			return d16qualification.Count{}
		}
	}
	classes := []string{"pending_work", "replay", "parser_references", "continuation_entitlements"}
	assertUnavailable := func(c d16qualification.Count) {
		t.Helper()
		require.Equal(t, "unavailable", c.Availability)
		require.Nil(t, c.Count)
		require.Nil(t, c.Present)
		require.NotEmpty(t, c.Reason)
	}
	assertZero := func(c d16qualification.Count) {
		t.Helper()
		require.Equal(t, "observed", c.Availability)
		require.NotNil(t, c.Count)
		require.Zero(t, *c.Count)
		require.NotNil(t, c.Present)
		require.False(t, *c.Present)
		require.Empty(t, c.Reason)
	}
	empty := inventory(observations)
	for _, class := range classes {
		assertZero(classCount(empty, class))
		t.Run("missing scope "+class, func(t *testing.T) {
			other := append([]d16qualification.Observation(nil), observations...)
			other[1].ClassScopes = nil
			removed := false
			for _, scope := range observations[1].ClassScopes {
				if !removed && scope.ClassID == class {
					removed = true
					continue
				}
				other[1].ClassScopes = append(other[1].ClassScopes, scope)
			}
			require.True(t, removed)
			got := inventory(other)
			for _, candidate := range classes {
				if candidate == class {
					assertUnavailable(classCount(got, candidate))
				} else {
					assertZero(classCount(got, candidate))
				}
			}
		})
	}
	t.Run("duplicate scope is not corroboration", func(t *testing.T) {
		other := append([]d16qualification.Observation(nil), observations...)
		other[1].ClassScopes = append([]d16qualification.ClassScopeCount(nil), observations[1].ClassScopes...)
		for _, scope := range observations[1].ClassScopes {
			if scope.ClassID == "replay" {
				other[1].ClassScopes = append(other[1].ClassScopes, scope)
				break
			}
		}
		assertUnavailable(inventory(other).Replay)
	})
	t.Run("nonzero scope contradicts original empty root", func(t *testing.T) {
		other := append([]d16qualification.Observation(nil), observations...)
		other[1].ClassScopes = append([]d16qualification.ClassScopeCount(nil), observations[1].ClassScopes...)
		one, present := uint64(1), true
		for i, scope := range other[1].ClassScopes {
			if scope.ClassID == "parser_references" {
				other[1].ClassScopes[i].Count.Count = &one
				other[1].ClassScopes[i].Count.Present = &present
				break
			}
		}
		got := inventory(other)
		assertUnavailable(got.ParserReferences)
		assertZero(got.Replay)
	})
	t.Run("missing owner role", func(t *testing.T) {
		got := inventory(observations[:len(observations)-2])
		for _, class := range classes {
			assertUnavailable(classCount(got, class))
		}
	})
	// The same owner declines to count a populated root. These fixtures
	// change the real trie via actual native writers, not raw protected keys.
	assertPopulatedUnavailable := func(role int, db state.AccountsAdapter) {
		t.Helper()
		root, e := db.Commit()
		require.NoError(t, e)
		require.False(t, bytes.Equal(root, common.EmptyTrieHash))
		other := append([]d16qualification.Observation(nil), observations...)
		other[2*role+1] = accountObservation(role, db)
		require.Empty(t, other[2*role+1].ClassScopes)
		got := inventory(other)
		for _, class := range classes {
			assertUnavailable(classCount(got, class))
		}
	}
	t.Run("initial authority and pending effects", func(t *testing.T) {
		args := qualReaderArgs(false)
		db := qualGenesisAccountsFromArgs(t, args)
		input, limits := qualStageAData(t)
		require.NoError(t, InitializeProgrammeGenesis(db, input, limits, args.Marshaller, args.Hasher, 17))
		assertPopulatedUnavailable(0, db)
		effects, e := NewOpenEffects(ArgsOpenEffects{Accounts: db, Marshaller: args.Marshaller, Hasher: args.Hasher, RecordBytes: limits.RecordBytes})
		require.NoError(t, e)
		token := []byte("TOKEN-abcdef")
		require.NoError(t, effects.Initialize(token))
		require.NoError(t, effects.Add(token, args.Hasher.Compute("synthetic open effect"), args.Hasher.Compute("synthetic commitment")))
		count, _, e := effects.Read(token)
		require.NoError(t, e)
		require.EqualValues(t, 1, count)
		assertPopulatedUnavailable(0, db)
	})
	t.Run("retained CEB parser references", func(t *testing.T) {
		args := qualReaderArgs(false)
		db := &qualNativeStore{AccountsAdapter: qualGenesisAccountsFromArgs(t, args)}
		input, limits := qualStageAData(t)
		require.NoError(t, InitializeProgrammeGenesis(db, input, limits, args.Marshaller, args.Hasher, 17))
		before, err := db.Commit()
		require.NoError(t, err)
		ceb := sp238NewCEB(t, sp238SToken, 1, "preserve-and-close", nil)
		gate := sp238Gate(t, db)
		ceb.install(t, gate, -1)
		after, err := db.Commit()
		require.NoError(t, err)
		require.NotEqual(t, before, after)
		assertPopulatedUnavailable(1, db)
	})
	t.Run("governed nonce and continuation head", func(t *testing.T) {
		// The standing labelled fixture invokes the actual governed-action
		// initialization and the actual requalification-head writer.
		f := qualRequalNew(t, 0, "SETUP")
		require.NotEmpty(t, f.head().token)
		assertPopulatedUnavailable(0, f.node.store)
	})
}
