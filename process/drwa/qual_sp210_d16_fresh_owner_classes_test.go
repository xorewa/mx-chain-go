package drwa

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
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
	shards := []uint32{core.MetachainShardId, 0, 1, 2, 0, core.MetachainShardId, core.MetachainShardId, 1, 1, 2, 2, 0}
	names := []string{"validator0", "validator1", "validator2", "validator3", "observer0", "validator4", "validator5", "validator6", "validator7", "observer1", "observer2", "observer3"}
	digest := strings.Repeat("a", 64)
	binding := d16qualification.Binding{
		StartupRecordSHA256: digest, MainConfigSHA256: digest, ReleaseBinarySHA256: digest,
	}
	var roles []map[string]string
	var observations, installations []d16qualification.Observation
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
		// Detached reporting metadata, not a native ownership attestation.
		// The storage names come from this fixture, not the join.
		ids := []string{}
		for _, scope := range o.ClassScopes {
			if !slices.Contains(ids, scope.ClassID) {
				ids = append(ids, scope.ClassID)
			}
		}
		origins := []d16qualification.OriginalOriginDisposition{
			{UnitKind: "fixture-account-root", Owner: "fixture-root-owner", Applicability: "observed_owner",
				Disposition: "observed_empty_native_account_scope", ClassIDs: ids, ClassRelationship: "source_mapped_scopes"},
			{UnitKind: "fixture-original-storage", Owner: "fixture-storage-owner", Applicability: "configured_original_database",
				Disposition: "observed_empty_original_store_scope", ClassIDs: ids, ClassRelationship: "source_mapped_scopes"},
			{UnitKind: "DRWAReplayHistory", Owner: "nativeDRWAReplayHistory", Applicability: "observed_owner",
				Disposition: "observed_empty_replay_archive_scope", ClassIDs: []string{"pending_work", "replay"}, ClassRelationship: "source_mapped_scopes"},
			{UnitKind: "DRWAFinalityEvidenceRetentionUnit", Owner: "nativeFinalityEvidenceRetention",
				Applicability: "unknown", Disposition: "unknown", ClassIDs: []string{"ACKs"}, ClassRelationship: "source_mapped_scopes"},
		}
		o.OriginalOwnership = &d16qualification.OriginalOwnershipDeclaration{
			ShardID: shards[role], OriginalStoreObservedEmpty: true, AccountRootObservedEmpty: true, NativeStorageRosterObserved: true,
			Origins: origins, Classes: d16qualification.OriginalOwnershipClasses(o.Classes, origins),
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
		// Detached synthetic later receipt; the actual constructor and
		// native ownership are exercised in the processing factory tests.
		installations = append(installations, d16qualification.RetentionInstallation(b, at.Add(2*time.Second),
			"DRWAFinalityEvidenceRetentionUnit", &d16qualification.RetainedACKEvidence{
				Snapshot: d16qualification.RetentionSnapshotDigest(sha256.Sum256([]byte("[]"))),
				Scope: d16qualification.ObservedScope("ACKs", "drwaFinalityEvidenceRetention", "native_retained_registration_ACK_references",
					"distinct_registration_references", shards[i], "retention_snapshot_sha256", "durable_native_retention_envelope", 0),
			}))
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
	reportRaw := func(input []d16qualification.Observation) d16qualification.FreshInventoryDisposition {
		t.Helper()
		got, e := d16qualification.FreshInventoryFromOwners(raw, hex.EncodeToString(hash[:]), digest, input)
		require.NoError(t, e)
		// Technical root effectivity is unavailable, even at empty roots.
		require.False(t, got.AllClassesDeclared)
		require.Equal(t, "canonical_technical_root_effectivity_writer_not_installed", got.Classes.AuthorityVersions.Reason)
		require.Nil(t, got.Classes.AuthorityVersions.Count)
		require.Equal(t, got.Classes.AuthorityVersions, got.AuthorityVersionParts.TechnicalRootEffectivity)
		// O324: writer code presence and installation are separate censuses.
		code := got.AuthorityVersionParts.TechnicalRootWriterCode
		require.Equal(t, "writer code present", code.Result)
		require.Equal(t, "SP2-56", code.DueRow)
		require.Contains(t, code.Command, "process/drwa/root*.go")
		require.Equal(t, "87d2288a21e5a60cfa30e163890258a0e03bfa50e68b580321d3d63d6da84431", code.OutputSHA256)
		installation := got.AuthorityVersionParts.TechnicalRootWriterInstallation
		require.Equal(t, "writer not installed; not reachable from a production path", installation.Result)
		require.Equal(t, "SP2-56", installation.DueRow)
		require.Contains(t, installation.Command, "AttachDRWARoot")
		require.Equal(t, "e91ba89a7209c8d6ac6dd84e612c109e1535a6393582245ff6dd3ae4c518daa5", installation.OutputSHA256)
		return got
	}
	report := func(input []d16qualification.Observation) d16qualification.FreshInventoryDisposition {
		t.Helper()
		joined := append([]d16qualification.Observation(nil), input...)
		for _, installation := range installations {
			for _, observation := range input {
				if observation.Phase == "pre_genesis_account" && observation.Binding == installation.Binding {
					joined = append(joined, installation)
					break
				}
			}
		}
		return reportRaw(joined)
	}
	inventory := func(input []d16qualification.Observation) d16qualification.Classes {
		t.Helper()
		return report(input).Classes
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
	emptyReport := report(observations)
	assertZero(emptyReport.AuthorityVersionParts.ProgrammeVersions)
	empty := emptyReport.Classes
	t.Run("attempt-2 twelve-role native origin shape", func(t *testing.T) {
		other := append([]d16qualification.Observation(nil), observations...)
		for i := 1; i < len(other); i += 2 {
			d := *other[i].OriginalOwnership
			d.Origins = append([]d16qualification.OriginalOriginDisposition(nil), d.Origins...)
			d.Origins = append(d.Origins,
				d16qualification.OriginalOriginDisposition{UnitKind: "NativeReceiptAllocation", Owner: "nativeReceiptJournalInputs",
					Applicability: "unknown", Disposition: "unknown", ClassIDs: []string{"pending_work", "replay"}, ClassRelationship: "source_mapped_scopes"})
			d.Classes = d16qualification.OriginalOwnershipClasses(other[i].Classes, d.Origins)
			other[i].OriginalOwnership = &d
		}
		got := reportRaw(other)
		require.Equal(t, uint64(12), got.RequiredRoles)
		for _, c := range []d16qualification.Count{got.Classes.Intents, got.Classes.CEBs, got.Classes.ImmutableCreation,
			got.Classes.Restrictions, got.Classes.ParserReferences, got.Classes.ContinuationEntitlements, got.AuthorityVersionParts.ProgrammeVersions} {
			assertZero(c)
		}
		for _, c := range []d16qualification.Count{got.Classes.ACKs, got.Classes.PendingWork, got.Classes.Replay, got.Classes.AuthorityVersions} {
			assertUnavailable(c)
		}
		require.Equal(t, "complete_fresh_ack_retention_installation_unavailable", got.Classes.ACKs.Reason)
		// Supplying the later owner evidence resolves ACKs, not the
		// independent unknown allocation for pending work and replay.
		joined := report(other)
		assertZero(joined.Classes.ACKs)
		assertUnavailable(joined.Classes.PendingWork)
		assertUnavailable(joined.Classes.Replay)
	})

	// The complete class may not ignore any declared unknown source on
	// either a canonical or projection role, even with local zero scopes.
	getCount := func(r d16qualification.FreshInventoryDisposition, class string) d16qualification.Count {
		switch class {
		case "intents":
			return r.Classes.Intents
		case "immutable_creation_properties":
			return r.Classes.ImmutableCreation
		case "restrictions":
			return r.Classes.Restrictions
		case "ACKs":
			return r.Classes.ACKs
		case "CEBs":
			return r.Classes.CEBs
		case "authority_versions_and_threshold_effectivity":
			return r.AuthorityVersionParts.ProgrammeVersions
		default:
			return classCount(r.Classes, class)
		}
	}
	testClasses := append(append([]string(nil), classes...), "intents", "immutable_creation_properties", "restrictions", "ACKs", "CEBs", "authority_versions_and_threshold_effectivity")
	for _, class := range testClasses {
		assertZero(getCount(emptyReport, class))
		for _, index := range []int{1, 3} {
			for _, fault := range []string{"unknown", "unbased nonapplicability", "nonapplicability from wrong owner"} {
				t.Run(fmt.Sprintf("mapped-origin/%s/%d/%s", class, index, fault), func(t *testing.T) {
					other := append([]d16qualification.Observation(nil), observations...)
					d := *other[index].OriginalOwnership
					d.Origins = append([]d16qualification.OriginalOriginDisposition(nil), d.Origins...)
					origin := d16qualification.OriginalOriginDisposition{UnitKind: "fixture-additional-origin", Owner: "fixture-unproved-owner",
						Applicability: "unknown", Disposition: "unknown", ClassIDs: []string{class}, ClassRelationship: "source_mapped_scopes"}
					if fault != "unknown" {
						origin.Applicability = "not_applicable"
					}
					if fault == "nonapplicability from wrong owner" {
						origin.Disposition = "source_explicit_not_applicable"
					}
					d.Origins = append(d.Origins, origin)
					d.Classes = d16qualification.OriginalOwnershipClasses(other[index].Classes, d.Origins)
					other[index].OriginalOwnership = &d
					got := report(other)
					assertUnavailable(getCount(got, class))
					for _, independent := range testClasses {
						if independent != class {
							assertZero(getCount(got, independent))
						}
					}
				})
			}
		}
	}
	for _, scope := range observations[1].ClassScopes {
		if scope.ClassID != "authority_versions_and_threshold_effectivity" {
			continue
		}
		t.Run("missing programme authority owner "+scope.Owner, func(t *testing.T) {
			other := append([]d16qualification.Observation(nil), observations...)
			other[1].ClassScopes = nil
			for _, candidate := range observations[1].ClassScopes {
				if candidate.ClassID == scope.ClassID && candidate.Owner == scope.Owner {
					continue
				}
				other[1].ClassScopes = append(other[1].ClassScopes, candidate)
			}
			got := report(other)
			assertUnavailable(got.AuthorityVersionParts.ProgrammeVersions)
			for _, class := range classes {
				assertZero(classCount(got.Classes, class))
			}
		})
	}
	t.Run("unexpected authority scope on execution shard", func(t *testing.T) {
		other := append([]d16qualification.Observation(nil), observations...)
		other[3].ClassScopes = append([]d16qualification.ClassScopeCount(nil), observations[3].ClassScopes...)
		other[3].ClassScopes = append(other[3].ClassScopes, d16qualification.ObservedScope(
			"authority_versions_and_threshold_effectivity", "ProgrammeAuthorityInstallation",
			"native_installed_programme_authority_sets", "installed_set_records", 0, "account_root", "complete_empty_native_accounts_trie", 0))
		assertUnavailable(report(other).AuthorityVersionParts.ProgrammeVersions)
	})

	// Each join must consume the declaration's complete mapping, not a
	// second list. Keep the old scope evidence unchanged in these mutations.
	for _, class := range append(append([]string(nil), classes...), "CEBs", "authority_versions_and_threshold_effectivity") {
		for _, fault := range []string{"drop declared owner", "declared wrong store", "unknown placement", "missing declaration", "wrong shard", "unobserved roster", "unobserved original store", "unobserved root", "duplicate class row", "duplicate source", "empty source", "unmapped owner", "missing owner identity", "extra account owner"} {
			t.Run(class+"/"+fault, func(t *testing.T) {
				other := append([]d16qualification.Observation(nil), observations...)
				d := *other[1].OriginalOwnership
				d.Origins = append([]d16qualification.OriginalOriginDisposition(nil), d.Origins...)
				d.Classes = append([]d16qualification.OriginalClassOwnership(nil), d.Classes...)
				switch fault {
				case "drop declared owner":
					d.Origins = d.Origins[:1]
				case "declared wrong store":
					for i := range d.Classes {
						if d.Classes[i].ClassID == class {
							d.Classes[i].SourceKinds = []string{"fixture-account-root", "fixture-different-store"}
						}
					}
				case "unknown placement":
					d.Origins[1].Applicability, d.Origins[1].Disposition = "constructed_storage", "unknown"
				case "wrong shard":
					d.ShardID = 1
				case "unobserved roster":
					d.NativeStorageRosterObserved = false
				case "unobserved original store":
					d.OriginalStoreObservedEmpty = false
				case "unobserved root":
					d.AccountRootObservedEmpty = false
				case "duplicate class row", "duplicate source", "empty source":
					for i := range d.Classes {
						if d.Classes[i].ClassID != class {
							continue
						}
						switch fault {
						case "duplicate class row":
							d.Classes = append(d.Classes, d.Classes[i])
						case "duplicate source":
							d.Classes[i].SourceKinds = []string{"fixture-account-root", "fixture-original-storage", "fixture-original-storage"}
						case "empty source":
							d.Classes[i].SourceKinds = []string{"fixture-account-root", ""}
						}
						break
					}
				case "unmapped owner":
					d.Origins[1].ClassRelationship = "unknown"
				case "missing owner identity":
					d.Origins[1].Owner = ""
				case "extra account owner":
					d.Origins[1].Applicability = "observed_owner"
					d.Origins[1].Disposition = "observed_empty_native_account_scope"
				}
				other[1].OriginalOwnership = &d
				if fault == "missing declaration" {
					other[1].OriginalOwnership = nil
				}
				got := report(other)
				switch class {
				case "CEBs":
					assertUnavailable(got.Classes.CEBs)
				case "authority_versions_and_threshold_effectivity":
					assertUnavailable(got.AuthorityVersionParts.ProgrammeVersions)
				default:
					assertUnavailable(classCount(got.Classes, class))
				}
			})
		}
	}
	t.Run("nonempty original acquisition", func(t *testing.T) {
		other := append([]d16qualification.Observation(nil), observations...)
		b := binding
		b.Role = names[1]
		// Detached negative report metadata, not a receipt count or origin
		// attestation. The native construction and receipt writer are tested
		// separately at the processing factory.
		other[2] = d16qualification.OriginalStore(b, at, 1)
		got := report(other)
		for _, class := range classes {
			assertUnavailable(classCount(got.Classes, class))
		}
		assertUnavailable(got.Classes.CEBs)
		assertUnavailable(got.AuthorityVersionParts.ProgrammeVersions)
	})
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
		missing := report(observations[:len(observations)-2])
		assertUnavailable(missing.AuthorityVersionParts.ProgrammeVersions)
		got := missing.Classes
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
		report := report(other)
		assertUnavailable(report.AuthorityVersionParts.ProgrammeVersions)
		got := report.Classes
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
	t.Run("installed programme authority sets", func(t *testing.T) {
		w := sp238InstallationNew(t)
		_, e := w.owner.Install(w.token, [][]byte{w.proof(0), w.proof(1)}, 1500)
		require.NoError(t, e)
		bodies, _, _, e := w.installed()
		require.NoError(t, e)
		require.Len(t, bodies, 2)
		assertPopulatedUnavailable(0, w.w.store)
	})
	t.Run("retained scoped purpose version", func(t *testing.T) {
		f := qualScopedNew(t)
		before, e := f.store.RootHash()
		require.NoError(t, e)
		f.enroll(t)
		after, e := f.store.RootHash()
		require.NoError(t, e)
		require.NotEqual(t, before, after)
		assertPopulatedUnavailable(0, f.store)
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
