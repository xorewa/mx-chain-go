package drwa

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/mock"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// The exact X55 Q03-A packet was independently ADMITted by X42 for in-process
// engineering under entry 254 R1. Its operational bounds remain R2 measurements.
const x54Q03PacketSHA = "d8895928c8b67752574881ff355e3e197303a14bd9d12a95df7fc8557d6b825c"

type x54Q03Packet struct {
	Schema         string `json:"schema"`
	Label          string `json:"label"`
	NodeCommit     string `json:"node_commit"`
	NodeTree       string `json:"node_tree"`
	SelectionScope struct {
		ExecutionShards []uint32 `json:"execution_shards"`
	} `json:"selection_scope"`
	RootSets []struct {
		LineageByte byte   `json:"lineage_byte"`
		SetID       string `json:"set_id_utf8"`
		Threshold   uint64 `json:"threshold"`
		Policy      struct {
			ID           string   `json:"id_utf8"`
			Version      uint64   `json:"version"`
			Purposes     []string `json:"purposes_utf8"`
			Independence []string `json:"independence_utf8"`
			Ceremonies   []string `json:"ceremonies_utf8"`
			Eligibility  string   `json:"eligibility_utf8"`
			Threshold    string   `json:"threshold_utf8"`
			Cold         string   `json:"cold_utf8"`
			Consent      string   `json:"consent_utf8"`
			Adopter      string   `json:"adopter_utf8"`
			Body         string   `json:"native_body_hex"`
			Ref          string   `json:"native_ref_hex"`
		} `json:"policy"`
		Versions []struct {
			Version, Threshold uint64
			Predecessor        *uint64  `json:"predecessor_version"`
			Purposes           []string `json:"purpose_scope_utf8"`
			Members            []struct {
				Key         string `json:"member_public_key_hex"`
				Designation byte   `json:"designation"`
			} `json:"members"`
			Native struct {
				Body         string `json:"body_hex"`
				Hash         string `json:"hash_hex"`
				Reference    string `json:"reference_hex"`
				VersionKey   string `json:"version_key_hex"`
				IdentityKey  string `json:"identity_key_hex"`
				CurrentValue string `json:"current_value_hex"`
			} `json:"native"`
		} `json:"versions"`
		Selected struct {
			OldVersion        uint64   `json:"old_version"`
			TargetVersion     uint64   `json:"target_version"`
			OldVersionKey     string   `json:"old_version_key_hex"`
			OldIdentityKey    string   `json:"old_identity_key_hex"`
			TargetVersionKey  string   `json:"target_version_key_hex"`
			TargetIdentityKey string   `json:"target_identity_key_hex"`
			CurrentKey        string   `json:"current_key_hex"`
			FenceKey          string   `json:"fence_key_hex"`
			HistoryKey        string   `json:"history_key_hex"`
			InitialClear      string   `json:"initial_clear_hex"`
			TransitionID      string   `json:"transition_id_hex"`
			PhaseBindings     []string `json:"phase_bindings_hex"`
		} `json:"native_selected_record"`
	} `json:"root_sets"`
}

func x54Q03Strings(values []string) [][]byte {
	out := make([][]byte, len(values))
	for i, value := range values {
		out[i] = []byte(value)
	}
	return out
}

func x54Q03Hex(s string) ([]byte, error) { return hex.DecodeString(s) }
func x54Q03EqualHex(actual []byte, expected string) error {
	want, err := x54Q03Hex(expected)
	if err != nil || !bytes.Equal(actual, want) {
		return ErrRootEffectivity
	}
	return nil
}

// This is only an execution ceiling for the test harness. The exact native
// writer maxima, canonical proof sizes and funded reserve remain unbound R2.
func x54Q03TestOnlyCeiling() r04WorkBounds {
	return r04WorkBounds{recordBytes: 4096, keyBytes: 512, records: 24,
		retainedBytes: 32768, proofBytes: 8192, proofCount: 16}
}

func x54Q03Selected(raw []byte, lineage RootLineage) (RootSelectedRecord, *r04FieldMapping, error) {
	var none RootSelectedRecord
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != x54Q03PacketSHA {
		return none, nil, ErrRootEffectivity
	}
	var packet x54Q03Packet
	if err := json.Unmarshal(raw, &packet); err != nil {
		return none, nil, err
	}
	if packet.Schema != "synthetic-r04-q03-value-packet-v1" ||
		packet.Label != "SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296)" ||
		packet.NodeCommit != "c609e51f31eba549d75a7557ebefec308a52f240" ||
		packet.NodeTree != "7a737882a89e78d9ecde317848a03c69673916c5" ||
		len(packet.SelectionScope.ExecutionShards) != 3 ||
		!bytes.Equal([]byte{byte(packet.SelectionScope.ExecutionShards[0]), byte(packet.SelectionScope.ExecutionShards[1]), byte(packet.SelectionScope.ExecutionShards[2])}, []byte{0, 1, 2}) {
		return none, nil, ErrRootEffectivity
	}
	for _, root := range packet.RootSets {
		if RootLineage(root.LineageByte) != lineage {
			continue
		}
		m := &r04FieldMapping{codec: &registrationRecords{marshaller: &marshal.GogoProtoMarshalizer{}, hasher: blake2b.NewBlake2b(), maxBytes: 4096}}
		p := r04PolicyDraft{id: []byte(root.Policy.ID), version: root.Policy.Version, lineage: lineage,
			purposes: x54Q03Strings(root.Policy.Purposes), independence: x54Q03Strings(root.Policy.Independence),
			ceremonies: x54Q03Strings(root.Policy.Ceremonies), eligibility: []byte(root.Policy.Eligibility),
			threshold: []byte(root.Policy.Threshold), cold: []byte(root.Policy.Cold),
			consent: []byte(root.Policy.Consent), adopter: []byte(root.Policy.Adopter)}
		policyBody, policyRef, err := m.policy(p)
		if err != nil || x54Q03EqualHex(policyBody, root.Policy.Body) != nil || x54Q03EqualHex(policyRef, root.Policy.Ref) != nil || len(root.Versions) != 2 {
			return none, nil, ErrRootEffectivity
		}
		var drafts [2]r04VersionDraft
		var fields [2]r04VersionFields
		for i, version := range root.Versions {
			if version.Version != uint64(i+1) || version.Threshold != root.Threshold ||
				i == 0 && version.Predecessor != nil || i == 1 && (version.Predecessor == nil || *version.Predecessor != 1) {
				return none, nil, ErrRootEffectivity
			}
			d := r04VersionDraft{lineage: lineage, setID: []byte(root.SetID), version: version.Version,
				threshold: version.Threshold, purposes: x54Q03Strings(version.Purposes), policyRef: policyRef}
			if i == 1 {
				d.predecessor = &fields[0].ref
			}
			for _, member := range version.Members {
				key, e := x54Q03Hex(member.Key)
				if e != nil {
					return none, nil, e
				}
				d.members = append(d.members, r04Member{identity: key, designation: member.Designation})
			}
			f, e := m.version(d)
			if e != nil {
				return none, nil, e
			}
			ref, e := m.reference(f.ref)
			if e != nil || x54Q03EqualHex(f.body, version.Native.Body) != nil ||
				x54Q03EqualHex(f.ref.version.Hash, version.Native.Hash) != nil ||
				x54Q03EqualHex(ref, version.Native.Reference) != nil ||
				x54Q03EqualHex(f.versionKey, version.Native.VersionKey) != nil ||
				x54Q03EqualHex(f.identityKey, version.Native.IdentityKey) != nil ||
				x54Q03EqualHex(f.currentValue, version.Native.CurrentValue) != nil {
				return none, nil, ErrRootEffectivity
			}
			drafts[i], fields[i] = d, f
		}
		s := root.Selected
		initial, err := m.initial(fields[0].ref)
		if err != nil || s.OldVersion != 1 || s.TargetVersion != 2 || x54Q03EqualHex(initial, s.InitialClear) != nil ||
			x54Q03EqualHex(fields[0].versionKey, s.OldVersionKey) != nil ||
			x54Q03EqualHex(fields[0].identityKey, s.OldIdentityKey) != nil ||
			x54Q03EqualHex(fields[1].versionKey, s.TargetVersionKey) != nil ||
			x54Q03EqualHex(fields[1].identityKey, s.TargetIdentityKey) != nil ||
			x54Q03EqualHex(fields[0].currentKey, s.CurrentKey) != nil ||
			x54Q03EqualHex(fields[1].currentKey, s.CurrentKey) != nil || len(s.PhaseBindings) != 4 {
			return none, nil, ErrRootEffectivity
		}
		keyValues := []string{s.OldVersionKey, s.OldIdentityKey, s.TargetVersionKey, s.TargetIdentityKey, s.CurrentKey, s.FenceKey, s.HistoryKey}
		keys := make([][]byte, len(keyValues))
		for i, value := range keyValues {
			keys[i], err = x54Q03Hex(value)
			if err != nil {
				return none, nil, err
			}
		}
		transition, err := x54Q03Hex(s.TransitionID)
		if err != nil {
			return none, nil, err
		}
		selected := RootSelectedRecord{Old: drafts[0], Target: drafts[1], TransitionID: transition, PriorFence: initial,
			Keys:   RootNativeKeys{keys[0], keys[1], keys[2], keys[3], keys[4], keys[5], keys[6]},
			Shards: append([]uint32(nil), packet.SelectionScope.ExecutionShards...), Bounds: x54Q03TestOnlyCeiling()}
		for i, binding := range s.PhaseBindings {
			selected.PhaseBindings[i], err = x54Q03Hex(binding)
			if err != nil {
				return none, nil, err
			}
		}
		return selected, m, nil
	}
	return none, nil, fmt.Errorf("%w: Q03 lineage", ErrRootEffectivity)
}

func x54Q03PacketBytes(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/q03_root_values.json")
	require.NoError(t, err)
	return raw
}

func TestC2JQ03ExactSelectedNativeRootWriter(t *testing.T) {
	raw := x54Q03PacketBytes(t)
	for _, lineage := range []RootLineage{RootDrwaAuthAdmin, RootRecoveryAuthority, RootNetworkGovernance} {
		t.Run(fmt.Sprint(lineage), func(t *testing.T) {
			selected, m, err := x54Q03Selected(raw, lineage)
			require.NoError(t, err)
			old, err := m.version(selected.Old)
			require.NoError(t, err)
			target, err := m.version(selected.Target)
			require.NoError(t, err)
			n := newSP222Node(t, core.MetachainShardId, true)
			source := &x54TestOnlyRootSource{selected: selected, completed: make(map[RootFencePhase]RootPhaseReceipt), initial: true, start: true, terminal: true}
			w, boundary := x54RootWriter(t, n.store, source)
			maxRecord, maxKey, maxRetained := 0, 0, 0
			sample := func() {
				account, e := w.account()
				require.NoError(t, e)
				retained := 0
				for _, key := range selected.keys() {
					value, _, readErr := account.RetrieveValue(key)
					require.NoError(t, readErr)
					if len(value) == 0 {
						continue
					}
					if len(value) > maxRecord {
						maxRecord = len(value)
					}
					if len(key) > maxKey {
						maxKey = len(key)
					}
					retained += len(key) + len(value)
				}
				if retained > maxRetained {
					maxRetained = retained
				}
			}
			require.NoError(t, w.WriteInitial())
			_, _, err = boundary.Commit()
			require.NoError(t, err)
			sample()
			require.Equal(t, old.body, qualRegistryValue(t, n.store, string(selected.Keys.OldVersion)))
			require.Equal(t, selected.PriorFence, qualRegistryValue(t, n.store, string(selected.Keys.Fence)))
			w, boundary = x54RootWriter(t, n.store, source)
			require.NoError(t, w.Start())
			_, _, err = boundary.Commit()
			require.NoError(t, err)
			sample()
			for phase := RootFenceDisseminating; phase <= RootFenceClearConvergence; phase++ {
				source.receipt = RootPhaseReceipt{Phase: phase, TransitionID: bytes.Clone(selected.TransitionID),
					Lineage: lineage, Old: old.ref.version, Target: target.ref.version,
					Binding: bytes.Clone(selected.PhaseBindings[phase-RootFenceDisseminating]),
					Shards:  []uint32{0, 1, 2}, Commitment: r04TestDigest(fmt.Sprintf("Q03 test-only receipt %d %d", lineage, phase))}
				w, boundary = x54RootWriter(t, n.store, source)
				require.NoError(t, w.Advance())
				source.completed[phase] = source.receipt
				_, _, err = boundary.Commit()
				require.NoError(t, err)
				sample()
			}
			w, _ = x54RootWriter(t, n.store, source)
			progress, err := w.ReadProgress()
			require.NoError(t, err)
			require.Equal(t, RootFenceTerminal, progress.Phase)
			require.Equal(t, target.currentValue, qualRegistryValue(t, n.store, string(selected.Keys.Current)))
			require.Equal(t, target.body, qualRegistryValue(t, n.store, string(selected.Keys.TargetVersion)))
			t.Logf("Q03_NATIVE_WRITER_MEASURE lineage=%d recordBytes=%d keyBytes=%d retainedBytes=%d", lineage, maxRecord, maxKey, maxRetained)
		})
	}
}

func TestC2JQ03ExactPacketVariantRefusalBeforeNativeWrite(t *testing.T) {
	raw := x54Q03PacketBytes(t)
	n := newSP222Node(t, core.MetachainShardId, true)
	before, journal := qualSP224State(t, n.store)
	for _, marker := range [][]byte{[]byte(`"current_key_hex": "`), []byte(`"phase_bindings_hex": [`)} {
		changed := bytes.Clone(raw)
		at := bytes.Index(changed, marker)
		require.NotEqual(t, -1, at)
		at += len(marker)
		for changed[at] == ' ' || changed[at] == '\n' || changed[at] == '"' {
			at++
		}
		if changed[at] == 'a' {
			changed[at] = 'b'
		} else {
			changed[at] = 'a'
		}
		_, _, err := x54Q03Selected(changed, RootDrwaAuthAdmin)
		require.ErrorIs(t, err, ErrRootEffectivity)
	}
	after, afterJournal := qualSP224State(t, n.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
}

func TestC2JQ03InitialAllLineagesAtSelectedHeader(t *testing.T) {
	raw := x54Q03PacketBytes(t)
	meta := newSP222Node(t, core.MetachainShardId, true)
	var shards [3]*sp222Node
	for i := range shards {
		shards[i] = newSP222Node(t, uint32(i), true)
	}
	selectedAtHeader := make(map[RootLineage]nativeRootSelection)
	lineages := []RootLineage{RootDrwaAuthAdmin, RootRecoveryAuthority, RootNetworkGovernance}
	for _, lineage := range lineages {
		selected, m, err := x54Q03Selected(raw, lineage)
		require.NoError(t, err)
		base := &x54TestOnlyRootSource{selected: selected, completed: make(map[RootFencePhase]RootPhaseReceipt), initial: true, start: true, terminal: true}
		source := &x54TestOnlyNativeAckSource{x54TestOnlyRootSource: base, meta: meta.store}
		for i := range shards {
			source.shards[i] = shards[i].store
		}
		writer, boundary := x54RootWriter(t, meta.store, source)
		require.NoError(t, writer.WriteInitial())
		_, _, err = boundary.Commit()
		require.NoError(t, err)
		for i := range shards {
			replica, owned := x54ReplicaWriter(t, shards[i].store, source, uint32(i))
			require.NoError(t, replica.WriteInitial())
			_, _, err = owned.Commit()
			require.NoError(t, err)
		}
		old, err := m.version(selected.Old)
		require.NoError(t, err)
		for i := range shards {
			require.Equal(t, old.body, qualRegistryValue(t, shards[i].store, string(selected.Keys.OldVersion)))
			require.Equal(t, selected.PriorFence, qualRegistryValue(t, shards[i].store, string(selected.Keys.Fence)))
		}
		selectedAtHeader[lineage] = nativeRootSelection{version: selected.Old,
			versionKey: selected.Keys.OldVersion, identityKey: selected.Keys.OldIdentity,
			currentKey: selected.Keys.Current, fenceKey: selected.Keys.Fence, localActive: false}
	}
	n := shards[0]
	root, err := n.store.RootHash()
	require.NoError(t, err)
	n.store = qualSP224Reopen(t, n.store)
	chain, err := blockchain.NewBlockChain(&mock.AppStatusHandlerStub{})
	require.NoError(t, err)
	chain.SetLastExecutionInfo(n.tip, &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: n.tipHash, HeaderNonce: n.tip.GetNonce(), HeaderRound: n.tip.GetRound(), HeaderEpoch: n.tip.GetEpoch(), RootHash: root,
	}})
	clock, flags := qualHeaderTimeOwnerAndFlags(t)
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.SupernovaFlag }
	args := n.imp.args
	args.Accounts = n.store
	args.Activation = func(uint32, uint64) error { return nil }
	args.RecipientProofTrieDepth = 5
	prior := newNativeExecutionPriorReader(args, chain, flags)
	require.NotNil(t, prior)
	h := n.next(false)
	require.NoError(t, h.SetTimeStamp(20))
	prior.active, err = prior.capture(h, n.hash(h))
	require.NoError(t, err)
	ctx, err := clock.Begin(h)
	require.NoError(t, err)
	defer clock.End(ctx)
	source := &r57RootHistoryFixture{t: t, root: root, predecessor: n.tipHash, executing: n.hash(h),
		shard: 0, lineages: lineages, selected: selectedAtHeader}
	reader, err := newNativeRootFenceReader(prior, ctx, source)
	require.NoError(t, err)
	full, err := reader.ReadVerifiedRootEffectivity([]byte("fixture-token"), 1, r04TestDigest("fixture ceb"))
	require.NoError(t, err)
	require.Equal(t, lineages, full.Required)
	require.Len(t, full.Reads, 3)
	for _, lineage := range lineages {
		local, readErr := reader.ReadVerifiedLocalRootEffectivity(0, lineage)
		require.NoError(t, readErr)
		require.Equal(t, RootFenceProvenAbsent, local.Read.Kind)
		require.False(t, local.LocalActive)
	}
	before, journal := qualSP224State(t, n.store)
	bad := selectedAtHeader[RootDrwaAuthAdmin]
	bad.versionKey = []byte(core.ProtectedKeyPrefix + "TEST-ONLY/foreign-root-version")
	selectedAtHeader[RootDrwaAuthAdmin] = bad
	_, err = reader.ReadVerifiedLocalRootEffectivity(0, RootDrwaAuthAdmin)
	require.ErrorIs(t, err, ErrRootEffectivity)
	after, afterJournal := qualSP224State(t, n.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
}

func TestC2JQ03RecoveryAndNetworkRootsConvergeOnNativeShards(t *testing.T) {
	raw := x54Q03PacketBytes(t)
	for _, lineage := range []RootLineage{RootRecoveryAuthority, RootNetworkGovernance} {
		t.Run(fmt.Sprint(lineage), func(t *testing.T) {
			selected, m, err := x54Q03Selected(raw, lineage)
			require.NoError(t, err)
			meta := newSP222Node(t, core.MetachainShardId, true)
			base := &x54TestOnlyRootSource{selected: selected, completed: make(map[RootFencePhase]RootPhaseReceipt), initial: true, start: true, terminal: true}
			source := &x54TestOnlyNativeAckSource{x54TestOnlyRootSource: base, meta: meta.store}
			var shards [3]*sp222Node
			for i := range shards {
				shards[i] = newSP222Node(t, uint32(i), true)
				source.shards[i] = shards[i].store
			}
			w, boundary := x54RootWriter(t, meta.store, source)
			require.NoError(t, w.WriteInitial())
			_, _, err = boundary.Commit()
			require.NoError(t, err)
			for i := range shards {
				replica, owned := x54ReplicaWriter(t, shards[i].store, source, uint32(i))
				require.NoError(t, replica.WriteInitial())
				_, _, err = owned.Commit()
				require.NoError(t, err)
			}
			w, boundary = x54RootWriter(t, meta.store, source)
			require.NoError(t, w.Start())
			_, _, err = boundary.Commit()
			require.NoError(t, err)
			for phase := RootFenceDisseminating; phase <= RootFenceClearConvergence; phase++ {
				for i := range shards {
					replica, owned := x54ReplicaWriter(t, shards[i].store, source, uint32(i))
					require.NoError(t, replica.Apply(phase))
					_, _, err = owned.Commit()
					require.NoError(t, err)
				}
				w, boundary = x54RootWriter(t, meta.store, source)
				require.NoError(t, w.Advance())
				_, _, err = boundary.Commit()
				require.NoError(t, err)
				if phase == RootFenceTargetReadiness {
					meta.store = qualSP224Reopen(t, meta.store)
					source.meta = meta.store
					for i := range shards {
						shards[i].store = qualSP224Reopen(t, shards[i].store)
						source.shards[i] = shards[i].store
					}
				}
			}
			w, _ = x54RootWriter(t, meta.store, source)
			progress, err := w.ReadProgress()
			require.NoError(t, err)
			require.Equal(t, RootFenceTerminal, progress.Phase)
			target, err := m.version(selected.Target)
			require.NoError(t, err)
			require.Equal(t, target.currentValue, qualRegistryValue(t, meta.store, string(selected.Keys.Current)))
			for i := range shards {
				require.Equal(t, target.body, qualRegistryValue(t, shards[i].store, string(selected.Keys.TargetVersion)))
				require.Equal(t, target.currentValue, qualRegistryValue(t, shards[i].store, string(selected.Keys.Current)))
				require.Equal(t, qualRegistryValue(t, meta.store, string(selected.Keys.Fence)),
					qualRegistryValue(t, shards[i].store, string(selected.Keys.Fence)))
			}
		})
	}
}
