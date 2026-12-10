package drwa

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/stretchr/testify/require"
)

// TEST ONLY P11 canonical recovery evidence. The lifecycle/CEB/activation,
// supply/positions and OpenEffects readback below uses real native stores.
type qualR50TerminalRecovery struct {
	available bool
	receipt   []byte
}

func (s *qualR50TerminalRecovery) IsInterfaceNil() bool { return s == nil }
func (s *qualR50TerminalRecovery) ReadRecoveryTerminalAttestation(_ []byte, _ uint64, _ []byte) ([]byte, error) {
	if !s.available {
		return nil, errors.New("TEST ONLY recovery observation unavailable")
	}
	return s.receipt, nil
}

func qualR50LocalTerminalFixture(t *testing.T, profile string, shard uint32, missing string) (*qualNativeStore, *rootLeafRecords, *OpenEffects, *qualR50TerminalRecovery, terminalReadbackHead) {
	t.Helper()
	return qualR50LocalTerminalFixtureForFamily(t, core.Fungible, profile, shard, missing)
}
func qualR50LocalTerminalFixtureForFamily(t *testing.T, family core.ESDTType, profile string, shard uint32, missing string) (*qualNativeStore, *rootLeafRecords, *OpenEffects, *qualR50TerminalRecovery, terminalReadbackHead) {
	t.Helper()
	roots, source := qualR50TerminalFixture(t, family, profile)
	c := roots.codec
	store := c.state.accounts.(*qualNativeStore)
	head := source.head
	token := head.binding.Token
	// TEST ONLY CEB premise, installed through the actual replica writer.
	// The readback must interpret the native body and pointer, not a
	// synthetic three-field activation or bare arbitrary hash.
	ceb := sp238NewCEB(t, string(token), head.binding.CEBEpoch, profile, func(b *cebBody) {
		b.supplyOrigin = head.origin
		b.supplyOriginShard = head.binding.OriginShard
		b.tokenType = uint32(head.family)
		b.terminalSemanticsHash = head.semanticsHash
	})
	head.binding.CEBHash = ceb.hash
	if missing != "CEB" && missing != "CEB body" {
		ceb.install(t, sp238Gate(t, store), -1)
	}

	memberKey := append([]byte(registryMemberKeyPrefix), token...)
	if shard != core.MetachainShardId {
		memberKey = shardMemberKey(token)
	}
	if missing != "membership" {
		qualRecordPut(t, store, memberKey, []byte{1})
	}
	key, err := lifecycleSealKey(c, token)
	require.NoError(t, err)
	value, err := lifecycleSealRecord(c, token, head.binding.CEBEpoch, head.lifecycle)
	require.NoError(t, err)
	if missing != "lifecycle" {
		qualRecordPut(t, store, key, value)
	}
	identity, err := c.frame(token)
	require.NoError(t, err)
	pointer, err := c.frame(binary.BigEndian.AppendUint64(nil, head.binding.CEBEpoch), head.binding.CEBHash)
	require.NoError(t, err)
	if missing != "CEB" {
		qualRecordPut(t, store, append([]byte(currentLocalPointerPrefix), identity...), pointer)
	}
	act, err := c.frame(token, c.hasher.Compute("TEST ONLY registration intent"), []byte(head.activation), c.hasher.Compute("TEST ONLY retained activation commitment"))
	require.NoError(t, err)
	if missing != "activation" {
		qualRecordPut(t, store, append([]byte(registrationActivationPrefix), token...), act)
	}
	effects, err := NewOpenEffects(ArgsOpenEffects{Accounts: store, Marshaller: c.marshaller, Hasher: c.hasher, RecordBytes: c.maxBytes})
	require.NoError(t, err)
	if missing != "effects" {
		require.NoError(t, effects.Initialize(token))
	}
	if missing == "pending effect" {
		require.NoError(t, effects.Add(token, []byte("TEST ONLY effect"), c.hasher.Compute("TEST ONLY effect commitment")))
	}
	attestation := source.shards[shard]
	for _, record := range []struct {
		prefix string
		raw    []byte
		name   string
	}{{supplyStatePrefix, attestation.supplyRecord, "supply"}, {positionTrackingPrefix, attestation.positionRecord, "position"}} {
		if len(record.raw) != 0 && missing != record.name {
			k, e := roots.outerKey(record.prefix, token)
			require.NoError(t, e)
			qualRecordPut(t, store, k, record.raw)
		}
	}
	_, err = store.Commit()
	require.NoError(t, err)
	return store, roots, effects, &qualR50TerminalRecovery{available: missing != "recovery", receipt: attestation.recovery}, head
}

func TestQualR50SP261TerminalNativeLocalReadback(t *testing.T) {
	for _, profile := range []string{syntheticBurnAndRetire, syntheticPreserveAndClose} {
		for _, shard := range []uint32{0, 1, 2, core.MetachainShardId} {
			store, roots, effects, recovery, head := qualR50LocalTerminalFixture(t, profile, shard, "")
			root, journal := qualSP224State(t, store)
			got, err := readLocalTerminalRecords(roots, effects, recovery, head, shard)
			require.NoError(t, err)
			require.Zero(t, got.openCount)
			require.Equal(t, common.EmptyTrieHash, got.openRoot)
			require.Equal(t, recovery.receipt, got.recovery)
			require.Equal(t, shard == head.binding.OriginShard, len(got.supplyRecord) > 0)
			require.Equal(t, profile == syntheticPreserveAndClose && shard != core.MetachainShardId, len(got.positionRecord) > 0)
			after, afterJournal := qualSP224State(t, store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
			// Recreate using the native retained database; same observation.
			reopened := qualSP224Reopen(t, store)
			c := roots.codec
			codec, e := newRegistrationRecords(reopened, c.marshaller, c.hasher, c.maxBytes)
			require.NoError(t, e)
			rr, e := newRootLeafRecords(codec, roots.maxAmountBytes)
			require.NoError(t, e)
			ee, e := NewOpenEffects(ArgsOpenEffects{Accounts: reopened, Marshaller: c.marshaller, Hasher: c.hasher, RecordBytes: c.maxBytes})
			require.NoError(t, e)
			again, e := readLocalTerminalRecords(rr, ee, recovery, head, shard)
			require.NoError(t, e)
			require.Equal(t, got, again)
		}
	}
}

func TestQualR50SP261TerminalNativeLocalUnavailable(t *testing.T) {
	for _, name := range []string{"membership", "lifecycle", "CEB", "CEB body", "activation", "effects", "pending effect", "recovery", "supply", "position", "missing dependency", "wrong shard"} {
		t.Run(name, func(t *testing.T) {
			store, roots, effects, recovery, head := qualR50LocalTerminalFixture(t, syntheticPreserveAndClose, 1, name)
			shard := uint32(1)
			if name == "missing dependency" {
				effects = nil
			}
			if name == "wrong shard" {
				shard = head.executionShards
			}
			root, journal := qualSP224State(t, store)
			got, err := readLocalTerminalRecords(roots, effects, recovery, head, shard)
			require.Error(t, err)
			require.Equal(t, terminalLocalRecords{}, got)
			after, afterJournal := qualSP224State(t, store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		})
	}
	_, roots, _, _, _ := qualR50LocalTerminalFixture(t, syntheticPreserveAndClose, 1, "")
	account, err := roots.codec.state.systemAccount()
	require.NoError(t, err)
	_, err = readTerminalLocalRecord(roots, account, positionTrackingPrefix, nil)
	require.Error(t, err)
}

// Native records at each configured locus, independently retained expected
// bytes from the deterministic fixture source. This is a local schema/
// persistence readback, not all-family regulated workflow qualification.
func TestQualR50SP261TerminalNativeLocalAllFamilies(t *testing.T) {
	for _, family := range []core.ESDTType{core.Fungible, core.NonFungibleV2, core.DynamicNFT, core.SemiFungible, core.MetaFungible, core.DynamicSFT, core.DynamicMeta} {
		for _, profile := range []string{syntheticBurnAndRetire, syntheticPreserveAndClose} {
			t.Run(family.String()+"/"+profile, func(t *testing.T) {
				_, expected := qualR50TerminalFixture(t, family, profile)
				for _, shard := range []uint32{0, 1, 2, core.MetachainShardId} {
					store, roots, effects, recovery, head := qualR50LocalTerminalFixtureForFamily(t, family, profile, shard, "")
					before, j := qualSP224State(t, store)
					got, e := readLocalTerminalRecords(roots, effects, recovery, head, shard)
					require.NoError(t, e)
					want := expected.shards[shard]
					require.Equal(t, want.supplyRecord, got.supplyRecord)
					require.Equal(t, want.positionRecord, got.positionRecord)
					require.Equal(t, want.recovery, got.recovery)
					after, j2 := qualSP224State(t, store)
					require.Equal(t, before, after)
					require.Equal(t, j, j2)
					reopened := qualSP224Reopen(t, store)
					c, e := newRegistrationRecords(reopened, roots.codec.marshaller, roots.codec.hasher, roots.codec.maxBytes)
					require.NoError(t, e)
					rr, e := newRootLeafRecords(c, roots.maxAmountBytes)
					require.NoError(t, e)
					ee, e := NewOpenEffects(ArgsOpenEffects{Accounts: reopened, Marshaller: c.marshaller, Hasher: c.hasher, RecordBytes: c.maxBytes})
					require.NoError(t, e)
					again, e := readLocalTerminalRecords(rr, ee, recovery, head, shard)
					require.NoError(t, e)
					require.Equal(t, want.supplyRecord, again.supplyRecord)
					require.Equal(t, want.positionRecord, again.positionRecord)
					require.Equal(t, want.recovery, again.recovery)
				}
			})
		}
	}
}
