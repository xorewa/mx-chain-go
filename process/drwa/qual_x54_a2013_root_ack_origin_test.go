package drwa

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

type x54A2013CreditTracker struct {
	state.DataTrieTracker
	key, value []byte
}

type x54A2013AliasedOrigin struct {
	RootFinalItemReader
	shard  uint32
	origin []byte
}

func (r *x54A2013AliasedOrigin) ReadFinalItem(shard uint32, key, evidence []byte) ([]byte, []byte, error) {
	origin, value, err := r.RootFinalItemReader.ReadFinalItem(shard, key, evidence)
	if err == nil && shard == r.shard {
		origin = bytes.Clone(r.origin)
	}
	return origin, value, err
}

func (t *x54A2013CreditTracker) RetrieveValue(key []byte) ([]byte, uint32, error) {
	if bytes.Equal(key, t.key) {
		return bytes.Clone(t.value), 0, nil
	}
	return nil, 0, nil
}

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
func TestA2013RootCreditRefusesDuplicateShardOriginAtEveryPhase(t *testing.T) {
	for phase := RootFenceDisseminating; phase <= RootFenceClearConvergence; phase++ {
		t.Run(fmt.Sprint(phase), func(t *testing.T) {
			meta := newSP222Node(t, core.MetachainShardId, true)
			selection, _ := x54TestOnlyRootSelection(t)
			x54TestOnlyAssignCreditKeys(&selection.selected)
			source, err := NewRootCanonicalAckSource(selection)
			require.NoError(t, err)
			writer, _ := x54RootWriter(t, meta.store, source)
			b, err := writer.selected()
			require.NoError(t, err)
			credit := &RootNativeAckCredit{writer: writer}
			origins := make([][]byte, len(b.selected.Shards))
			for i := range origins {
				origins[i] = bytes.Repeat([]byte{byte(i + 1)}, writer.codec.hasher.Size())
			}
			raw, err := credit.encode(b, phase, origins)
			require.NoError(t, err)
			account, err := writer.account()
			require.NoError(t, err)
			key := b.selected.CreditKeys[phase-RootFenceDisseminating]
			require.NoError(t, account.SaveKeyValue(key, raw))
			require.NoError(t, meta.store.SaveAccount(account))
			_, observed, _, err := credit.read(b, phase)
			require.NoError(t, err)
			require.Equal(t, origins, observed)
			_, err = writer.ReadProgress()
			require.ErrorIs(t, err, ErrRootEffectivity, "a full bitmap cannot create selected native phase history")
			assertRetained := func(value []byte, expected error) {
				t.Helper()
				read := rootNativeCommittedObservation{selected: b.selected, selection: b.selection,
					phase: phase + 1, progress: &RootTransitionProgress{}}
				read.commitments[phase-RootFenceDisseminating] = writer.codec.hasher.Compute(string(value))
				// The helper checks all prior phases, so isolate this one by asking
				// it to inspect the first credit slot with this phase's bytes.
				read.phase = RootFenceTargetReadiness
				read.selected.CreditKeys[0] = key
				read.selected.PhaseBindings[0] = b.selected.PhaseBindings[phase-RootFenceDisseminating]
				read.commitments[0] = writer.codec.hasher.Compute(string(value))
				tracker := &x54A2013CreditTracker{key: key, value: value}
				err := rootNativeVerifyCompletedCredits(writer.codec, tracker, read)
				if expected == nil {
					require.NoError(t, err)
				} else {
					require.ErrorIs(t, err, expected)
				}
			}
			assertRetained(raw, nil)
			origins[1] = bytes.Clone(origins[0])
			duplicate, err := credit.encode(b, phase, origins)
			require.NoError(t, err)
			require.NoError(t, account.SaveKeyValue(key, duplicate))
			require.NoError(t, meta.store.SaveAccount(account))
			_, _, _, err = credit.read(b, phase)
			require.ErrorIs(t, err, ErrRootEffectivity)
			assertRetained(duplicate, ErrRootEffectivity)
		})
	}
}

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// The write side must refuse a second shard claiming the first shard's
// execution origin before it can persist a bitmap later readers would reject.
func TestA2013RootCreditWriteRefusesAnotherShardsOrigin(t *testing.T) {
	meta := newSP222Node(t, core.MetachainShardId, true)
	selection, _ := x54TestOnlyRootSelection(t)
	x54TestOnlyAssignCreditKeys(&selection.selected)
	selection.selected.Bounds.proofBytes = 1 << 20 // TEST-ONLY evidence allowance; not a selected R2 value.
	source, err := NewRootCanonicalAckSource(selection)
	require.NoError(t, err)
	writer, boundary := x54RootWriter(t, meta.store, source)
	require.NoError(t, writer.WriteInitial())
	_, _, err = boundary.Commit()
	require.NoError(t, err)
	writer, boundary = x54RootWriter(t, meta.store, source)
	require.NoError(t, writer.Start())
	_, _, err = boundary.Commit()
	require.NoError(t, err)
	host := sp223New(t, sp223Ample())
	writer, boundary = x54RootWriter(t, meta.store, source)
	evidence := func(shard uint32) ([]byte, []byte, [][]byte, []byte) {
		t.Helper()
		ack, _ := x54RootCanonicalAck(t, selection.selected, RootFenceDisseminating, shard)
		host.enter(ack)
		ackKey, _, e := convergenceAckItem(writer.codec, selection.selected.PhaseBindings[0], shard)
		require.NoError(t, e)
		ackProof := x54RootItemEvidence(t, ack, ackKey)
		markerProof := x54RootItemEvidence(t, ack, selection.selected.Keys.History)
		stateKeys := [][]byte{selection.selected.Keys.OldVersion, selection.selected.Keys.OldIdentity,
			selection.selected.Keys.Current, selection.selected.Keys.Fence}
		stateProofs := make([][]byte, len(stateKeys))
		for i, key := range stateKeys {
			stateProofs[i] = x54RootItemEvidence(t, ack, key)
		}
		return ackProof, markerProof, stateProofs, ack.origin
	}
	credit, err := NewRootNativeAckCredit(writer, host.host)
	require.NoError(t, err)
	ack0, marker0, state0, origin0 := evidence(0)
	require.NoError(t, credit.Credit(RootFenceDisseminating, 0, ack0, marker0, state0...))
	_, _, err = boundary.Commit()
	require.NoError(t, err)
	source, err = NewRootCanonicalAckSource(selection)
	require.NoError(t, err)
	writer, _ = x54RootWriter(t, meta.store, source)
	credit, err = NewRootNativeAckCredit(writer, host.host)
	require.NoError(t, err)
	ack1, marker1, state1, _ := evidence(1)
	credit.reader = &x54A2013AliasedOrigin{RootFinalItemReader: host.host, shard: 1, origin: origin0}
	before, journal := qualSP224State(t, meta.store)
	require.ErrorIs(t, credit.Credit(RootFenceDisseminating, 1, ack1, marker1, state1...), ErrRootEffectivity)
	after, afterJournal := qualSP224State(t, meta.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
}
