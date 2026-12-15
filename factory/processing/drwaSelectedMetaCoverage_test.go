package processing

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

func TestC2JSelectedMetaRetainedWindowEvictsOnlyOlderObservations(t *testing.T) {
	hash := blake2b.NewBlake2b()
	unit := testscommon.CreateMemUnit()
	retention, err := newDRWAFinalityEvidenceRetention(unit, hash.Size(), 20, 4096, true)
	require.NoError(t, err)
	record := func(n byte) selectedMetaContextRecord {
		return selectedMetaContextRecord{
			Block: hash.Compute(string([]byte{'b', n})), Parent: hash.Compute("parent"),
			Pre: hash.Compute("pre"), Post: hash.Compute("post"),
			Genesis: hash.Compute("genesis"), Domain: []byte("domain"), Shard: 1,
			PreNonce: 3, PostNonce: 3,
		}
	}
	first, second, third := record(1), record(2), record(3)
	two, err := json.Marshal([]selectedMetaContextRecord{second, third})
	require.NoError(t, err)
	three, err := json.Marshal([]selectedMetaContextRecord{first, second, third})
	require.NoError(t, err)
	require.Greater(t, len(three), len(two))
	history := &selectedMetaContextHistory{retention: retention, maxBytes: len(two)}
	require.NoError(t, history.prepare(first))
	require.NoError(t, history.complete(first.Block, first.Parent, first.Post))
	require.NoError(t, history.prepare(second))
	require.NoError(t, history.complete(second.Block, second.Parent, second.Post))
	require.NoError(t, history.prepare(third))
	expectedSecond := second
	expectedSecond.Complete = true
	got, _, err := history.snapshot()
	require.NoError(t, err)
	require.Equal(t, []selectedMetaContextRecord{expectedSecond, third}, got)
	_, err = history.read(first.Block, first.Parent, first.Shard)
	require.ErrorIs(t, err, storage.ErrKeyNotFound)

	one, err := json.Marshal([]selectedMetaContextRecord{third})
	require.NoError(t, err)
	require.NoError(t, retention.store.Remove([]byte(selectedMetaContextKey)))
	history.maxBytes = len(one)
	require.NoError(t, history.prepare(second))
	require.NoError(t, history.complete(second.Block, second.Parent, second.Post))
	require.NoError(t, history.prepare(third))
	got, _, err = history.snapshot()
	require.NoError(t, err)
	require.Equal(t, []selectedMetaContextRecord{third}, got,
		"a one-record allowance retains the newest complete observation")

	_, err = (*selectedMetaContextHistory)(nil).auxiliaryBytes(selectedMetaReplayKey)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.NoError(t, unit.Put([]byte(selectedMetaReplayKey), make([]byte, len(two)+1)))
	_, err = history.auxiliaryBytes(selectedMetaReplayKey)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
}

func TestC2JSelectedMetaRetentionNeverEvictsPreparedLease(t *testing.T) {
	hash := blake2b.NewBlake2b()
	unit := testscommon.CreateMemUnit()
	retention, err := newDRWAFinalityEvidenceRetention(unit, hash.Size(), 20, 4096, true)
	require.NoError(t, err)
	record := func(label string) selectedMetaContextRecord {
		return selectedMetaContextRecord{Block: hash.Compute("block-" + label), Parent: hash.Compute("parent"),
			Pre: hash.Compute("pre"), Post: hash.Compute("post"), Genesis: hash.Compute("genesis"),
			Domain: []byte("domain"), Shard: 1, PreNonce: 3, PostNonce: 4}
	}
	first, second := record("first"), record("second")
	one, err := json.Marshal([]selectedMetaContextRecord{first})
	require.NoError(t, err)
	history := &selectedMetaContextHistory{retention: retention, maxBytes: len(one)}
	require.NoError(t, history.prepare(first))
	require.ErrorIs(t, history.prepare(second), drwa.ErrFinalityImport,
		"an incomplete native commit lease cannot be evicted to make room")
	got, _, err := history.snapshot()
	require.NoError(t, err)
	require.Equal(t, []selectedMetaContextRecord{first}, got)
	require.ErrorIs(t, history.trimForAuxiliary(1), drwa.ErrFinalityImport,
		"a replay cursor cannot evict an incomplete native commit lease")
}

func TestC2JReplayCursorCopiesCompletionAndRefusesExcess(t *testing.T) {
	hash := blake2b.NewBlake2b()
	original := &selectedMetaReplayCursor{Version: 1,
		Completed: map[string]map[string]bool{"meta": {"mini": true}}}
	copy := cloneSelectedMetaReplayCursor(original)
	require.Equal(t, original.Completed, copy.Completed)
	copy.Completed["meta"]["mini"] = false
	require.True(t, original.Completed["meta"]["mini"], "a resumed branch cannot mutate the saved prefix")
	require.True(t, sameReplayCursor(original, original))
	require.False(t, sameReplayCursor(original, copy), "a changed completion bit cannot resume saved progress")
	require.False(t, sameReplayCursor(original, nil))

	source := &drwaFinalityEvidence{hasher: hash,
		selectedMeta: &selectedMetaContextHistory{maxBytes: 1}}
	_, err := source.replayDigest(original)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
}

func TestC2JReplayCursorLongLagCompletionFitsFixedRecord(t *testing.T) {
	hash := blake2b.NewBlake2b()
	unit := testscommon.CreateMemUnit()
	retention, err := newDRWAFinalityEvidenceRetention(unit, hash.Size(), 20, 8192, true)
	require.NoError(t, err)
	source := &drwaFinalityEvidence{hasher: hash,
		selectedMeta: &selectedMetaContextHistory{retention: retention, maxBytes: 1024}}
	cursor := &selectedMetaReplayCursor{Version: 1, Shard: 1,
		Genesis: hash.Compute("genesis"), Domain: hash.Compute("domain"),
		Target: hash.Compute("selected parent"), Root: hash.Compute("root"),
		Executing: hash.Compute("executing"), ShardHash: hash.Compute("shard"),
		MetaHash: hash.Compute("meta"), Completed: make(map[string]map[string]bool),
		CompletionDigest: make([]byte, hash.Size())}
	for i := 0; i < 160; i++ {
		meta := hex.EncodeToString(hash.Compute(fmt.Sprintf("partial meta %d", i)))
		mini := hex.EncodeToString(hash.Compute(fmt.Sprintf("completed miniblock %d", i)))
		cursor.Completed[meta] = map[string]bool{mini: true}
		source.updateCompletionDigest(cursor, meta, mini, true)
	}
	require.NoError(t, source.saveReplayCursor(cursor),
		"authenticated partial completion state must not refuse at the cursor storage cap")
	require.Equal(t, uint32(2), cursor.Version)
	raw, err := unit.Get([]byte(selectedMetaReplayKey))
	require.NoError(t, err)
	require.LessOrEqual(t, len(raw), source.selectedMeta.maxBytes)
	saved, err := source.loadReplayCursor()
	require.NoError(t, err)
	require.Empty(t, saved.Completed)
	replayed := cloneSelectedMetaReplayCursor(cursor)
	replayed.Version = 1
	require.True(t, sameReplayCursor(replayed, saved), "cold replay authenticates the fixed-size completion commitment")
	replayed.CompletionDigest[0] ^= 1
	require.False(t, sameReplayCursor(replayed, saved), "different partial completion cannot reuse the checkpoint")
}

func TestC2JReplayCursorReadAndWriteBudgets(t *testing.T) {
	hash := blake2b.NewBlake2b()
	unit := testscommon.CreateMemUnit()
	retention, err := newDRWAFinalityEvidenceRetention(unit, hash.Size(), 20, 4096, true)
	require.NoError(t, err)
	source := &drwaFinalityEvidence{hasher: hash,
		selectedMeta: &selectedMetaContextHistory{retention: retention, maxBytes: 4096}}
	cursor := &selectedMetaReplayCursor{Version: 1, Shard: 1,
		Genesis: hash.Compute("genesis"), Domain: hash.Compute("domain"),
		Completed: map[string]map[string]bool{"meta": {"mini": false}}}
	bare, err := json.Marshal(cursor)
	require.NoError(t, err)
	source.selectedMeta.maxBytes = len(bare)
	require.ErrorIs(t, source.saveReplayCursor(cursor), drwa.ErrFinalityImport,
		"a cursor whose digest pushes it past the retained cap cannot be written")
	source.selectedMeta.maxBytes = 1
	require.ErrorIs(t, source.saveReplayCursor(cursor), drwa.ErrFinalityImport,
		"the raw cursor itself must fit before hashing")
	source.selectedMeta.maxBytes = 4096
	require.NoError(t, unit.Put([]byte(selectedMetaReplayKey), []byte("{")))
	_, err = source.loadReplayCursor()
	require.ErrorIs(t, err, drwa.ErrFinalityImport, "malformed progress cannot resume")
	require.NoError(t, unit.Put([]byte(selectedMetaReplayKey), nil))
	_, err = source.loadReplayCursor()
	require.ErrorIs(t, err, drwa.ErrFinalityImport, "empty progress cannot resume")
	require.NoError(t, source.saveReplayCursor(cursor))
	valid, err := unit.Get([]byte(selectedMetaReplayKey))
	require.NoError(t, err)
	require.NoError(t, unit.Put([]byte(selectedMetaContextKey), []byte("other local record")))
	source.selectedMeta.maxBytes = len(valid) + 2
	_, err = source.loadReplayCursor()
	require.ErrorIs(t, err, drwa.ErrFinalityImport,
		"context and cursor share the retained byte allowance on reopen")
}

func TestC2JReplayCursorTrimsOnlyCompletedContext(t *testing.T) {
	hash := blake2b.NewBlake2b()
	unit := testscommon.CreateMemUnit()
	retention, err := newDRWAFinalityEvidenceRetention(unit, hash.Size(), 20, 8192, true)
	require.NoError(t, err)
	record := selectedMetaContextRecord{Block: hash.Compute("block"), Parent: hash.Compute("parent"),
		Pre: hash.Compute("pre"), Post: hash.Compute("post"), Genesis: hash.Compute("genesis"),
		Domain: []byte("domain"), Shard: 1, PreNonce: 3, PostNonce: 4}
	cursor := &selectedMetaReplayCursor{Version: 1, Shard: 1, Genesis: hash.Compute("genesis"),
		Domain: hash.Compute("domain"), Target: hash.Compute("target"), Root: hash.Compute("root"),
		Executing: hash.Compute("executing"), ShardHash: hash.Compute("shard"),
		Completed: map[string]map[string]bool{}}
	history := &selectedMetaContextHistory{retention: retention, maxBytes: 8192}
	source := &drwaFinalityEvidence{hasher: hash, selectedMeta: history}
	require.NoError(t, history.prepare(record))
	require.NoError(t, history.complete(record.Block, record.Parent, record.Post))
	stored, err := json.Marshal([]selectedMetaContextRecord{{
		Block: record.Block, Parent: record.Parent, Pre: record.Pre, Post: record.Post,
		Genesis: record.Genesis, Domain: record.Domain, Shard: record.Shard,
		PreNonce: record.PreNonce, PostNonce: record.PostNonce, Complete: true,
	}})
	require.NoError(t, err)
	digest, err := source.replayDigest(cursor)
	require.NoError(t, err)
	copy := *cursor
	copy.Digest = digest
	cursorRaw, err := json.Marshal(&copy)
	require.NoError(t, err)
	history.maxBytes = len(stored) + len(cursorRaw) - 1
	require.NoError(t, source.saveReplayCursor(cursor))
	_, err = unit.Get([]byte(selectedMetaContextKey))
	require.ErrorIs(t, err, storage.ErrKeyNotFound, "completed observations yield to the authenticated cursor")
	_, err = source.loadReplayCursor()
	require.NoError(t, err)
}
