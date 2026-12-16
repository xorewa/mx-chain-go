package processing

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
)

// The Round 51 warning after the one-time legacy-header selection refusal
// is the old bounded journal refusing an otherwise valid V3 anchor. This
// reproduces the refusal before and after an on-disk reopen with no LEG refs;
// the startup guard in the companion test prevents this state from running.
func TestQualX76EXT3LegacyJournalAnchorRefusalSurvivesRestart(t *testing.T) {
	root := filepath.Join(t.TempDir(), "observer3", "db", "storage")
	require.NoError(t, os.MkdirAll(root, 0700))
	limits := config.DRWAInitialProgrammeLimits{RecordBytes: 4096, AggregateBytes: 8192}
	service := dataRetriever.NewChainStorer()
	pins, err := openDRWAFinalityEvidenceRetention(service, root, qualEvidenceDBConfig(), 32, limits, true)
	require.NoError(t, err)
	selectedHash := bytes.Repeat([]byte{0xfd}, 32)
	entries := make([]finalityEvidencePin, 0, 13)
	for i := byte(1); i <= 11; i++ {
		entries = append(entries, finalityEvidencePin{Unit: dataRetriever.BlockHeaderUnit, Epoch: 2,
			Hash: bytes.Repeat([]byte{i}, 32), Record: bytes.Repeat([]byte{'H'}, 200),
			Consumers: [][]byte{bytes.Repeat([]byte{i + 20}, 32)}})
	}
	for _, unit := range []dataRetriever.UnitType{dataRetriever.MetaBlockUnit, dataRetriever.ExecutionResultsUnit} {
		entries = append(entries, finalityEvidencePin{Unit: unit, Epoch: 2, Hash: selectedHash,
			Record: bytes.Repeat([]byte{'V'}, 200), Consumers: [][]byte{bytes.Repeat([]byte{0xef}, 32)}})
	}
	sort.Slice(entries, func(i, j int) bool { return finalityPinCompare(entries[i], entries[j]) < 0 })
	// Fill only the last native record so adding the pair of anchor identities
	// exceeds 8 KiB without changing entry count or inventing a LEG reference.
	for n := 200; n < 4096; n++ {
		entries[0].Record = bytes.Repeat([]byte{'H'}, n)
		raw, marshalErr := json.Marshal(entries)
		require.NoError(t, marshalErr)
		if len(raw) > 8000 {
			require.LessOrEqual(t, len(raw), 8192)
			break
		}
	}
	require.NoError(t, pins.persist(entries))
	before, err := pins.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	require.Greater(t, len(before), 8000)
	ref := drwa.RegistrationAckAnchorSnapshot{Nonce: 140, Hash: selectedHash, Root: bytes.Repeat([]byte{0xab}, 32)}
	records := []drwa.RegistrationAckRecordSnapshot{
		{Unit: dataRetriever.MetaBlockUnit, Shard: core.MetachainShardId, Epoch: 2, Hash: selectedHash, Record: bytes.Repeat([]byte{'V'}, 200)},
		{Unit: dataRetriever.ExecutionResultsUnit, Shard: core.MetachainShardId, Epoch: 2, Hash: selectedHash, Record: bytes.Repeat([]byte{'V'}, 200)},
	}
	check := func(p *drwaFinalityEvidenceRetention) {
		t.Helper()
		require.ErrorIs(t, p.replaceRegistrationAnchor(ref, records), drwa.ErrFinalityImport)
		after, readErr := p.store.Get([]byte(finalityRetentionKey))
		require.NoError(t, readErr)
		require.Equal(t, before, after)
		refs, readErr := p.registrationAckReferences()
		require.NoError(t, readErr)
		require.Empty(t, refs)
	}
	check(pins)
	require.NoError(t, service.CloseAll())
	service = dataRetriever.NewChainStorer()
	defer func() { require.NoError(t, service.CloseAll()) }()
	pins, err = openDRWAFinalityEvidenceRetention(service, root, qualEvidenceDBConfig(), 32, limits, false)
	require.NoError(t, err)
	check(pins)
}
