package processing

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/opt"
)

// EXT-6 ACK partition bound measurement (R2 proposal input, re-runnable):
//
//	EXT6_ACK_BOUND_MEASURE=1 go test ./factory/processing/ -run TestQualClaudeExt6AckBoundMeasurement -v
//
// Measures, with the real journal codec and partition keys, the stored size of
// every pin one registration LEG holds in the ACK partition. Ceilings that are
// inputs (not measurements) are passed in by the caller of the script:
//
//	EXT6_HEADER_CEILING  upstream native ceiling of one header (and of one
//	                     execution result, which a V3 header carries)
//	EXT6_TRIE_BYTES      the hold's own trie path byte bound
//	                     (RecipientEvidenceBytes = startup AggregateBytes)
//	EXT6_MAX_EVER_TOKENS startup record MinimumMaxEverTokens
func TestQualClaudeExt6AckBoundMeasurement(t *testing.T) {
	if os.Getenv("EXT6_ACK_BOUND_MEASURE") != "1" {
		t.Skip("measurement only")
	}
	var headerCeiling, trieBytes, maxEver int
	_, err := fmt.Sscan(os.Getenv("EXT6_HEADER_CEILING")+" "+os.Getenv("EXT6_TRIE_BYTES")+" "+os.Getenv("EXT6_MAX_EVER_TOKENS"),
		&headerCeiling, &trieBytes, &maxEver)
	require.NoError(t, err)
	hasher := blake2b.NewBlake2b()
	// Upstream token identifier maximum: ticker <= 10 (maxLengthForTickerName),
	// "-", and a hex suffix of the 3-byte random sequence advanced by at most
	// 50 retries (vm/systemSmartContracts/esdt.go:24-28,802-811): <= 7 digits.
	token := bytes.Repeat([]byte{'T'}, 10+1+7)
	ref := drwa.RegistrationAckReferenceSnapshot{Consumer: hasher.Compute("leg"), Token: token,
		Effect: hasher.Compute("effect"), Outcome: hasher.Compute("outcome"), Leg: 4294967294, Shard: 4294967294}
	pinOverhead := func(unit dataRetriever.UnitType) int {
		pin := finalityEvidencePin{Unit: unit, Hash: hasher.Compute("pin"), Epoch: 4294967295, Record: []byte{1},
			Consumers: [][]byte{ref.Consumer}, Registration: []drwa.RegistrationAckReferenceSnapshot{ref}}
		parts, err := nativeJournalParts([]finalityEvidencePin{pin})
		require.NoError(t, err)
		require.Len(t, parts, 1)
		for key, part := range parts {
			require.Equal(t, byte(nativeJournalAck), key[len(nativeJournalPrefix)])
			return len(key) + len(part.value()) - len(pin.Record)
		}
		return 0
	}
	// A further LEG holding the same pin adds its consumer and reference.
	shared := func() int {
		other := ref
		other.Consumer = hasher.Compute("other leg")
		one, err := nativeJournalParts([]finalityEvidencePin{{Unit: dataRetriever.UserAccountsUnit, Hash: hasher.Compute("pin"), Epoch: 4294967295,
			Record: []byte{1}, Consumers: [][]byte{ref.Consumer}, Registration: []drwa.RegistrationAckReferenceSnapshot{ref}}})
		require.NoError(t, err)
		consumers := [][]byte{ref.Consumer, other.Consumer}
		if bytes.Compare(consumers[0], consumers[1]) > 0 {
			consumers[0], consumers[1] = consumers[1], consumers[0]
		}
		registration := []drwa.RegistrationAckReferenceSnapshot{ref, other}
		if bytes.Compare(registration[0].Consumer, registration[1].Consumer) > 0 {
			registration[0], registration[1] = registration[1], registration[0]
		}
		two, err := nativeJournalParts([]finalityEvidencePin{{Unit: dataRetriever.UserAccountsUnit, Hash: hasher.Compute("pin"), Epoch: 4294967295,
			Record: []byte{1}, Consumers: consumers, Registration: registration}})
		require.NoError(t, err)
		var a, b int
		for _, part := range one {
			a = len(part.value())
		}
		for _, part := range two {
			b = len(part.value())
		}
		return b - a
	}()
	header := pinOverhead(dataRetriever.BlockHeaderUnit)
	node := pinOverhead(dataRetriever.UserAccountsUnit)
	result := pinOverhead(dataRetriever.ExecutionResultsUnit)
	// A Patricia path over a 32-byte key (accounts trie address, hashed data
	// trie key) has at most 64 nibble levels plus its leaf: 65 nodes per trie.
	const nodesPerLeg = 2 * (2*32 + 1)
	perLegBytes := (header + headerCeiling) + (result + headerCeiling) + trieBytes + nodesPerLeg*node
	perLegEntries := 1 + nodesPerLeg + 1
	// The metachain anchor: one MetaBlock and its execution result.
	anchor := 2 * (header + headerCeiling)
	t.Logf("measured: pin overhead header=%d node=%d result=%d bytes; each further LEG on a shared pin +%d bytes", header, node, result, shared)
	t.Logf("inputs: header ceiling=%d trie path bytes=%d MaxEverTokens=%d nodes per leg<=%d", headerCeiling, trieBytes, maxEver, nodesPerLeg)
	t.Logf("per LEG: <= %d bytes, <= %d entries; anchor <= %d bytes, 2 entries", perLegBytes, perLegEntries, anchor)
	t.Logf("ACK partition: AckBytes <= %d, AckEntries <= %d", maxEver*perLegBytes+anchor, maxEver*perLegEntries+2)
}

// TestQualClaudeExt6AckBoundObservedSizes reports the record sizes observed
// in a copy of a run's native storage units (measured-realistic inputs):
//
//	EXT6_ACK_OBSERVED_ROOT=<copy of the run's node working dirs> go test ./factory/processing/ -run TestQualClaudeExt6AckBoundObservedSizes -v
//
// Every LevelDB named BlockHeaders, MetaBlock, ExecutionResults, Proofs or
// AccountsTrie under the root (or a numbered shard of one) is opened
// read-only; the largest value and the count of values per unit are printed.
func TestQualClaudeExt6AckBoundObservedSizes(t *testing.T) {
	root := os.Getenv("EXT6_ACK_OBSERVED_ROOT")
	if root == "" {
		t.Skip("measurement only")
	}
	type stat struct{ max, count, dirs int }
	stats := make(map[string]*stat)
	units := map[string]bool{"BlockHeaders": true, "MetaBlock": true, "ExecutionResults": true, "Proofs": true, "AccountsTrie": true}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return err
		}
		// A unit is either one LevelDB or sharded into numbered LevelDBs.
		name := d.Name()
		if !units[name] {
			name = filepath.Base(filepath.Dir(path))
			if !units[name] {
				return nil
			}
		}
		db, err := leveldb.OpenFile(path, &opt.Options{ReadOnly: true, ErrorIfMissing: true})
		if err != nil {
			return nil // not a LevelDB unit (for example a pruned or empty directory)
		}
		defer func() { _ = db.Close() }()
		s := stats[name]
		if s == nil {
			s = &stat{}
			stats[name] = s
		}
		s.dirs++
		iter := db.NewIterator(nil, nil)
		defer iter.Release()
		for iter.Next() {
			s.count++
			s.max = max(s.max, len(iter.Value()))
		}
		return iter.Error()
	})
	require.NoError(t, err)
	for _, name := range []string{"BlockHeaders", "MetaBlock", "ExecutionResults", "Proofs", "AccountsTrie"} {
		if s := stats[name]; s != nil {
			t.Logf("observed %s: units=%d values=%d max value bytes=%d", name, s.dirs, s.count, s.max)
		}
	}
}
