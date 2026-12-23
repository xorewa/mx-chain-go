package processing

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/data/typeConverters/uint64ByteSlice"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Every record in these tests is synthetic (newSyntheticDRWAProvenance). They
// qualify the load-only design mechanics only, never an original deployment.

type sp259GenesisHeaderStore struct {
	values map[dataRetriever.UnitType]map[string][]byte
	reads  int
}

func (s *sp259GenesisHeaderStore) Get(unit dataRetriever.UnitType, key []byte) ([]byte, error) {
	s.reads++
	if value, ok := s.values[unit][string(key)]; ok {
		return bytes.Clone(value), nil
	}
	return nil, errors.New("synthetic key not found")
}

func (s *sp259GenesisHeaderStore) put(unit dataRetriever.UnitType, key, value []byte) {
	if s.values == nil {
		s.values = make(map[dataRetriever.UnitType]map[string][]byte)
	}
	if s.values[unit] == nil {
		s.values[unit] = make(map[string][]byte)
	}
	s.values[unit][string(key)] = bytes.Clone(value)
}

// The original factory stores its own genesis header and nonce slot before
// it writes the capture (drwaOriginalGenerationCapture.go). Reproduce that.
func sp259RetainedGenesisStore(t *testing.T, f *syntheticDRWAProvenanceFixture, shard uint32) *sp259GenesisHeaderStore {
	t.Helper()
	slot := 7 + int(shard)
	if shard == core.MetachainShardId {
		slot = 7 + int(f.expected.shardCount)
	}
	raw := f.fields[slot]
	hash := f.h.Compute(string(raw))
	store := &sp259GenesisHeaderStore{}
	store.put(dataRetriever.GetHeadersDataUnit(shard), hash, raw)
	store.put(dataRetriever.GetHdrNonceHashDataUnit(shard), uint64ByteSlice.NewBigEndianConverter().ToByteSlice(f.expected.genesisNonce), hash)
	return store
}

func TestQualSP259GenesisEpochPlanRebuildsTheOriginalHeaderVector(t *testing.T) {
	for _, role := range []uint32{0, 1, core.MetachainShardId} {
		f := newSyntheticDRWAProvenance(t, filepath.Join(t.TempDir(), "chain"), role)
		headers, self, err := f.unit.readOriginalGenesisVector(f.expected, f.m, f.h)
		require.NoError(t, err)
		require.Len(t, headers, int(f.expected.shardCount)+1)
		for slot := uint32(0); slot <= f.expected.shardCount; slot++ {
			shard := slot
			if slot == f.expected.shardCount {
				shard = core.MetachainShardId
			}
			raw, marshalErr := f.m.Marshal(headers[shard])
			require.NoError(t, marshalErr)
			require.Equal(t, f.fields[7+int(slot)], raw, "shard %d header must be the exact captured original", shard)
			require.Equal(t, shard, headers[shard].GetShardID())
		}
		meta, err := f.m.Marshal(headers[core.MetachainShardId])
		require.NoError(t, err)
		require.Equal(t, f.identity.Header(), meta)
		require.Equal(t, f.identity.GenesisHash(), f.h.Compute(string(meta)))

		store := sp259RetainedGenesisStore(t, f, role)
		plan, err := newDRWAGenesisEpochRestartPlan(headers, self, role, store, uint64ByteSlice.NewBigEndianConverter(), f.h)
		require.NoError(t, err)
		require.Equal(t, f.h.Compute(string(self.raw)), plan.selfHash)
		require.Equal(t, 2, store.reads, "the plan reads the own header and nonce slot once each")
	}
}

func TestQualSP259GenesisEpochPlanRefusals(t *testing.T) {
	const role = uint32(1)
	t.Run("current shard differs from the original role", func(t *testing.T) {
		f := newSyntheticDRWAProvenance(t, filepath.Join(t.TempDir(), "chain"), role)
		f.expected.shardID = 0
		headers, self, err := f.unit.readOriginalGenesisVector(f.expected, f.m, f.h)
		require.ErrorIs(t, err, errDRWAProvenanceMismatch)
		require.Nil(t, headers)
		require.Nil(t, self)
	})
	t.Run("independent pin differs", func(t *testing.T) {
		f := newSyntheticDRWAProvenance(t, filepath.Join(t.TempDir(), "chain"), role)
		f.expected.recordSHA256[0] ^= 1
		_, _, err := f.unit.readOriginalGenesisVector(f.expected, f.m, f.h)
		require.ErrorIs(t, err, errDRWAProvenanceMismatch)
	})
	t.Run("capture missing", func(t *testing.T) {
		f := newSyntheticDRWAProvenance(t, filepath.Join(t.TempDir(), "chain"), role)
		delete(f.db.values, drwaOriginalGenerationProvenanceKey)
		_, _, err := f.unit.readOriginalGenesisVector(f.expected, f.m, f.h)
		require.ErrorIs(t, err, errDRWAProvenanceMissing)
	})
	t.Run("no unit", func(t *testing.T) {
		var unit *drwaIdentityUnit
		_, _, err := unit.readOriginalGenesisVector(drwaOriginalGenerationExpectation{}, nil, nil)
		require.ErrorIs(t, err, errDRWAProvenanceMissing)
	})
	t.Run("capture replaced after verification", func(t *testing.T) {
		f := newSyntheticDRWAProvenance(t, filepath.Join(t.TempDir(), "chain"), role)
		swapped := &sp259SwappingCapture{syntheticDRWAProvenanceDB: f.db}
		f.unit.provenance = swapped
		_, _, err := f.unit.readOriginalGenesisVector(f.expected, f.m, f.h)
		require.ErrorIs(t, err, errDRWAProvenanceMismatch)
		require.Equal(t, 2, swapped.opens)
	})
	t.Run("capture cannot be reopened", func(t *testing.T) {
		f := newSyntheticDRWAProvenance(t, filepath.Join(t.TempDir(), "chain"), role)
		f.unit.provenance = &sp259SwappingCapture{syntheticDRWAProvenanceDB: f.db, reopenErr: errors.New("synthetic reopen failure")}
		headers, _, err := f.unit.readOriginalGenesisVector(f.expected, f.m, f.h)
		require.ErrorIs(t, err, errDRWAProvenanceReadFailed)
		require.Nil(t, headers)
	})
	t.Run("capture removed after verification", func(t *testing.T) {
		f := newSyntheticDRWAProvenance(t, filepath.Join(t.TempDir(), "chain"), role)
		f.unit.provenance = &sp259SwappingCapture{syntheticDRWAProvenanceDB: f.db, emptied: true}
		headers, _, err := f.unit.readOriginalGenesisVector(f.expected, f.m, f.h)
		require.ErrorIs(t, err, errDRWAProvenanceMissing)
		require.Nil(t, headers)
	})

	f := newSyntheticDRWAProvenance(t, filepath.Join(t.TempDir(), "chain"), role)
	headers, self, err := f.unit.readOriginalGenesisVector(f.expected, f.m, f.h)
	require.NoError(t, err)
	conv := uint64ByteSlice.NewBigEndianConverter()
	for name, change := range map[string]func(*sp259GenesisHeaderStore, []byte){
		"own header absent": func(s *sp259GenesisHeaderStore, hash []byte) {
			delete(s.values[dataRetriever.GetHeadersDataUnit(role)], string(hash))
		},
		"own header bytes differ": func(s *sp259GenesisHeaderStore, hash []byte) {
			s.values[dataRetriever.GetHeadersDataUnit(role)][string(hash)][0] ^= 1
		},
		"nonce slot absent": func(s *sp259GenesisHeaderStore, _ []byte) {
			s.values[dataRetriever.GetHdrNonceHashDataUnit(role)] = nil
		},
		"nonce slot names another header": func(s *sp259GenesisHeaderStore, hash []byte) {
			s.put(dataRetriever.GetHdrNonceHashDataUnit(role), conv.ToByteSlice(f.expected.genesisNonce), append(bytes.Clone(hash[1:]), 0))
		},
	} {
		store := sp259RetainedGenesisStore(t, f, role)
		change(store, self.hash)
		plan, planErr := newDRWAGenesisEpochRestartPlan(headers, self, role, store, conv, f.h)
		require.ErrorIs(t, planErr, errDRWAProvenanceMismatch, name)
		require.Nil(t, plan, name)
		if name == "own header absent" || name == "nonce slot absent" {
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(planErr), name)
		}
	}
	store := sp259RetainedGenesisStore(t, f, role)
	_, err = newDRWAGenesisEpochRestartPlan(headers, self, 0, store, conv, f.h)
	require.ErrorIs(t, err, errDRWAProvenanceMismatch, "another shard's slot is not this role's header")
	_, err = newDRWAGenesisEpochRestartPlan(headers, nil, role, store, conv, f.h)
	require.ErrorIs(t, err, errDRWAProvenanceMissing)
	_, err = newDRWAGenesisEpochRestartPlan(headers, self, role, nil, conv, f.h)
	require.ErrorIs(t, err, errDRWAProvenanceMissing)
	tampered := *self
	tampered.hash = bytes.Clone(self.hash)
	tampered.hash[0] ^= 1
	_, err = newDRWAGenesisEpochRestartPlan(headers, &tampered, role, store, conv, f.h)
	require.ErrorIs(t, err, errDRWAProvenanceMismatch)
}

// Serves the verified record on the first open and a different, validly
// framed record on the second: the vector must come from the pinned bytes.
type sp259SwappingCapture struct {
	*syntheticDRWAProvenanceDB
	opens     int
	reopenErr error
	emptied   bool
}

func (s *sp259SwappingCapture) openCapture() (drwaProvenanceCapture, error) {
	s.opens++
	if s.opens == 1 {
		return s.syntheticDRWAProvenanceDB, nil
	}
	if s.reopenErr != nil {
		return nil, s.reopenErr
	}
	if s.emptied {
		return &syntheticDRWAProvenanceDB{values: map[string][]byte{}, faults: map[string]error{}}, nil
	}
	var record batch.Batch
	if err := record.Unmarshal(s.values[drwaOriginalGenerationProvenanceKey]); err != nil {
		return nil, err
	}
	record.Data[len(record.Data)-2] = bytes.Clone(record.Data[len(record.Data)-3])
	raw, err := record.Marshal()
	if err != nil {
		return nil, err
	}
	values := make(map[string][]byte, len(s.values))
	for key, value := range s.values {
		values[key] = value
	}
	values[drwaOriginalGenerationProvenanceKey] = raw
	if sha256.Sum256(raw) == sha256.Sum256(s.values[drwaOriginalGenerationProvenanceKey]) {
		return nil, errors.New("swap did not change the record")
	}
	return &syntheticDRWAProvenanceDB{values: values, faults: map[string]error{}}, nil
}

func TestQualSP259GenesisEpochPlanDecoderRefusesTornVectors(t *testing.T) {
	f := newSyntheticDRWAProvenance(t, filepath.Join(t.TempDir(), "chain"), 1)
	raw := f.db.values[drwaOriginalGenerationProvenanceKey]
	headers, err := decodeDRWAOriginalGenesisVector(raw, f.expected.shardCount, f.m)
	require.NoError(t, err)
	require.Len(t, headers, 3)

	for name, input := range map[string][]byte{
		"truncated metadata": raw[:5],
		"missing meta header": func() []byte {
			short, marshalErr := f.m.Marshal(&batch.Batch{Data: f.fields[:len(f.fields)-1]})
			require.NoError(t, marshalErr)
			return short
		}(),
		"trailing field": func() []byte {
			long, marshalErr := f.m.Marshal(&batch.Batch{Data: append(append([][]byte{}, f.fields...), []byte("extra"))})
			require.NoError(t, marshalErr)
			return long
		}(),
		"non-canonical shard header": func() []byte {
			fields := append([][]byte{}, f.fields...)
			// An unknown field 99 decodes but is not the canonical encoding.
			fields[7] = append(bytes.Clone(fields[7]), 0x98, 0x06, 0x01)
			extended, marshalErr := f.m.Marshal(&batch.Batch{Data: fields})
			require.NoError(t, marshalErr)
			return extended
		}(),
		"shard header in the meta slot": func() []byte {
			fields := append([][]byte{}, f.fields...)
			fields[len(fields)-1] = fields[7]
			swapped, marshalErr := f.m.Marshal(&batch.Batch{Data: fields})
			require.NoError(t, marshalErr)
			return swapped
		}(),
	} {
		decoded, decodeErr := decodeDRWAOriginalGenesisVector(input, f.expected.shardCount, f.m)
		require.ErrorIs(t, decodeErr, errDRWAProvenanceTorn, name)
		require.Nil(t, decoded, name)
	}
}

// O19 = A: the design stays inactive. No production code may call it until
// the independent validation is recorded and the refusal is lifted by its own
// reviewed change; this fails as soon as a production caller appears.
func TestQualSP259GenesisEpochPlanHasNoProductionCaller(t *testing.T) {
	cmd := exec.Command("git", "grep", "-n", "-E", `readOriginalGenesisVector\(|newDRWAGenesisEpochRestartPlan\(|decodeDRWAOriginalGenesisVector\(`,
		"--", "*.go", ":!*_test.go")
	cmd.Dir = "../.."
	out, err := cmd.Output()
	require.NoError(t, err, "the census must find the committed declarations")
	declarations := 0
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		file, text, _ := strings.Cut(line, ":")
		_, text, _ = strings.Cut(text, ":")
		require.Equal(t, "factory/processing/drwaGenesisEpochRestartPlan.go", file, line)
		text = strings.TrimSpace(text)
		if strings.HasPrefix(text, "func ") {
			declarations++
			continue
		}
		require.True(t, strings.HasPrefix(text, "headers, err := decodeDRWAOriginalGenesisVector("), line)
	}
	require.Equal(t, 3, declarations)
}
