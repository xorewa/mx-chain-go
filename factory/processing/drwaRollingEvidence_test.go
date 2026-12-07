package processing

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestQualSP222RollingGeometry(t *testing.T) {
	epochs := []config.ChainParametersByEpochConfig{{RoundDuration: 4000}, {EnableEpoch: 1, RoundDuration: 4000}, {EnableEpoch: 2, RoundDuration: 600}}
	for _, tc := range []struct {
		epochs             []config.ChainParametersByEpochConfig
		positions, records uint64
	}{{epochs[:2], 150, 1800}, {epochs, 994, 11928}} {
		p, n, err := rollingEvidenceGeometry(596000, tc.epochs, 3)
		require.NoError(t, err)
		require.Equal(t, tc.positions, p)
		require.Equal(t, tc.records, n)
	}
	for _, tc := range []struct {
		validity, shards uint64
		epochs           []config.ChainParametersByEpochConfig
	}{{0, 3, epochs}, {1, 3, nil}, {1, 0, epochs}, {1, math.MaxUint64, epochs}, {1, 3, []config.ChainParametersByEpochConfig{{}}}, {math.MaxUint64, 3, []config.ChainParametersByEpochConfig{{RoundDuration: 1}}}} {
		_, _, err := rollingEvidenceGeometry(tc.validity, tc.epochs, tc.shards)
		require.ErrorIs(t, err, errRollingEvidencePlan)
	}
}

// Full canonical-window serialization measurement. The specimen has one
// miniblock and one carried result per header, two-member BLS proof widths,
// full native hash widths and actual GogoProto writer encodings. It is not
// a proof of the maximum native header/list size or of all fork traffic.
func TestQualSP222RollingNativeWindowMeasurement(t *testing.T) {
	const validity = uint64(596000)
	p, n, err := rollingEvidenceGeometry(validity, []config.ChainParametersByEpochConfig{{RoundDuration: 4000}, {EnableEpoch: 2, RoundDuration: 600}}, 3)
	require.NoError(t, err)
	mar := &marshal.GogoProtoMarshalizer{}
	hasher := blake2b.NewBlake2b()
	raw := func(v interface{}) []byte { b, e := mar.Marshal(v); require.NoError(t, e); return b }
	hash := hasher.Compute("native specimen root")
	sig := bytes.Repeat([]byte{0xab}, 48)
	var records []rollingEvidenceRecord
	var total uint64 = 9
	for i := uint64(0); i < p; i++ {
		ts := uint64(1796120638000) + i*600
		nonce := 1000 + i
		for _, shard := range []uint32{0, 1, 2, core.MetachainShardId} {
			mb := []block.MiniBlockHeader{{Hash: hash, SenderShardID: shard, ReceiverShardID: 0, TxCount: 1}}
			previous := &block.BaseExecutionResult{HeaderHash: hash, HeaderNonce: nonce - 1, HeaderRound: nonce - 1, HeaderEpoch: 2, RootHash: hash, GasUsed: 100000}
			base := &block.BaseExecutionResult{HeaderNonce: nonce, HeaderRound: nonce, HeaderEpoch: 2, RootHash: hash, GasUsed: 100000}
			unit := dataRetriever.BlockHeaderUnit
			var header, result []byte
			if shard == core.MetachainShardId {
				unit = dataRetriever.MetaBlockUnit
				metaPrevious := &block.BaseMetaExecutionResult{BaseExecutionResult: previous, ValidatorStatsRootHash: hash, AccumulatedFeesInEpoch: big.NewInt(100), DevFeesInEpoch: big.NewInt(1)}
				header = raw(&block.MetaBlockV3{Nonce: nonce, Round: nonce, Epoch: 2, TimestampMs: ts, PrevHash: hash, PrevRandSeed: sig, RandSeed: sig, LeaderSignature: sig, ChainID: []byte("localnet"), MiniBlockHeaders: mb, LastExecutionResult: &block.MetaExecutionResultInfo{NotarizedInRound: nonce, ExecutionResult: metaPrevious}, ExecutionResults: []*block.MetaExecutionResult{{ExecutionResult: metaPrevious, MiniBlockHeaders: mb, ReceiptsHash: hash, DeveloperFees: big.NewInt(1), AccumulatedFees: big.NewInt(100), ExecutedTxCount: 1}}})
				base.HeaderHash = hasher.Compute(string(header))
				result = raw(&block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{BaseExecutionResult: base, ValidatorStatsRootHash: hash, AccumulatedFeesInEpoch: big.NewInt(100), DevFeesInEpoch: big.NewInt(1)}, MiniBlockHeaders: mb, ReceiptsHash: hash, DeveloperFees: big.NewInt(1), AccumulatedFees: big.NewInt(100), ExecutedTxCount: 1})
			} else {
				header = raw(&block.HeaderV3{ShardID: shard, Nonce: nonce, Round: nonce, Epoch: 2, TimestampMs: ts, PrevHash: hash, PrevRandSeed: sig, RandSeed: sig, LeaderSignature: sig, ChainID: []byte("localnet"), MiniBlockHeaders: mb, MetaBlockHashes: [][]byte{hash}, LastExecutionResult: &block.ExecutionResultInfo{NotarizedInRound: nonce, ExecutionResult: previous}, ExecutionResults: []*block.ExecutionResult{{BaseExecutionResult: previous, MiniBlockHeaders: mb, ReceiptsHash: hash, DeveloperFees: big.NewInt(1), AccumulatedFees: big.NewInt(100), ExecutedTxCount: 1}}})
				base.HeaderHash = hasher.Compute(string(header))
				result = raw(&block.ExecutionResult{BaseExecutionResult: base, MiniBlockHeaders: mb, ReceiptsHash: hash, DeveloperFees: big.NewInt(1), AccumulatedFees: big.NewInt(100), ExecutedTxCount: 1})
			}
			proof := raw(&block.HeaderProof{HeaderHash: base.HeaderHash, HeaderNonce: nonce, HeaderRound: nonce, HeaderEpoch: 2, HeaderShardId: shard, PubKeysBitmap: []byte{3}, AggregatedSignature: sig})
			for _, r := range []rollingEvidenceRecord{{unit, base.HeaderHash, header, ts}, {dataRetriever.ProofsUnit, base.HeaderHash, proof, ts}, {dataRetriever.ExecutionResultsUnit, base.HeaderHash, result, ts}} {
				records = append(records, r)
				total += uint64(1 + len(r.hash) + 8 + len(r.raw))
			}
		}
	}
	require.Equal(t, n, uint64(len(records)))
	require.Equal(t, uint64(3820945), total)
	t.Logf("canonical positions=%d records=%d logical key+value bytes=%d", p, n, total)
	path := filepath.Join(t.TempDir(), "rolling")
	s, err := openRollingEvidenceStore(path, validity, n, total, hasher.Size(), true)
	require.NoError(t, err)
	watermark := records[0].timestamp + validity
	plan, err := s.preflight(watermark, records)
	require.NoError(t, err)
	require.Equal(t, total, plan.bytes)
	require.Equal(t, n, plan.records)
	_, err = s.read(records[0].unit, records[0].hash, records[0].timestamp, watermark)
	require.ErrorIs(t, err, vm.ErrDRWAExecution, "preflight does not write")
	require.NoError(t, s.commit(plan))
	extra := rollingEvidenceRecord{dataRetriever.MetaBlockUnit, hasher.Compute("extra"), []byte{1}, watermark}
	_, err = s.preflight(watermark, []rollingEvidenceRecord{extra})
	require.ErrorIs(t, err, errRollingEvidenceCapacity)
	require.NoError(t, s.db.Close())
	// Resource observation only: sum actual regular-file lengths after
	// synchronous commit and close. WAL/manifest/table composition depends
	// on the storage engine and environment; this is not a disk capacity
	// limit or allocation promise.
	var fileBytes int64
	fileCount := 0
	require.NoError(t, filepath.Walk(path, func(_ string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.Mode().IsRegular() {
			fileCount++
			fileBytes += info.Size()
		}
		return nil
	}))
	require.Positive(t, fileCount)
	require.Positive(t, fileBytes)
	t.Logf("SP2-67 retained specimen closed files=%d file-length bytes=%d logical bytes=%d", fileCount, fileBytes, total)
	for _, unit := range []dataRetriever.UnitType{dataRetriever.BlockHeaderUnit, dataRetriever.MetaBlockUnit, dataRetriever.ProofsUnit, dataRetriever.ExecutionResultsUnit} {
		count, totalRaw, maxRaw := 0, 0, 0
		for _, record := range records {
			if record.unit == unit {
				count++
				totalRaw += len(record.raw)
				maxRaw = max(maxRaw, len(record.raw))
			}
		}
		require.Positive(t, count)
		t.Logf("SP2-67 native specimen unit=%d count=%d raw bytes=%d maximum observed bytes=%d", unit, count, totalRaw, maxRaw)
	}
	s, err = openRollingEvidenceStore(path, validity, n, total, hasher.Size(), false)
	require.NoError(t, err)
	defer func() { require.NoError(t, s.db.Close()) }()
	for _, r := range records {
		got, e := s.read(r.unit, r.hash, r.timestamp, watermark)
		require.NoError(t, e)
		require.Equal(t, r.raw, got)
	}
	plan, err = s.preflight(watermark+1, []rollingEvidenceRecord{extra})
	require.NoError(t, err)
	require.Equal(t, n-11, plan.records)
	require.Less(t, plan.bytes, total)
	require.NoError(t, s.commit(plan))
	_, err = s.read(records[0].unit, records[0].hash, records[0].timestamp, watermark+1)
	require.ErrorIs(t, err, errRollingEvidenceExpired)
	require.NotErrorIs(t, err, vm.ErrDRWAExecution)
	missing, err := s.db.Has(rollingEvidenceKey(records[0].unit, records[0].hash), nil)
	require.NoError(t, err)
	require.False(t, missing)
}

func TestQualSP222RollingGuardAndRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rolling")
	_, err := openRollingEvidenceStore(path, 0, 1, 100, 2, true)
	require.Error(t, err)
	_, err = openRollingEvidenceStore(path, 10, 1, 100, 2, false)
	require.Error(t, err)
	s, err := openRollingEvidenceStore(path, 10, 2, 23, 2, true)
	require.NoError(t, err)
	_, err = openRollingEvidenceStore(path, 10, 2, 23, 2, true)
	require.Error(t, err)
	r := rollingEvidenceRecord{dataRetriever.ProofsUnit, []byte("aa"), []byte("abc"), 10}
	p, err := s.preflight(20, []rollingEvidenceRecord{r, r})
	require.NoError(t, err)
	require.Equal(t, uint64(23), p.bytes)
	require.Error(t, s.commit(nil))
	require.NoError(t, s.commit(p))
	require.Error(t, s.commit(p))
	_, err = s.preflight(20, []rollingEvidenceRecord{r, r, r})
	require.ErrorIs(t, err, errRollingEvidenceCapacity)
	_, err = s.preflight(20, []rollingEvidenceRecord{{r.unit, r.hash, bytes.Repeat([]byte{1}, 100), 10}})
	require.ErrorIs(t, err, errRollingEvidenceCapacity)
	_, err = s.preflight(19, nil)
	require.ErrorIs(t, err, errRollingEvidencePlan)
	for _, bad := range []rollingEvidenceRecord{{dataRetriever.TransactionUnit, r.hash, r.raw, 10}, {r.unit, []byte("a"), r.raw, 10}, {r.unit, r.hash, nil, 10}, {r.unit, r.hash, r.raw, 21}, {r.unit, r.hash, []byte("xyz"), 10}} {
		_, err = s.preflight(20, []rollingEvidenceRecord{bad})
		require.ErrorIs(t, err, errRollingEvidencePlan)
	}
	_, err = s.preflight(20, []rollingEvidenceRecord{{r.unit, r.hash, r.raw, 9}})
	require.ErrorIs(t, err, errRollingEvidenceExpired)
	_, err = s.preflight(20, []rollingEvidenceRecord{{r.unit, []byte("bb"), r.raw, 10}})
	require.ErrorIs(t, err, errRollingEvidenceCapacity)
	_, err = s.preflight(20, []rollingEvidenceRecord{r, {r.unit, r.hash, []byte("xyz"), 10}})
	require.ErrorIs(t, err, errRollingEvidencePlan)
	_, err = s.read(r.unit, r.hash, 11, 20)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	_, err = s.read(r.unit, r.hash, 21, 20)
	require.ErrorIs(t, err, errRollingEvidenceExpired)
	require.NoError(t, s.db.Close())
	_, err = openRollingEvidenceStore(path, 10, 2, 22, 2, false)
	require.ErrorIs(t, err, errRollingEvidenceCapacity)
	s, err = openRollingEvidenceStore(path, 10, 2, 23, 2, false)
	require.NoError(t, err)
	p, err = s.preflight(21, nil)
	require.NoError(t, err)
	require.Equal(t, uint64(9), p.bytes)
	require.NoError(t, s.db.Close())
	require.ErrorIs(t, s.commit(p), vm.ErrDRWAExecution)
	_, err = s.preflight(21, nil)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	_, err = s.read(r.unit, r.hash, 10, 20)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.ErrorIs(t, s.commit(p), vm.ErrDRWAExecution)
	s, err = openRollingEvidenceStore(path, 10, 2, 23, 2, false)
	require.NoError(t, err)
	require.NoError(t, s.db.Put([]byte{1}, binary.BigEndian.AppendUint64(nil, 10), nil))
	_, err = s.preflight(20, nil)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.NoError(t, s.db.Delete([]byte{1}, nil))
	require.NoError(t, s.db.Put(rollingEvidenceWatermark, []byte{1}, nil))
	require.NoError(t, s.db.Close())
	_, err = openRollingEvidenceStore(path, 10, 2, 23, 2, false)
	require.ErrorIs(t, err, errRollingEvidencePlan)
}

// The isolated rolling allocation survives the actual upstream epoch pruner;
// a synthetic owner drives the authenticated time boundary explicitly.
func TestQualSP222RollingNativePrune(t *testing.T) {
	root := t.TempDir()
	unit := dataRetriever.MetaBlockUnit
	h := blake2b.NewBlake2b()
	raw, err := (&marshal.GogoProtoMarshalizer{}).Marshal(&block.MetaBlockV3{Epoch: 2, Nonce: 1, Round: 1, TimestampMs: 1000})
	require.NoError(t, err)
	hash := h.Compute(string(raw))
	native, handler := qualEvidenceNativeStorer(t, root, unit, 2)
	require.NoError(t, native.PutInEpoch(hash, raw, 2))
	path := filepath.Join(root, "rolling")
	s, err := openRollingEvidenceStore(path, 596000, 1, 1024, h.Size(), true)
	require.NoError(t, err)
	p, err := s.preflight(1000, []rollingEvidenceRecord{{unit, hash, raw, 1000}})
	require.NoError(t, err)
	require.NoError(t, s.commit(p))
	for ep := uint32(3); ep <= 6; ep++ {
		handler.EpochStartAction(&block.Header{Epoch: ep})
		next := filepath.Join(root, unit.String(), fmt.Sprint(ep+1), "CURRENT")
		require.Eventually(t, func() bool { _, e := os.Stat(next); return e == nil }, 3*time.Second, 10*time.Millisecond)
	}
	native.ClearCache()
	_, err = native.GetFromEpoch(hash, 2)
	require.Error(t, err)
	require.NoFileExists(t, filepath.Join(root, unit.String(), "2", "CURRENT"))
	require.NoError(t, native.Close())
	require.NoError(t, s.db.Close())
	s, err = openRollingEvidenceStore(path, 596000, 1, 1024, h.Size(), false)
	require.NoError(t, err)
	defer func() { require.NoError(t, s.db.Close()) }()
	p, err = s.preflight(597000, nil)
	require.NoError(t, err)
	require.NoError(t, s.commit(p))
	got, err := s.read(unit, hash, 1000, 597000)
	require.NoError(t, err)
	require.Equal(t, raw, got)
	p, err = s.preflight(597001, nil)
	require.NoError(t, err)
	require.NoError(t, s.commit(p))
	require.Zero(t, p.records)
	_, err = s.read(unit, hash, 1000, 597001)
	require.ErrorIs(t, err, errRollingEvidenceExpired)
}
