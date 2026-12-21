package processing

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"sync"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/opt"
)

// Canonical positions are inclusive. A mixed-epoch window cannot contain
// more positions than a window entirely in its shortest configured round.
// This counts canonical records, not competing branches or delayed carriers.
func rollingEvidenceGeometry(validity uint64, epochs []config.ChainParametersByEpochConfig, shards uint64) (positions, records uint64, err error) {
	if validity == 0 || len(epochs) == 0 || shards == 0 || shards >= math.MaxUint64/3 {
		return 0, 0, errRollingEvidencePlan
	}
	shortest := uint64(math.MaxUint64)
	for _, epoch := range epochs {
		if epoch.RoundDuration == 0 {
			return 0, 0, errRollingEvidencePlan
		}
		shortest = min(shortest, epoch.RoundDuration)
	}
	intervals := validity / shortest
	perPosition := (shards + 1) * 3
	if intervals >= math.MaxUint64/perPosition {
		return 0, 0, errRollingEvidencePlan
	}
	positions = intervals + 1
	return positions, positions * perPosition, nil
}

var (
	errRollingEvidenceCapacity = errors.New("rolling evidence capacity unavailable")
	errRollingEvidencePlan     = errors.New("invalid rolling evidence plan")
	errRollingEvidenceExpired  = errors.New("rolling evidence outside certificate window")
)

// This separate allocation is not a named-consumer pin. Its inputs must be
// supplied by a native commit owner with the complete authenticated save set
// and a monotonic, irreversible chain-time watermark, not by a transaction or
// a validator's local clock. No product caller is installed by this component.
// Key = unit byte + native hash. Value = source timestamp (ms) + exact bytes.
// The logical bound counts every persisted key and value, including the
// watermark; it does not claim to cap LevelDB's WAL/compaction disk overhead.
type rollingEvidenceRecord struct {
	unit      dataRetriever.UnitType
	hash, raw []byte
	timestamp uint64
}

type rollingEvidenceStore struct {
	mu                             sync.Mutex
	db                             *leveldb.DB
	validity, maxRecords, maxBytes uint64
	hashBytes                      int
	watermark                      uint64
	generation                     uint64
	failure                        error
}

var rollingEvidenceWatermark = []byte{0}

type rollingEvidencePlan struct {
	owner                                 *rollingEvidenceStore
	generation, watermark, records, bytes uint64
	batch                                 *leveldb.Batch
}

func openRollingEvidenceStore(path string, validity, maxRecords, maxBytes uint64, hashBytes int, fresh bool) (*rollingEvidenceStore, error) {
	if validity == 0 || maxRecords == 0 || maxBytes < 9 || hashBytes <= 0 {
		return nil, errRollingEvidencePlan
	}
	db, err := leveldb.OpenFile(path, &opt.Options{ErrorIfExist: fresh, ErrorIfMissing: !fresh})
	if err != nil {
		return nil, err
	}
	s := &rollingEvidenceStore{db: db, validity: validity, maxRecords: maxRecords, maxBytes: maxBytes, hashBytes: hashBytes}
	if fresh {
		err = db.Put(rollingEvidenceWatermark, make([]byte, 8), &opt.WriteOptions{Sync: true})
	} else {
		var raw []byte
		raw, err = db.Get(rollingEvidenceWatermark, nil)
		if err == nil && len(raw) != 8 {
			err = errRollingEvidencePlan
		}
		if err == nil {
			s.watermark = binary.BigEndian.Uint64(raw)
		}
	}
	if err == nil {
		_, err = s.prepare(s.watermark, nil)
	}
	if err != nil {
		return nil, errors.Join(err, db.Close())
	}
	return s, nil
}

func rollingEvidenceKey(unit dataRetriever.UnitType, hash []byte) []byte {
	return append([]byte{byte(unit)}, hash...)
}

// preflight is read-only. The returned batch is owned by this store and can
// only be committed at the generation at which the preflight was performed.
func (s *rollingEvidenceStore) preflight(watermark uint64, records []rollingEvidenceRecord) (*rollingEvidencePlan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.prepare(watermark, records)
}

func (s *rollingEvidenceStore) prepare(watermark uint64, records []rollingEvidenceRecord) (*rollingEvidencePlan, error) {
	if s.failure != nil {
		return nil, s.failure
	}
	if watermark < s.watermark {
		return nil, errRollingEvidencePlan
	}
	if uint64(len(records)) > s.maxRecords {
		return nil, errRollingEvidenceCapacity
	}
	p := &rollingEvidencePlan{owner: s, generation: s.generation, watermark: watermark, bytes: 9, batch: new(leveldb.Batch)}
	// Account for actual retained bytes, not a guessed constant per object.
	// No eviction is allowed at the inclusive endpoint.
	it := s.db.NewIterator(nil, nil)
	defer it.Release()
	for it.Next() {
		key, value := it.Key(), it.Value()
		if bytes.Equal(key, rollingEvidenceWatermark) {
			continue
		}
		if len(key) != s.hashBytes+1 || !finalityRetentionUnit(dataRetriever.UnitType(key[0])) || len(value) <= 8 {
			return nil, vm.DRWALocalRecordFault("prepare")
		}
		ts := binary.BigEndian.Uint64(value)
		if ts > s.watermark || s.watermark-ts > s.validity {
			return nil, vm.DRWALocalRecordFault("prepare")
		}
		if watermark-ts > s.validity {
			p.batch.Delete(key)
			continue
		}
		p.records++
		size := uint64(len(key)) + uint64(len(value))
		if p.records > s.maxRecords || size > s.maxBytes-p.bytes {
			return nil, errRollingEvidenceCapacity
		}
		p.bytes += size
	}
	if err := it.Error(); err != nil {
		// This node's own rolling evidence store failed its iteration.
		return nil, vm.DRWALocalRecordFault("rolling evidence iteration", err)
	}
	seen := make(map[string][]byte, len(records))
	for _, r := range records {
		if !finalityRetentionUnit(r.unit) || len(r.hash) != s.hashBytes || len(r.raw) == 0 || r.timestamp > watermark {
			return nil, errRollingEvidencePlan
		}
		if watermark-r.timestamp > s.validity {
			return nil, errRollingEvidenceExpired
		}
		key := rollingEvidenceKey(r.unit, r.hash)
		if uint64(len(r.raw))+uint64(len(key))+8 > s.maxBytes-9 {
			return nil, errRollingEvidenceCapacity
		}
		value := binary.BigEndian.AppendUint64(nil, r.timestamp)
		value = append(value, r.raw...)
		if prior, ok := seen[string(key)]; ok {
			if !bytes.Equal(prior, value) {
				return nil, errRollingEvidencePlan
			}
			continue
		}
		seen[string(key)] = value
		prior, err := s.db.Get(key, nil)
		if err != nil && !errors.Is(err, leveldb.ErrNotFound) {
			// A store error other than the absent record is this node's
			// own store (node-local, cause kept).
			return nil, vm.DRWALocalRecordFault("rolling evidence record", err)
		}
		if held := err == nil; held {
			if !bytes.Equal(prior, value) {
				return nil, errRollingEvidencePlan
			}
			continue
		}
		size := uint64(len(key)) + uint64(len(value))
		if p.records >= s.maxRecords || size > s.maxBytes-p.bytes {
			return nil, errRollingEvidenceCapacity
		}
		p.records++
		p.bytes += size
		p.batch.Put(key, value)
	}
	p.batch.Put(rollingEvidenceWatermark, binary.BigEndian.AppendUint64(nil, watermark))
	return p, nil
}

func (s *rollingEvidenceStore) commit(p *rollingEvidencePlan) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failure != nil {
		return s.failure
	}
	if p == nil || p.owner != s || p.generation != s.generation || s.generation == math.MaxUint64 {
		return errRollingEvidencePlan
	}
	if err := s.db.Write(p.batch, &opt.WriteOptions{Sync: true}); err != nil {
		s.failure = vm.DRWALocalRecordFault("commit", err)
		return s.failure
	}
	s.watermark = p.watermark
	s.generation++
	return nil
}

// read requires independently authenticated source and consuming timestamps.
// In-window absence is a node fault; no native pool or ordinary storage
// fallback can turn it into a transaction refusal or a successful read.
func (s *rollingEvidenceStore) read(unit dataRetriever.UnitType, hash []byte, sourceMS, consumingMS uint64) ([]byte, error) {
	if sourceMS > consumingMS || consumingMS-sourceMS > s.validity {
		return nil, errRollingEvidenceExpired
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failure != nil {
		return nil, s.failure
	}
	raw, err := s.db.Get(rollingEvidenceKey(unit, hash), nil)
	if err != nil || len(raw) <= 8 || binary.BigEndian.Uint64(raw) != sourceMS {
		return nil, vm.DRWALocalRecordFault("read", err)
	}
	return raw[8:], nil
}
