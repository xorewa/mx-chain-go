package factory

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"

	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/block/bootstrapStorage"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/pruning"
	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/opt"
)

const drwaReplayHistoryDirectory = "DRWAReplayHistory"

// The native index converters encode a uint64 nonce as eight bytes.
const replayNonceKeySize = 8

const (
	replayPendingLivePrefix  byte = 0xff
	replayPendingBatchPrefix byte = 0xfe
)

var errReplaySnapshotMismatch = errors.New("DRWA replay native bootstrap snapshot header hash mismatch")
var errReplaySnapshotUnpublished = errors.New("DRWA replay native bootstrap snapshot not published")

type pendingReplayBatch struct {
	Round      int64
	HeaderHash []byte
	Records    []DRWAReplayRecord
}

// DRWAReplayRecord identifies bytes under their native unit and key.
type DRWAReplayRecord struct {
	Unit dataRetriever.UnitType
	Key  []byte
	Data []byte
}

type replayHistoryService struct {
	*dataRetriever.ChainStorer
	history *leveldb.DB
	path    string
}

// HasDRWADurableReplayHistory distinguishes the append-only DRWA archive
// from an ordinary storage service. Consumers that require records beyond
// the native pruning window may use the wrapped storers only after this
// capability is present.
func (s *replayHistoryService) HasDRWADurableReplayHistory() bool {
	return s != nil && s.history != nil
}

// D16OriginalReplayHistoryEmpty observes the separate archive at the original
// account phase. A native trie or database observation cannot attest this DB.
// Any staged or committed key makes the archive nonempty.
func (s *replayHistoryService) D16OriginalReplayHistoryEmpty() (bool, error) {
	if s == nil || s.history == nil {
		return false, errors.New("DRWA replay history unavailable")
	}
	iterator := s.history.NewIterator(nil, nil)
	defer iterator.Release()
	if iterator.Next() {
		return false, iterator.Error()
	}
	if err := iterator.Error(); err != nil {
		return false, err
	}
	return true, nil
}

type replayHistoryStorer struct {
	storage.Storer
	history  *leveldb.DB
	unit     dataRetriever.UnitType
	hashSize int
}

// drwaPersistedWriter is the execution-results writer capability that the
// persisted registry snapshot verifies against (pruning.DRWAWriterStorer).
type drwaPersistedWriter interface {
	VerifyPersistedWriterBatch(epoch uint32, expected map[string][]byte) error
	EpochStorageRevision() (revision uint64, allowRetiredEpochs bool)
}

// replayHistoryWriterStorer is the replay wrapper of a results unit that has
// the writer capability. It keeps that capability visible through the
// wrapper; a unit without it is wrapped as before and stays without it.
type replayHistoryWriterStorer struct {
	*replayHistoryStorer
	writer drwaPersistedWriter
}

func newReplayHistoryStorer(storer storage.Storer, history *leveldb.DB, unit dataRetriever.UnitType, hashSize int) storage.Storer {
	wrapped := &replayHistoryStorer{Storer: storer, history: history, unit: unit, hashSize: hashSize}
	if writer, ok := storer.(drwaPersistedWriter); ok && unit == dataRetriever.ExecutionResultsUnit {
		return &replayHistoryWriterStorer{replayHistoryStorer: wrapped, writer: writer}
	}
	return wrapped
}

func retainedReplayStorer(storer storage.Storer) (*replayHistoryStorer, bool) {
	switch retained := storer.(type) {
	case *replayHistoryStorer:
		return retained, retained != nil
	case *replayHistoryWriterStorer:
		if retained == nil {
			return nil, false
		}
		return retained.replayHistoryStorer, retained.replayHistoryStorer != nil
	}
	return nil, false
}

// EpochStorageRevision is the native writer's revision. The archive is
// append-only and has no availability change to fence.
func (s *replayHistoryWriterStorer) EpochStorageRevision() (uint64, bool) {
	return s.writer.EpochStorageRevision()
}

// VerifyPersistedWriterBatch verifies against the native writer. Header,
// proof and result reads of this node already fall back to its DRWA replay
// archive when the native store no longer holds a record (readReplayHistory),
// and so does the INITIAL result read. Here only a batch whose epoch the
// native store no longer holds at all (storage.ErrPersisterNotFoundForEpoch)
// is read from the archive; a native epoch that is present keeps its removal
// fences and revision, and is never replaced by an archive copy. Every
// archived record is compared byte for byte with the expected record, which
// the caller derives from authenticated headers. Same classes as the native
// writer: an archive read fault is storage.ErrPersisterAccess, other bytes
// are pruning.ErrDRWAWriterRecordMismatch, and a record absent from the
// archive too keeps the native not-held error.
func (s *replayHistoryWriterStorer) VerifyPersistedWriterBatch(epoch uint32, expected map[string][]byte) error {
	err := s.writer.VerifyPersistedWriterBatch(epoch, expected)
	if err == nil || !errors.Is(err, storage.ErrPersisterNotFoundForEpoch) || errors.Is(err, storage.ErrPersisterAccess) ||
		errors.Is(err, pruning.ErrDRWAWriterRecordMismatch) {
		return err
	}
	keys := make([]string, 0, len(expected))
	for key := range expected {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	missing, mismatched := false, false
	for _, key := range keys {
		raw, readErr := s.history.Get(replayHistoryKey(s.unit, []byte(key)), nil)
		switch {
		case errors.Is(readErr, leveldb.ErrNotFound):
			missing = true
		case readErr != nil:
			if errors.Is(readErr, leveldb.ErrClosed) {
				readErr = fmt.Errorf("%w (%v)", storage.ErrDBIsClosed, readErr)
			}
			return errors.Join(storage.ErrKeyNotFound, fmt.Errorf("%w: DRWA replay writer read: %w", storage.ErrPersisterAccess, readErr))
		case !bytes.Equal(raw, expected[key]):
			mismatched = true
		}
	}
	switch {
	case mismatched:
		return errors.Join(storage.ErrKeyNotFound, pruning.ErrDRWAWriterRecordMismatch)
	case missing:
		return err
	}
	return nil
}

func (psf *StorageServiceFactory) attachDRWAReplayHistory(native *dataRetriever.ChainStorer) (dataRetriever.StorageService, error) {
	if !psf.retainDRWAReplayHistory {
		return native, nil
	}
	if psf.drwaReplayHashSize < 1 {
		return nil, errors.Join(errors.New("missing DRWA replay hash size"), native.CloseAll())
	}
	path := psf.pathManager.PathForStatic("all", drwaReplayHistoryDirectory)
	history, err := leveldb.OpenFile(path, &opt.Options{Strict: opt.StrictAll})
	if err != nil {
		return nil, errors.Join(fmt.Errorf("open DRWA replay history: %w", err), native.CloseAll())
	}
	if err = recoverDRWAReplayHistory(native, history); err != nil {
		return nil, errors.Join(err, history.Close(), native.CloseAll())
	}
	units := []dataRetriever.UnitType{
		dataRetriever.MetaBlockUnit,
		dataRetriever.BlockHeaderUnit,
		dataRetriever.ExecutionResultsUnit,
		dataRetriever.ProofsUnit,
		dataRetriever.MiniBlockUnit,
		dataRetriever.UnsignedTransactionUnit,
		dataRetriever.TransactionUnit,
		dataRetriever.RewardTransactionUnit,
	}
	for _, unit := range units {
		storer, getErr := native.GetStorer(unit)
		if getErr != nil {
			return nil, errors.Join(getErr, history.Close(), native.CloseAll())
		}
		wrapped := newReplayHistoryStorer(storer, history, unit, psf.drwaReplayHashSize)
		native.AddStorer(unit, wrapped)
		if origins := psf.originalStorageOrigins; origins != nil {
			origins.rememberPlacement(wrapped, origins.placements[storer])
		}
	}
	for unit, storer := range native.GetAllStorers() {
		if unit == dataRetriever.MetaHdrNonceHashDataUnit || unit >= dataRetriever.ShardHdrNonceHashDataUnit {
			wrapped := &replayNonceStorer{Storer: storer, history: history, unit: unit}
			native.AddStorer(unit, wrapped)
			if origins := psf.originalStorageOrigins; origins != nil {
				origins.rememberPlacement(wrapped, origins.placements[storer])
			}
		}
	}
	return &replayHistoryService{ChainStorer: native, history: history, path: path}, nil
}

// ReadDRWAReplayRecord reads only a published native hash-key record from the
// DRWA replay archive. A pending write, ordinary storer value, or service
// without the archive is never an INITIAL history substitute.
func ReadDRWAReplayRecord(service dataRetriever.StorageService, unit dataRetriever.UnitType, hash []byte) ([]byte, error) {
	archive, ok := service.(*replayHistoryService)
	if !ok || archive == nil || archive.history == nil || archive.ChainStorer == nil {
		return nil, errors.New("DRWA replay history unavailable")
	}
	storer, err := archive.ChainStorer.GetStorer(unit)
	if err != nil {
		return nil, err
	}
	retained, ok := retainedReplayStorer(storer)
	if !ok || retained.history != archive.history ||
		retained.hashSize <= 0 || len(hash) != retained.hashSize {
		return nil, errors.New("DRWA replay history unavailable")
	}
	raw, err := archive.history.Get(replayHistoryKey(unit, hash), nil)
	return bytes.Clone(raw), err
}

func (s *replayHistoryService) CloseAll() error {
	return errors.Join(s.ChainStorer.CloseAll(), s.history.Close())
}

func (s *replayHistoryService) Destroy() error {
	return errors.Join(s.ChainStorer.Destroy(), s.history.Close(), os.RemoveAll(s.path))
}

// SaveDRWAReplayRecords stages authenticated bootstrap records durably. The
// records are withheld until the native bootstrap snapshot is confirmed.
func SaveDRWAReplayRecords(service dataRetriever.StorageService, records []DRWAReplayRecord, round int64, headerHash []byte) error {
	history, ok := service.(*replayHistoryService)
	if !ok {
		return errors.New("DRWA replay history storage unavailable")
	}
	pending := pendingReplayBatch{Round: round, HeaderHash: headerHash, Records: records}
	// All fields are integers, byte slices or slices of those fixed types.
	raw, _ := json.Marshal(pending)
	return history.history.Put(replayBatchKey(round, headerHash), raw, &opt.WriteOptions{Sync: true})
}

// CommitDRWAReplayRecords publishes a staged batch only after the matching
// native bootstrap snapshot is readable. Its archive commit is atomic.
func CommitDRWAReplayRecords(service dataRetriever.StorageService, round int64, headerHash []byte) error {
	history, ok := service.(*replayHistoryService)
	if !ok {
		return errors.New("DRWA replay history storage unavailable")
	}
	key := replayBatchKey(round, headerHash)
	raw, err := history.history.Get(key, nil)
	if err != nil {
		return fmt.Errorf("read staged DRWA replay batch: %w", err)
	}
	var pending pendingReplayBatch
	if err = json.Unmarshal(raw, &pending); err != nil {
		return err
	}
	return commitReplayBatch(history.ChainStorer, history.history, key, &pending)
}

func replayBatchKey(round int64, hash []byte) []byte {
	return append(append(append([]byte{replayPendingBatchPrefix}, []byte(strconv.FormatInt(round, 10))...), 0), hash...)
}

func commitReplayBatch(native *dataRetriever.ChainStorer, history *leveldb.DB, key []byte, pending *pendingReplayBatch) error {
	boot, err := native.GetStorer(dataRetriever.BootstrapUnit)
	if err != nil {
		return err
	}
	raw, err := boot.Get([]byte(strconv.FormatInt(pending.Round, 10)))
	if err != nil {
		if storage.IsNotFoundInStorageErr(err) {
			return fmt.Errorf("round=%d: %w", pending.Round, errReplaySnapshotUnpublished)
		}
		return fmt.Errorf("DRWA replay native bootstrap snapshot round=%d: %w", pending.Round, err)
	}
	var snapshot bootstrapStorage.BootstrapData
	if err = snapshot.Unmarshal(raw); err != nil {
		if jsonErr := json.Unmarshal(raw, &snapshot); jsonErr != nil {
			return fmt.Errorf("decode DRWA replay native bootstrap snapshot: %w", errors.Join(err, jsonErr))
		}
	}
	if !bytes.Equal(snapshot.LastHeader.Hash, pending.HeaderHash) {
		return fmt.Errorf("round=%d: %w", pending.Round, errReplaySnapshotMismatch)
	}
	var batch leveldb.Batch
	for _, record := range pending.Records {
		batch.Put(replayHistoryKey(record.Unit, record.Key), record.Data)
	}
	batch.Delete(key)
	return history.Write(&batch, &opt.WriteOptions{Sync: true})
}

func replayHistoryKey(unit dataRetriever.UnitType, key []byte) []byte {
	return append([]byte{byte(unit)}, key...)
}

func replayPendingLiveKey(unit dataRetriever.UnitType, key []byte) []byte {
	return append([]byte{replayPendingLivePrefix}, replayHistoryKey(unit, key)...)
}

func (s *replayHistoryStorer) Put(key, value []byte) error {
	if err := s.retainHash(key, value); err != nil {
		return err
	}
	if err := s.Storer.Put(key, value); err != nil {
		return err
	}
	return s.commitHash(key, value)
}

func (s *replayHistoryStorer) PutInEpoch(key, value []byte, epoch uint32) error {
	if err := s.retainHash(key, value); err != nil {
		return err
	}
	if err := s.Storer.PutInEpoch(key, value, epoch); err != nil {
		return err
	}
	return s.commitHash(key, value)
}

func (s *replayHistoryStorer) retainHash(key, value []byte) error {
	// Epoch identifiers and other native aliases have independent lifetimes.
	// Live nonce indexes are native and static. Bootstrap-acquired aliases
	// are published separately with their complete proofed record.
	if len(key) != s.hashSize {
		return nil
	}
	err := s.history.Put(replayPendingLiveKey(s.unit, key), value, &opt.WriteOptions{Sync: true})
	if err != nil {
		return fmt.Errorf("retain DRWA replay %s hash=%x: %w", s.unit, key, err)
	}
	return nil
}

func (s *replayHistoryStorer) commitHash(key, value []byte) error {
	if len(key) != s.hashSize {
		return nil
	}
	var batch leveldb.Batch
	batch.Put(replayHistoryKey(s.unit, key), value)
	batch.Delete(replayPendingLiveKey(s.unit, key))
	return s.history.Write(&batch, &opt.WriteOptions{Sync: true})
}

func recoverDRWAReplayHistory(native *dataRetriever.ChainStorer, history *leveldb.DB) error {
	for _, prefix := range []byte{replayPendingLivePrefix, replayPendingBatchPrefix} {
		iter := history.NewIterator(nil, nil)
		for iter.Seek([]byte{prefix}); iter.Valid() && iter.Key()[0] == prefix; iter.Next() {
			key, value := bytes.Clone(iter.Key()), bytes.Clone(iter.Value())
			if prefix == replayPendingBatchPrefix {
				var pending pendingReplayBatch
				if err := json.Unmarshal(value, &pending); err != nil {
					iter.Release()
					return fmt.Errorf("decode staged DRWA replay batch: %w", err)
				}
				if err := commitReplayBatch(native, history, key, &pending); err != nil && !errors.Is(err, errReplaySnapshotUnpublished) && !errors.Is(err, errReplaySnapshotMismatch) {
					iter.Release()
					return err
				}
				continue
			}
			if len(key) < 3 {
				iter.Release()
				return fmt.Errorf("invalid staged DRWA replay key %x", key)
			}
			unit := dataRetriever.UnitType(key[1])
			storer, err := native.GetStorer(unit)
			if err != nil {
				iter.Release()
				return err
			}
			nativeValue, err := storer.SearchFirst(key[2:])
			if err != nil && !storage.IsNotFoundInStorageErr(err) {
				iter.Release()
				return err
			}
			var batch leveldb.Batch
			if err == nil && bytes.Equal(nativeValue, value) {
				batch.Put(key[1:], value)
			}
			batch.Delete(key)
			if err = history.Write(&batch, &opt.WriteOptions{Sync: true}); err != nil {
				iter.Release()
				return err
			}
		}
		err := iter.Error()
		iter.Release()
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *replayHistoryStorer) Get(key []byte) ([]byte, error) {
	value, err := s.Storer.Get(key)
	return readReplayHistory(s.history, s.unit, s.hashSize, key, value, err)
}

func (s *replayHistoryStorer) SearchFirst(key []byte) ([]byte, error) {
	value, err := s.Storer.SearchFirst(key)
	return readReplayHistory(s.history, s.unit, s.hashSize, key, value, err)
}

func readReplayHistory(history *leveldb.DB, unit dataRetriever.UnitType, keySize int, key, value []byte, nativeErr error) ([]byte, error) {
	if !storage.IsNotFoundInStorageErr(nativeErr) || len(key) != keySize {
		return value, nativeErr
	}
	retained, err := history.Get(replayHistoryKey(unit, key), nil)
	if errors.Is(err, leveldb.ErrNotFound) {
		return value, nativeErr
	}
	if err != nil {
		return nil, fmt.Errorf("read DRWA replay %s key=%x: %w", unit, key, err)
	}
	return retained, nil
}

func (s *replayHistoryStorer) SetEpochForPutOperation(epoch uint32) {
	if native, ok := s.Storer.(storage.StorerWithPutInEpoch); ok {
		native.SetEpochForPutOperation(epoch)
	}
}

// replayNonceStorer serves a bootstrap-acquired nonce mapping only when the
// native static index has no value. Native rollback invalidates both copies.
type replayNonceStorer struct {
	storage.Storer
	history *leveldb.DB
	unit    dataRetriever.UnitType
}

func (s *replayNonceStorer) SearchFirst(key []byte) ([]byte, error) {
	value, err := s.Storer.SearchFirst(key)
	return readReplayHistory(s.history, s.unit, replayNonceKeySize, key, value, err)
}

func (s *replayNonceStorer) Get(key []byte) ([]byte, error) {
	value, err := s.Storer.Get(key)
	return readReplayHistory(s.history, s.unit, replayNonceKeySize, key, value, err)
}

func (s *replayNonceStorer) Remove(key []byte) error {
	if err := s.history.Delete(replayHistoryKey(s.unit, key), &opt.WriteOptions{Sync: true}); err != nil {
		return err
	}
	return s.Storer.Remove(key)
}

func (s *replayNonceStorer) RemoveFromCurrentEpoch(key []byte) error {
	if err := s.history.Delete(replayHistoryKey(s.unit, key), &opt.WriteOptions{Sync: true}); err != nil {
		return err
	}
	return s.Storer.RemoveFromCurrentEpoch(key)
}
