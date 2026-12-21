package processing

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"sync"

	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/opt"
)

var (
	errNativeWindowCapacity   = errors.New("DRWA native history capacity exceeded")
	errNativeWindowConflict   = errors.New("DRWA native history record conflicts with its origin")
	errNativeWindowRevocation = errors.New("DRWA native history refused a durable revocation")
)

const nativeWindowOriginBytes = 16

var (
	nativeWindowFrontierKey   = []byte("DRWA/native-window/1")
	nativeWindowContinuityKey = []byte("DRWA/native-window-continuity/2")
	// EXT-6: the retention journal's pins, one key per pin and partition.
	// Each value is its metadata and the exact native record, so one batch
	// changes metadata and bytes together.
	nativeJournalPrefix = []byte("DRWA/native-journal/1")
)

// Journal partitions (EXT-6). The window and every pin held for a class that
// all nodes of a shard hold alike (registry origins, protected checkpoints)
// share the selected native-history budget. Registration ACK holds, which
// depend on a node's own acquisitions, have a separate bound and can never
// consume the shared one.
const (
	nativeJournalShared byte = 'S'
	nativeJournalAck    byte = 'A'
)

type nativeWindowLimits struct {
	bytes, entries int
}

type nativeWindowOrigin struct {
	time         uint64
	epoch, shard uint32
}

type nativeWindowGroup struct {
	origin      nativeWindowOrigin
	recordBytes map[dataRetriever.UnitType]int
}

// The native window has its own storage budget. Each original byte sequence is
// stored once per native unit and hash. The memory index holds sizes and
// coordinates only. A synchronously committed batch owns the complete change.
type nativeWindowStore struct {
	mu        sync.Mutex
	db        *leveldb.DB
	hashBytes int
	limits    nativeWindowLimits
	groups    map[string]*nativeWindowGroup
	// usedBytes and entries count the shared partition: window groups and
	// shared journal pins. ackLimits bounds the ACK journal partition.
	usedBytes  int
	entries    int
	ackLimits  nativeWindowLimits
	ackBytes   int
	ackEntries int
	// journal maps a journal key to its stored size (key + value).
	journal  map[string]int
	frontier uint64
	failure  error
	closed   bool
	path     string
	// marshaller decodes native proofs; see sameNativeRecord.
	marshaller marshal.Marshalizer
}

func openNativeWindowStore(path string, hashBytes int, limits nativeWindowLimits, maxOpenFiles int, fresh bool,
	validateHeader func(nativeWindowOrigin, []byte, []byte) error,
) (*nativeWindowStore, error) {
	return openNativeWindow(path, hashBytes, limits, maxOpenFiles, fresh, false, validateHeader)
}

func openNativeWindow(path string, hashBytes int, limits nativeWindowLimits, maxOpenFiles int, fresh, readOnly bool,
	validateHeader func(nativeWindowOrigin, []byte, []byte) error,
) (*nativeWindowStore, error) {
	return openNativeHistory(path, hashBytes, limits, limits, maxOpenFiles, fresh, readOnly, validateHeader)
}

func openNativeHistory(path string, hashBytes int, limits, ackLimits nativeWindowLimits, maxOpenFiles int, fresh, readOnly bool,
	validateHeader func(nativeWindowOrigin, []byte, []byte) error,
) (*nativeWindowStore, error) {
	if !filepath.IsAbs(path) || hashBytes <= 0 || limits.bytes <= nativeWindowOriginBytes+1 ||
		hashBytes >= limits.bytes-nativeWindowOriginBytes-1 || limits.entries <= 0 || maxOpenFiles <= 0 ||
		ackLimits.bytes <= 0 || ackLimits.entries <= 0 {
		return nil, errNativeWindowCapacity
	}
	for current := path; ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil && !(fresh && current == path && os.IsNotExist(err)) {
			return nil, err
		}
		if err == nil && !info.IsDir() {
			return nil, errNativeWindowConflict
		}
		if current == filepath.Dir(current) {
			break
		}
	}
	db, err := leveldb.OpenFile(path, &opt.Options{ErrorIfExist: fresh, ErrorIfMissing: !fresh, ReadOnly: readOnly, Strict: opt.StrictAll, OpenFilesCacheCapacity: maxOpenFiles})
	if err != nil {
		return nil, err
	}
	p := &nativeWindowStore{
		db: db, hashBytes: hashBytes, limits: limits, groups: make(map[string]*nativeWindowGroup), path: path,
		ackLimits: ackLimits, journal: make(map[string]int),
	}
	if fresh {
		err = db.Put(nativeWindowFrontierKey, make([]byte, 8), &opt.WriteOptions{Sync: true})
	} else {
		err = p.load(validateHeader)
	}
	if err != nil {
		return nil, errors.Join(err, db.Close())
	}
	return p, nil
}

func (p *nativeWindowStore) load(validateHeader func(nativeWindowOrigin, []byte, []byte) error) error {
	raw, err := p.db.Get(nativeWindowFrontierKey, nil)
	if err != nil {
		return err
	}
	if len(raw) != 8 {
		return errNativeWindowConflict
	}
	p.frontier = binary.BigEndian.Uint64(raw)
	iter := p.db.NewIterator(nil, nil)
	defer iter.Release()
	for iter.Next() {
		key, value := iter.Key(), iter.Value()
		if bytes.Equal(key, nativeWindowFrontierKey) || bytes.Equal(key, nativeWindowContinuityKey) {
			continue
		}
		if bytes.HasPrefix(key, nativeJournalPrefix) {
			if err = p.loadJournalKey(key, len(value)); err != nil {
				return err
			}
			continue
		}
		if len(key) != 1+p.hashBytes || len(value) <= nativeWindowOriginBytes {
			return errNativeWindowConflict
		}
		unit := dataRetriever.UnitType(key[0])
		origin := nativeWindowDecodeOrigin(value)
		if !nativeWindowMatchesUnit(origin, unit) {
			return errNativeWindowConflict
		}
		size := len(key) + len(value)
		if size > p.limits.bytes-p.usedBytes || p.entries == p.limits.entries {
			return errNativeWindowCapacity
		}
		if validateHeader != nil && unit == windowHeaderUnit(origin.shard) {
			if err := validateHeader(origin, key[1:], value[nativeWindowOriginBytes:]); err != nil {
				return err
			}
		}
		id := string(key[1:])
		group := p.groups[id]
		if group == nil {
			group = &nativeWindowGroup{origin: origin, recordBytes: make(map[dataRetriever.UnitType]int, 3)}
			p.groups[id] = group
		}
		if origin != group.origin {
			return errNativeWindowConflict
		}
		group.recordBytes[unit] = size
		p.usedBytes += size
		p.entries++
	}
	if err = iter.Error(); err != nil {
		return err
	}
	for _, group := range p.groups {
		if group.recordBytes[windowHeaderUnit(group.origin.shard)] == 0 {
			return errNativeWindowConflict
		}
	}
	return nil
}

// putContinuity prepares the capacity witness of a freshly created history.
func (p *nativeWindowStore) putContinuity(value []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.db.Put(nativeWindowContinuityKey, value, &opt.WriteOptions{Sync: true})
}

// An empty continuity value durably records a rejected native capture.
// Retained record bytes and their original fault remain available.
func (p *nativeWindowStore) revoke() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return leveldb.ErrClosed
	}
	return p.db.Put(nativeWindowContinuityKey, nil, &opt.WriteOptions{Sync: true})
}

// revokeClosed writes the same revocation after the owner released the
// directory, for a capture that reaches the owner after it closed.
func (p *nativeWindowStore) revokeClosed() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.closed {
		return errNativeWindowRevocation
	}
	db, err := leveldb.OpenFile(p.path, &opt.Options{ErrorIfMissing: true, Strict: opt.StrictAll, OpenFilesCacheCapacity: 1})
	if err != nil {
		return err
	}
	return errors.Join(db.Put(nativeWindowContinuityKey, nil, &opt.WriteOptions{Sync: true}), db.Close())
}

func nativeWindowDecodeOrigin(value []byte) nativeWindowOrigin {
	return nativeWindowOrigin{
		time: binary.BigEndian.Uint64(value), epoch: binary.BigEndian.Uint32(value[8:]), shard: binary.BigEndian.Uint32(value[12:]),
	}
}

func nativeWindowValue(origin nativeWindowOrigin, record []byte) []byte {
	value := make([]byte, nativeWindowOriginBytes, nativeWindowOriginBytes+len(record))
	binary.BigEndian.PutUint64(value, origin.time)
	binary.BigEndian.PutUint32(value[8:], origin.epoch)
	binary.BigEndian.PutUint32(value[12:], origin.shard)
	return append(value, record...)
}

func nativeWindowKey(unit dataRetriever.UnitType, hash []byte) []byte {
	key := make([]byte, 1, 1+len(hash))
	key[0] = byte(unit)
	return append(key, hash...)
}

func nativeWindowMatchesUnit(origin nativeWindowOrigin, unit dataRetriever.UnitType) bool {
	return unit == windowHeaderUnit(origin.shard) || unit == dataRetriever.ProofsUnit || unit == dataRetriever.ExecutionResultsUnit
}

func (p *nativeWindowStore) retain(hash []byte, origin nativeWindowOrigin, header []byte, unit dataRetriever.UnitType, record []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return leveldb.ErrClosed
	}
	if p.failure != nil {
		return p.failure
	}
	headerUnit := windowHeaderUnit(origin.shard)
	if len(hash) != p.hashBytes || !nativeWindowMatchesUnit(origin, unit) || len(header) == 0 || len(record) == 0 ||
		(unit == headerUnit && !bytes.Equal(record, header)) {
		return errNativeWindowConflict
	}
	group := p.groups[string(hash)]
	if group == nil {
		group = &nativeWindowGroup{origin: origin, recordBytes: make(map[dataRetriever.UnitType]int, 3)}
	}
	if origin != group.origin {
		return errNativeWindowConflict
	}

	batch := new(leveldb.Batch)
	added := make(map[dataRetriever.UnitType]int, 2)
	increase := 0
	records := [2]struct {
		unit dataRetriever.UnitType
		data []byte
	}{{headerUnit, header}, {unit, record}}
	count := 2
	if unit == headerUnit {
		count = 1
	}
	for _, item := range records[:count] {
		entryUnit, data := item.unit, item.data
		key := nativeWindowKey(entryUnit, hash)
		if group.recordBytes[entryUnit] != 0 {
			value, err := p.db.Get(key, nil)
			if err != nil {
				return err
			}
			if len(value) <= nativeWindowOriginBytes || nativeWindowDecodeOrigin(value) != origin ||
				!sameNativeRecord(p.marshaller, entryUnit, value[nativeWindowOriginBytes:], data) {
				return errNativeWindowConflict
			}
			continue
		}
		size := len(key) + nativeWindowOriginBytes + len(data)
		if size > p.limits.bytes-p.usedBytes-increase || len(added) == p.limits.entries-p.entries {
			return errNativeWindowCapacity
		}
		increase += size
		added[entryUnit] = size
		batch.Put(key, nativeWindowValue(origin, data))
	}
	if len(added) == 0 {
		return nil
	}
	if err := p.write(batch); err != nil {
		return err
	}
	for entryUnit, size := range added {
		group.recordBytes[entryUnit] = size
	}
	p.groups[string(hash)] = group
	p.usedBytes += increase
	p.entries += len(added)
	return nil
}

func (p *nativeWindowStore) read(unit dataRetriever.UnitType, hash []byte, epoch *uint32) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, leveldb.ErrClosed
	}
	if p.failure != nil {
		return nil, p.failure
	}
	return p.readLocked(unit, hash, epoch)
}

func (p *nativeWindowStore) readLocked(unit dataRetriever.UnitType, hash []byte, epoch *uint32) ([]byte, error) {
	group := p.groups[string(hash)]
	if group == nil || group.recordBytes[unit] == 0 {
		return nil, storage.ErrKeyNotFound
	}
	if epoch != nil && *epoch != group.origin.epoch {
		return nil, drwa.ErrFinalityImport
	}
	value, err := p.db.Get(nativeWindowKey(unit, hash), nil)
	if err != nil {
		return nil, err
	}
	if len(value) <= nativeWindowOriginBytes || nativeWindowDecodeOrigin(value) != group.origin {
		return nil, errNativeWindowConflict
	}
	return value[nativeWindowOriginBytes:], nil
}

// A separate lifetime can retain the same writer data, but must not
// attach a different record to a previously retained identity.
func (p *nativeWindowStore) matches(entry finalityEvidencePin) error {
	if !finalityRetentionUnit(entry.Unit) {
		return nil
	}
	raw, err := p.read(entry.Unit, entry.Hash, &entry.Epoch)
	if errors.Is(err, storage.ErrKeyNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if !sameNativeRecord(p.marshaller, entry.Unit, raw, entry.Record) {
		return drwa.ErrFinalityImport
	}
	return nil
}

// An origin exactly at the inclusive expiry boundary is still live. Any
// independent owner whose last use has not occurred can retain its group.
func (p *nativeWindowStore) prune(frontier, validity uint64, keep func([]byte, nativeWindowOrigin) (bool, error)) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return leveldb.ErrClosed
	}
	if p.failure != nil {
		return p.failure
	}
	if frontier < p.frontier {
		return nil
	}
	batch := new(leveldb.Batch)
	removed := make([]string, 0)
	for id, group := range p.groups {
		if !group.origin.expired(frontier, validity) {
			continue
		}
		if keep != nil {
			live, err := keep([]byte(id), group.origin)
			if err != nil {
				return err
			}
			if live {
				continue
			}
		}
		for unit := range group.recordBytes {
			batch.Delete(nativeWindowKey(unit, []byte(id)))
		}
		removed = append(removed, id)
	}
	if frontier != p.frontier {
		batch.Put(nativeWindowFrontierKey, binary.BigEndian.AppendUint64(nil, frontier))
	}
	if batch.Len() == 0 {
		return nil
	}
	if err := p.write(batch); err != nil {
		return err
	}
	for _, id := range removed {
		for _, size := range p.groups[id].recordBytes {
			p.usedBytes -= size
			p.entries--
		}
		delete(p.groups, id)
	}
	p.frontier = frontier
	return nil
}

func (o nativeWindowOrigin) expired(frontier, validity uint64) bool {
	return frontier > o.time && frontier-o.time > validity
}

func (p *nativeWindowStore) expiredLocal(frontier, validity uint64, shard uint32) (map[string]nativeWindowOrigin, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, leveldb.ErrClosed
	}
	if p.failure != nil {
		return nil, p.failure
	}
	expired := make(map[string]nativeWindowOrigin)
	for id, group := range p.groups {
		if group.origin.shard == shard && group.origin.expired(frontier, validity) {
			expired[id] = group.origin
		}
	}
	return expired, nil
}

func (p *nativeWindowStore) records(hash []byte) ([]finalityEvidencePin, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, leveldb.ErrClosed
	}
	if p.failure != nil {
		return nil, p.failure
	}
	group := p.groups[string(hash)]
	if group == nil {
		return nil, storage.ErrKeyNotFound
	}
	records := make([]finalityEvidencePin, 0, len(group.recordBytes))
	for unit := range group.recordBytes {
		raw, err := p.readLocked(unit, hash, &group.origin.epoch)
		if err != nil {
			return nil, err
		}
		records = append(records, finalityEvidencePin{Unit: unit, Hash: hash, Epoch: group.origin.epoch, Record: raw})
	}
	return records, nil
}

func nativeJournalKey(class byte, unit dataRetriever.UnitType, hash []byte) []byte {
	key := make([]byte, 0, len(nativeJournalPrefix)+2+len(hash))
	key = append(key, nativeJournalPrefix...)
	return append(append(key, class, byte(unit)), hash...)
}

func (p *nativeWindowStore) journalKeyClass(key []byte) (byte, bool) {
	if len(key) != len(nativeJournalPrefix)+2+p.hashBytes || !bytes.HasPrefix(key, nativeJournalPrefix) {
		return 0, false
	}
	class := key[len(nativeJournalPrefix)]
	return class, class == nativeJournalShared || class == nativeJournalAck
}

func (p *nativeWindowStore) loadJournalKey(key []byte, valueBytes int) error {
	class, ok := p.journalKeyClass(key)
	if !ok || valueBytes == 0 {
		return errNativeWindowConflict
	}
	size := len(key) + valueBytes
	if class == nativeJournalAck {
		if size > p.ackLimits.bytes-p.ackBytes || p.ackEntries == p.ackLimits.entries {
			return errNativeWindowCapacity
		}
		p.ackBytes += size
		p.ackEntries++
	} else {
		if size > p.limits.bytes-p.usedBytes || p.entries == p.limits.entries {
			return errNativeWindowCapacity
		}
		p.usedBytes += size
		p.entries++
	}
	p.journal[string(key)] = size
	return nil
}

type nativeJournalWrite struct {
	key, value []byte
}

// writeJournal applies one journal change as a single synchronous batch.
// A partition whose use would grow beyond its bound refuses the whole change
// (capacity); a change that does not grow a partition is never refused for
// capacity, so a release cannot fail on a full partition.
func (p *nativeWindowStore) writeJournal(puts []nativeJournalWrite, deletes [][]byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return leveldb.ErrClosed
	}
	if p.failure != nil {
		return p.failure
	}
	shared, sharedEntries, ack, ackEntries := p.usedBytes, p.entries, p.ackBytes, p.ackEntries
	sizes := make(map[string]int, len(puts)+len(deletes))
	account := func(key []byte, size int) error {
		class, ok := p.journalKeyClass(key)
		if !ok {
			return errNativeWindowConflict
		}
		old, found := sizes[string(key)]
		if !found {
			old, found = p.journal[string(key)]
		}
		delta, count := size, 0
		if found && old != 0 {
			delta -= old
			count--
		}
		if size != 0 {
			count++
		}
		if class == nativeJournalAck {
			ack, ackEntries = ack+delta, ackEntries+count
		} else {
			shared, sharedEntries = shared+delta, sharedEntries+count
		}
		sizes[string(key)] = size
		return nil
	}
	batch := new(leveldb.Batch)
	for _, key := range deletes {
		if _, found := p.journal[string(key)]; !found {
			continue
		}
		if err := account(key, 0); err != nil {
			return err
		}
		batch.Delete(key)
	}
	for _, put := range puts {
		if len(put.value) == 0 {
			return errNativeWindowConflict
		}
		if err := account(put.key, len(put.key)+len(put.value)); err != nil {
			return err
		}
		batch.Put(put.key, put.value)
	}
	if (shared > p.limits.bytes && shared > p.usedBytes) || (sharedEntries > p.limits.entries && sharedEntries > p.entries) ||
		(ack > p.ackLimits.bytes && ack > p.ackBytes) || (ackEntries > p.ackLimits.entries && ackEntries > p.ackEntries) {
		return errNativeWindowCapacity
	}
	if batch.Len() == 0 {
		return nil
	}
	if err := p.write(batch); err != nil {
		return err
	}
	for key, size := range sizes {
		if size == 0 {
			delete(p.journal, key)
			continue
		}
		p.journal[key] = size
	}
	p.usedBytes, p.entries, p.ackBytes, p.ackEntries = shared, sharedEntries, ack, ackEntries
	return nil
}

// readJournal returns every stored journal key and value.
func (p *nativeWindowStore) readJournal() ([]nativeJournalWrite, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, leveldb.ErrClosed
	}
	if p.failure != nil {
		return nil, p.failure
	}
	out := make([]nativeJournalWrite, 0, len(p.journal))
	for key := range p.journal {
		value, err := p.db.Get([]byte(key), nil)
		if err != nil {
			return nil, err
		}
		out = append(out, nativeJournalWrite{key: []byte(key), value: value})
	}
	return out, nil
}

// writeFailure returns the latched failure of a durable write, if any.
func (p *nativeWindowStore) writeFailure() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.failure
}

func (p *nativeWindowStore) write(batch *leveldb.Batch) error {
	p.failure = p.db.Write(batch, &opt.WriteOptions{Sync: true})
	return p.failure
}

func (p *nativeWindowStore) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	p.closed = true
	return p.db.Close()
}
