package pruning

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/epochStart"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-storage-go/leveldb"
	goleveldb "github.com/syndtr/goleveldb/leveldb"
)

// DRWAWriterStorer gives protected readiness a separate view of the native
// execution-results unit. Ordinary calls still use the native storer.
type DRWAWriterStorer struct {
	storage.StorerWithPutInEpoch
	native  *PruningStorer
	archive *FullHistoryPruningStorer
	mu      sync.RWMutex
	// version advances on every change that can invalidate a writer proof.
	// A replacement advances it before committed verification clears its fence.
	version atomic.Uint64
	closed  bool
}

// NewDRWAWriterStorer installs the writer availability fence on this unit only.
func NewDRWAWriterStorer(args StorerArgs, archive bool, oldActive uint32) (*DRWAWriterStorer, error) {
	if err := checkArgs(args); err != nil {
		return nil, err
	}
	writer := &DRWAWriterStorer{}
	args.Notifier = &drwaWriterNotifier{EpochStartNotifier: args.Notifier, writer: writer}
	args.PersisterFactory = &drwaWriterFactory{DbFactoryHandler: args.PersisterFactory, version: &writer.version}
	if archive {
		storer, err := NewFullHistoryPruningStorer(FullHistoryStorerArgs{StorerArgs: args, NumOfOldActivePersisters: oldActive})
		if err != nil {
			return nil, err
		}
		writer.StorerWithPutInEpoch, writer.native, writer.archive = storer, storer.PruningStorer, storer
		return writer, nil
	}
	storer, err := NewPruningStorer(args)
	if err != nil {
		return nil, err
	}
	writer.StorerWithPutInEpoch, writer.native = storer, storer
	return writer, nil
}

type drwaWriterNotifier struct {
	EpochStartNotifier
	writer *DRWAWriterStorer
}

func (n *drwaWriterNotifier) RegisterHandler(handler epochStart.ActionHandler) {
	n.EpochStartNotifier.RegisterHandler(&drwaWriterEpochAction{ActionHandler: handler, writer: n.writer})
}

type drwaWriterEpochAction struct {
	epochStart.ActionHandler
	writer *DRWAWriterStorer
}

func (h *drwaWriterEpochAction) EpochStartAction(header data.HeaderHandler) {
	h.writer.mu.Lock()
	defer h.writer.mu.Unlock()
	h.writer.version.Add(1)
	h.ActionHandler.EpochStartAction(header)
}

// EpochStorageRevision fences a proof across changes to native availability.
func (w *DRWAWriterStorer) EpochStorageRevision() (uint64, bool) {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.version.Load(), w.allowRetiredEpochs()
}

func (w *DRWAWriterStorer) allowRetiredEpochs() bool {
	return w.archive != nil && !w.native.oldDataCleanerProvider.ShouldClean()
}

// ErrDRWAWriterRecordMismatch marks a committed writer record, unfenced
// and read at an unchanged revision, whose bytes differ from the expected
// record. It is always joined to storage.ErrKeyNotFound.
var ErrDRWAWriterRecordMismatch = errors.New("DRWA committed writer record differs from the expected record")

// VerifyPersistedWriterBatch compares a bounded group of exact writer bytes
// with exact-key reads of the committed epoch store, so its cost tracks the
// group rather than the store. Every unproven batch is storage.ErrKeyNotFound.
// The joined cause tells an absent record from a store fault or other
// content: a store this node cannot read (closed, closing, unopenable, or a
// failed committed read) carries storage.ErrPersisterAccess
// (drwaWriterAccessFault); an epoch this node's native store no longer holds
// carries storage.ErrPersisterNotFoundForEpoch; an unfenced record with other
// committed bytes at an unchanged revision carries
// ErrDRWAWriterRecordMismatch. Keys are read in byte order and every key is
// read, so a batch with both an absent and a changed record is always a
// mismatch, whatever the map order.
func (w *DRWAWriterStorer) VerifyPersistedWriterBatch(epoch uint32, expected map[string][]byte) error {
	return w.withDRWAWriterEpoch(epoch, func(p *drwaWriterPersister) error {
		keys := make([][]byte, 0, len(expected))
		for key := range expected {
			keys = append(keys, []byte(key))
		}
		slices.SortFunc(keys, bytes.Compare)
		// A native batch may commit after Put returns. Clear only fences whose
		// post-removal writes have crossed the committed sequence boundary.
		p.refreshFences(expected)
		// Removals wait for mu. Replacement Puts advance the revision before
		// their fences can clear, invalidating an overlapping read.
		revision := w.version.Load()
		matched := 0
		mismatched := false
		err := p.readCommitted(keys, func(key, raw []byte, found bool) bool {
			switch {
			case !found || p.issuedRemoval(key):
				// Unproven; keep reading for a changed record.
			case !bytes.Equal(expected[string(key)], raw):
				mismatched = true
			default:
				matched++
			}
			return true
		})
		switch {
		case err != nil:
			return drwaWriterAccessFault("committed writer read", err)
		case w.version.Load() != revision:
			return storage.ErrKeyNotFound
		case mismatched:
			return errors.Join(storage.ErrKeyNotFound, ErrDRWAWriterRecordMismatch)
		case matched != len(expected):
			return storage.ErrKeyNotFound
		}
		return nil
	})
}

func (w *DRWAWriterStorer) withDRWAWriterEpoch(epoch uint32, read func(*drwaWriterPersister) error) error {
	w.mu.RLock()
	defer w.mu.RUnlock()
	if w.closed {
		return drwaWriterAccessFault("closed DRWA writer", storage.ErrDBIsClosed)
	}
	if w.allowRetiredEpochs() && w.native.pruningEnabled {
		p, err := w.archive.getPersisterForRead(epoch)
		if err != nil {
			// ErrPersisterAccess, or ErrPersisterNotFoundForEpoch for an
			// epoch the archive does not hold.
			return errors.Join(storage.ErrKeyNotFound, err)
		}
		return readDRWAWriterPersisted(p, read)
	}
	w.native.lock.RLock()
	pd, exists := w.native.persistersMapByEpoch[epoch]
	if !w.native.pruningEnabled && len(w.native.activePersisters) != 0 {
		pd, exists = w.native.activePersisters[0], true
	}
	w.native.lock.RUnlock()
	if !exists {
		return errors.Join(storage.ErrKeyNotFound, storage.ErrPersisterNotFoundForEpoch)
	}
	p, closePersister, err := w.native.createAndInitPersisterIfClosedProtected(pd)
	if err != nil {
		return drwaWriterAccessFault("open writer epoch persister", err)
	}
	defer closePersister()
	return readDRWAWriterPersisted(p, read)
}

func (w *DRWAWriterStorer) RemoveFromCurrentEpoch(key []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.version.Add(1)
	return w.StorerWithPutInEpoch.RemoveFromCurrentEpoch(key)
}

func (w *DRWAWriterStorer) Remove(key []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.version.Add(1)
	return w.StorerWithPutInEpoch.Remove(key)
}

func (w *DRWAWriterStorer) RemoveFromAllActiveEpochs(key []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.version.Add(1)
	return w.native.RemoveFromAllActiveEpochs(key)
}

func (w *DRWAWriterStorer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.version.Add(1)
	w.closed = true
	return w.StorerWithPutInEpoch.Close()
}

func (w *DRWAWriterStorer) DestroyUnit() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.version.Add(1)
	w.closed = true
	return w.StorerWithPutInEpoch.DestroyUnit()
}

// IsInterfaceNil reports whether this writer view is absent.
func (w *DRWAWriterStorer) IsInterfaceNil() bool { return w == nil }

type drwaWriterFactory struct {
	DbFactoryHandler
	mu      sync.Mutex
	removed map[string]map[string]*drwaRemovalFence
	writes  map[string]*drwaWriterPathWrites
	version *atomic.Uint64
}

type drwaRemovalFence struct {
	nativeOrdered  bool
	pending        bool
	replacement    []byte
	requiredIssued uint64
}

type drwaWriterPathWrites struct {
	baseSeq uint64
	issued  uint64
	valid   bool
}

func (f *drwaWriterFactory) Create(path string) (storage.Persister, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p, err := f.DbFactoryHandler.Create(path)
	if err != nil {
		return nil, err
	}
	wrapped := &drwaWriterPersister{Persister: p, owner: f, path: path}
	switch p := p.(type) {
	case *leveldb.DB:
		wrapped.readCommitted = drwaLevelDBCommittedReader(p)
		wrapped.committedSeq = drwaLevelDBCommittedSequence(p)
	case *leveldb.SerialDB:
		wrapped.readCommitted = drwaLevelDBCommittedReader(p)
		wrapped.committedSeq = drwaLevelDBCommittedSequence(p)
	case interface {
		ReadPersistedWriterRecords([][]byte, func([]byte, []byte, bool) bool) error
	}:
		// The custom reader proves current bytes, not commit order. Its
		// removal fences remain until permanent destruction of this path.
		wrapped.readCommitted = p.ReadPersistedWriterRecords
	}
	if wrapped.committedSeq != nil {
		seq, seqErr := wrapped.committedSeq()
		if f.writes == nil {
			f.writes = make(map[string]*drwaWriterPathWrites)
		}
		// A sequence deficit can still be the native batch pending commit.
		if state := f.writes[path]; state == nil {
			f.writes[path] = &drwaWriterPathWrites{baseSeq: seq, valid: seqErr == nil}
		} else if seqErr != nil || seq < state.baseSeq || seq-state.baseSeq > state.issued {
			state.valid = false
		}
	}
	return wrapped, nil
}

// drwaCommittedRead visits the committed value of each key in order, with
// found false for a key absent from the committed store. An error, or a
// return before every key was visited without the visitor stopping it, means
// that nothing was proven.
type drwaCommittedRead func(keys [][]byte, visit func(key, raw []byte, found bool) bool) error
type drwaCommittedSequence func() (uint64, error)

var (
	drwaRWMutexType   = reflect.TypeFor[sync.RWMutex]()
	drwaLevelDBHandle = reflect.TypeFor[*goleveldb.DB]()
	drwaDBType        = reflect.TypeFor[*leveldb.DB]()
	drwaSerialDBType  = reflect.TypeFor[*leveldb.SerialDB]()
)

// drwaLevelDBCommittedReader reads exact keys from the committed LevelDB state
// below a pinned native persister. That persister keeps its database handle
// private; its exported Get also returns buffered batch bytes, and its
// exported RangeKeys can only scan the whole store from the first key. The
// handle is read under the persister's own lock, exactly as its RangeKeys
// reads it. Any other layout leaves the reader absent and evidence is refused.
func drwaLevelDBCommittedReader(persister any) drwaCommittedRead {
	value := reflect.ValueOf(persister)
	if !value.IsValid() || value.Kind() != reflect.Pointer || value.IsNil() {
		return nil
	}
	if value.Type() != drwaDBType && value.Type() != drwaSerialDBType {
		return nil
	}
	return drwaLevelDBReadForLayout(value)
}

func drwaLevelDBReadForLayout(value reflect.Value) drwaCommittedRead {
	lock, handle, ok := drwaLevelDBFields(value)
	if !ok {
		return nil
	}
	return func(keys [][]byte, visit func([]byte, []byte, bool) bool) error {
		lock.RLock()
		current := *handle
		lock.RUnlock()
		if current == nil {
			return storage.ErrDBIsClosed
		}
		for _, key := range keys {
			raw, err := current.Get(key, nil)
			if err != nil && !errors.Is(err, goleveldb.ErrNotFound) {
				return err
			}
			if !visit(key, raw, err == nil) {
				return nil
			}
		}
		return nil
	}
}

// drwaLevelDBFields checks the private field layout before any unsafe access.
// The caller also restricts the concrete persister type to the pinned native
// DB and SerialDB implementations.
func drwaLevelDBFields(value reflect.Value) (*sync.RWMutex, **goleveldb.DB, bool) {
	if !value.IsValid() || value.Kind() != reflect.Pointer || value.IsNil() {
		return nil, nil, false
	}
	outer := value.Elem()
	if outer.Kind() != reflect.Struct {
		return nil, nil, false
	}
	base := drwaDirectField(outer, "baseLevelDb")
	if !base.IsValid() || base.Kind() != reflect.Pointer || base.IsNil() {
		return nil, nil, false
	}
	inner := base.Elem()
	if inner.Kind() != reflect.Struct {
		return nil, nil, false
	}
	mu, db := drwaDirectField(inner, "mutDb"), drwaDirectField(inner, "db")
	if !mu.IsValid() || !db.IsValid() || !mu.CanAddr() || !db.CanAddr() ||
		mu.Type() != drwaRWMutexType || db.Type() != drwaLevelDBHandle {
		return nil, nil, false
	}
	lock, handle := (*sync.RWMutex)(mu.Addr().UnsafePointer()), (**goleveldb.DB)(db.Addr().UnsafePointer())
	return lock, handle, true
}

// drwaDirectField never traverses an embedded pointer. Value.FieldByName can
// panic when a promoted field is reached through a nil embedded pointer.
func drwaDirectField(value reflect.Value, name string) reflect.Value {
	if value.Kind() != reflect.Struct {
		return reflect.Value{}
	}
	for index := 0; index < value.NumField(); index++ {
		if value.Type().Field(index).Name == name {
			return value.Field(index)
		}
	}
	return reflect.Value{}
}

// drwaLevelDBCommittedSequence observes the number of committed LevelDB
// operations. At the pinned LevelDB version, each batch Put and Delete
// advances this sequence by one. An outstanding SerialDB handoff does not.
func drwaLevelDBCommittedSequence(persister any) drwaCommittedSequence {
	value := reflect.ValueOf(persister)
	if !value.IsValid() || value.Kind() != reflect.Pointer || value.IsNil() {
		return nil
	}
	if value.Type() != drwaDBType && value.Type() != drwaSerialDBType {
		return nil
	}
	return drwaLevelDBSequenceForLayout(value)
}

func drwaLevelDBSequenceForLayout(value reflect.Value) drwaCommittedSequence {
	lock, handle, ok := drwaLevelDBFields(value)
	if !ok {
		return nil
	}
	return func() (uint64, error) {
		lock.RLock()
		current := *handle
		lock.RUnlock()
		if current == nil {
			return 0, storage.ErrDBIsClosed
		}
		snapshot, err := current.GetSnapshot()
		if err != nil {
			return 0, err
		}
		defer snapshot.Release()
		return drwaParseSnapshotSequence(snapshot.String())
	}
}

func drwaParseSnapshotSequence(label string) (uint64, error) {
	digits, ok := strings.CutPrefix(label, "leveldb.Snapshot{")
	if !ok {
		return 0, storage.ErrKeyNotFound
	}
	digits, ok = strings.CutSuffix(digits, "}")
	if !ok {
		return 0, storage.ErrKeyNotFound
	}
	return strconv.ParseUint(digits, 10, 64)
}

type drwaWriterPersister struct {
	storage.Persister
	owner         *drwaWriterFactory
	path          string
	readCommitted drwaCommittedRead
	committedSeq  drwaCommittedSequence
}

// Close preserves path state because pruning can reopen a temporarily closed epoch.
// Permanent destruction releases both the sequence and removal maps in O(1).
func (p *drwaWriterPersister) Destroy() error {
	return p.destroy(p.Persister.Destroy)
}

func (p *drwaWriterPersister) DestroyClosed() error {
	return p.destroy(p.Persister.DestroyClosed)
}

func (p *drwaWriterPersister) destroy(remove func() error) error {
	f := p.owner
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := remove(); err != nil {
		return err
	}
	delete(f.writes, p.path)
	delete(f.removed, p.path)
	f.version.Add(1)
	return nil
}

func (p *drwaWriterPersister) Remove(key []byte) error {
	f := p.owner
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.removed == nil {
		f.removed = make(map[string]map[string]*drwaRemovalFence)
	}
	if f.removed[p.path] == nil {
		f.removed[p.path] = make(map[string]*drwaRemovalFence)
	}
	// A native removal cannot order a previously issued custom removal.
	// Preserve that fence until this path is permanently destroyed.
	if fence := f.removed[p.path][string(key)]; fence == nil || fence.nativeOrdered {
		f.removed[p.path][string(key)] = &drwaRemovalFence{nativeOrdered: p.committedSeq != nil}
	}
	err := p.Persister.Remove(key)
	if state := f.writes[p.path]; state != nil {
		if p.committedSeq == nil || err != nil {
			state.valid = false
		} else {
			state.issued++
		}
	}
	return err
}

func (p *drwaWriterPersister) Put(key, value []byte) error {
	f := p.owner
	f.mu.Lock()
	defer f.mu.Unlock()
	fence := f.removed[p.path][string(key)]
	if err := p.Persister.Put(key, value); err != nil {
		if state := f.writes[p.path]; state != nil {
			state.valid = false
		}
		return err
	}
	if state := f.writes[p.path]; state != nil {
		if p.committedSeq == nil {
			// This operation has no position in the native sequence stream.
			state.valid = false
			return nil
		}
		state.issued++
		if fence != nil && fence.nativeOrdered {
			fence.pending = true
			fence.replacement = bytes.Clone(value)
			fence.requiredIssued = state.issued
			// Invalidate any proof before a consumer captures its revision.
			// Committed verification may later clear the fence in that same
			// consumer read without changing the captured revision.
			f.version.Add(1)
		}
	}
	return nil
}

// refreshFences clears only replacements whose entire native write stream is
// committed. The exact expected keys bound its work independently of store size.
func (p *drwaWriterPersister) refreshFences(expected map[string][]byte) {
	if p.committedSeq == nil || len(expected) == 0 {
		return
	}
	f := p.owner
	f.mu.Lock()
	defer f.mu.Unlock()
	state := f.writes[p.path]
	if state == nil || !state.valid {
		return
	}
	seq, err := p.committedSeq()
	if err != nil || seq < state.baseSeq || seq-state.baseSeq != state.issued {
		if err != nil || (seq >= state.baseSeq && seq-state.baseSeq > state.issued) {
			state.valid = false
		}
		return
	}
	for key, want := range expected {
		fence := f.removed[p.path][key]
		if fence == nil || !fence.nativeOrdered || !fence.pending || fence.requiredIssued > state.issued || !bytes.Equal(want, fence.replacement) {
			continue
		}
		delete(f.removed[p.path], key)
	}
	if len(f.removed[p.path]) == 0 {
		delete(f.removed, p.path)
	}
}

func readDRWAWriterPersisted(p storage.Persister, read func(*drwaWriterPersister) error) error {
	writer, ok := p.(*drwaWriterPersister)
	if !ok || writer.readCommitted == nil {
		// No committed reader for this layout: the committed state cannot be
		// read, which proves nothing about the record.
		return drwaWriterAccessFault("no committed writer reader", errDRWAWriterNoCommittedReader)
	}
	return read(writer)
}

var errDRWAWriterNoCommittedReader = errors.New("DRWA writer persister has no committed reader")

// drwaWriterAccessFault is this node's writer store that could not be read: a
// closed writer, a database closed before or during the read, an epoch
// persister that cannot be opened, a layout without a committed reader, or a
// failed committed read. It is always storage.ErrPersisterAccess, never an
// absent record. A closing database is named storage.ErrDBIsClosed whichever
// reader saw it: goleveldb reports a database that closed during the read as
// its own ErrClosed, which is not kept as an error identity.
func drwaWriterAccessFault(what string, err error) error {
	if errors.Is(err, goleveldb.ErrClosed) {
		err = fmt.Errorf("%w (%v)", storage.ErrDBIsClosed, err)
	}
	return errors.Join(storage.ErrKeyNotFound, fmt.Errorf("%w: %s: %w", storage.ErrPersisterAccess, what, err))
}

func (p *drwaWriterPersister) issuedRemoval(key []byte) bool {
	f := p.owner
	f.mu.Lock()
	defer f.mu.Unlock()
	_, issued := f.removed[p.path][string(key)]
	return issued
}
