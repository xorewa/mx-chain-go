package processing

import (
	"encoding/hex"
	"errors"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
)

const initialShardHistoryCursorKey = "DRWA/initial-shard-history-cursor/1"
const initialShardPendingPrefix = "DRWA/initial-shard-pending/1/"

func initialShardPendingKey(identity, target []byte) []byte {
	return []byte(initialShardPendingPrefix + hex.EncodeToString(identity) + "/" + hex.EncodeToString(target))
}

// The same synchronous, non-pruned native retention owner stores only
// non-authoritative progress. The reader replays a saved prefix before use.
func (e *drwaFinalityEvidence) ReadInitialShardHistoryCursor() ([]byte, error) {
	if e == nil || e.retention == nil || e.retention.store == nil {
		return nil, drwa.ErrFinalityImport
	}
	e.retention.mut.Lock()
	defer e.retention.mut.Unlock()
	return e.retention.store.Get([]byte(initialShardHistoryCursorKey))
}

func (e *drwaFinalityEvidence) WriteInitialShardHistoryCursor(raw []byte) error {
	if e == nil || e.retention == nil || e.retention.store == nil || len(raw) == 0 ||
		len(raw) > e.retention.maxBytes {
		return drwa.ErrFinalityImport
	}
	e.retention.mut.Lock()
	defer e.retention.mut.Unlock()
	return e.retention.store.Put([]byte(initialShardHistoryCursorKey), raw)
}

var _ drwa.InitialShardHistoryCursorStore = (*drwaFinalityEvidence)(nil)

func (e *drwaFinalityEvidence) ReadInitialShardPendingCarrier(identity, target []byte) ([]byte, error) {
	if e == nil || e.retention == nil || e.retention.store == nil || len(identity) != e.hasher.Size() || len(target) != e.hasher.Size() {
		return nil, drwa.ErrFinalityImport
	}
	e.retention.mut.Lock()
	defer e.retention.mut.Unlock()
	return e.retention.store.Get(initialShardPendingKey(identity, target))
}

func (e *drwaFinalityEvidence) WriteInitialShardPendingCarrier(identity, target, carrier []byte) error {
	if e == nil || e.retention == nil || e.retention.store == nil || len(identity) != e.hasher.Size() ||
		len(target) != e.hasher.Size() || len(carrier) != e.hasher.Size() {
		return drwa.ErrFinalityImport
	}
	e.retention.mut.Lock()
	defer e.retention.mut.Unlock()
	return e.retention.store.Put(initialShardPendingKey(identity, target), carrier)
}

func (e *drwaFinalityEvidence) RemoveInitialShardPendingCarrier(identity, target []byte) error {
	if e == nil || e.retention == nil || e.retention.store == nil || len(identity) != e.hasher.Size() || len(target) != e.hasher.Size() {
		return drwa.ErrFinalityImport
	}
	e.retention.mut.Lock()
	defer e.retention.mut.Unlock()
	err := e.retention.store.Remove(initialShardPendingKey(identity, target))
	if errors.Is(err, storage.ErrKeyNotFound) {
		return nil
	}
	return err
}

var _ drwa.InitialShardPendingCarrierStore = (*drwaFinalityEvidence)(nil)

const initialShardCheckpointPrefix = "DRWA/initial-shard-checkpoint/1/"

// ReadInitialShardHistoryCheckpoint returns this node's own extending
// checkpoint of the shard INITIAL metachain-header walk (R-2, option (a)).
func (e *drwaFinalityEvidence) ReadInitialShardHistoryCheckpoint(identity []byte) ([]byte, error) {
	if e == nil || e.retention == nil || e.retention.store == nil || e.hasher == nil || len(identity) != e.hasher.Size() {
		return nil, drwa.ErrFinalityImport
	}
	e.retention.mut.Lock()
	defer e.retention.mut.Unlock()
	return e.retention.store.Get([]byte(initialShardCheckpointPrefix + hex.EncodeToString(identity)))
}

func (e *drwaFinalityEvidence) WriteInitialShardHistoryCheckpoint(identity, raw []byte) error {
	if e == nil || e.retention == nil || e.retention.store == nil || e.hasher == nil || len(identity) != e.hasher.Size() ||
		len(raw) == 0 || len(raw) > e.retention.maxBytes {
		return drwa.ErrFinalityImport
	}
	e.retention.mut.Lock()
	defer e.retention.mut.Unlock()
	return e.retention.store.Put([]byte(initialShardCheckpointPrefix+hex.EncodeToString(identity)), raw)
}

var _ drwa.InitialShardHistoryCheckpointStore = (*drwaFinalityEvidence)(nil)
