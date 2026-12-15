package processing

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strconv"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
)

const initialNativePendingPrefix = "DRWA/initial-native-pending/1/"

func initialNativePendingKey(cursor *initialNativeHistoryCursor, target []byte) []byte {
	return []byte(initialNativePendingPrefix + hex.EncodeToString(cursor.Binding) + "/" +
		strconv.Itoa(int(cursor.Mode)) + "/" + hex.EncodeToString(target))
}

func (e *drwaFinalityEvidence) writeInitialNativePending(cursor *initialNativeHistoryCursor, target, carrier []byte) error {
	if e.retention == nil || e.retention.store == nil || len(target) != e.hasher.Size() || len(carrier) != e.hasher.Size() {
		return drwa.ErrFinalityImport
	}
	e.retention.mut.Lock()
	err := e.retention.store.Put(initialNativePendingKey(cursor, target), bytes.Clone(carrier))
	e.retention.mut.Unlock()
	if err != nil {
		return errors.Join(drwa.ErrFinalityImport, err)
	}
	return nil
}

func (e *drwaFinalityEvidence) readInitialNativePending(cursor *initialNativeHistoryCursor, target []byte) (data.BaseExecutionResultHandler, error) {
	if e.retention == nil || e.retention.store == nil {
		return nil, drwa.ErrFinalityImport
	}
	e.retention.mut.Lock()
	carrierHash, err := e.retention.store.Get(initialNativePendingKey(cursor, target))
	e.retention.mut.Unlock()
	if errors.Is(err, storage.ErrKeyNotFound) {
		return nil, nil
	}
	if err != nil || len(carrierHash) != e.hasher.Size() {
		return nil, drwa.ErrFinalityImport
	}
	remaining := e.history.maxBytes
	carrier, err := e.readCanonicalStoredHeader(e.history, carrierHash, &remaining, selectedHistoryRefusal)
	if err != nil {
		return nil, err
	}
	items := make(map[string]data.BaseExecutionResultHandler)
	if err = selectedHistoryCarriedResults(e.history, carrier, items, e.hasher.Size()); err != nil {
		return nil, err
	}
	result := items[string(target)]
	if result == nil {
		return nil, drwa.ErrFinalityImport
	}
	return result, nil
}

func (e *drwaFinalityEvidence) removeInitialNativePending(cursor *initialNativeHistoryCursor, target []byte) error {
	if e.retention == nil || e.retention.store == nil {
		return drwa.ErrFinalityImport
	}
	e.retention.mut.Lock()
	err := e.retention.store.Remove(initialNativePendingKey(cursor, target))
	e.retention.mut.Unlock()
	if err != nil && !errors.Is(err, storage.ErrKeyNotFound) {
		return errors.Join(drwa.ErrFinalityImport, err)
	}
	return nil
}
