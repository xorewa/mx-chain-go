package pruning

import "github.com/multiversx/mx-chain-go/storage"

// CloseDRWAWriterEpochForTest models pruning temporarily closing an epoch.
func CloseDRWAWriterEpochForTest(w *DRWAWriterStorer, epoch uint32) error {
	w.native.lock.RLock()
	pd := w.native.persistersMapByEpoch[epoch]
	w.native.lock.RUnlock()
	if pd == nil {
		return storage.ErrPersisterNotFoundForEpoch
	}
	return pd.Close()
}
