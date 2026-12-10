package node

import (
	"errors"

	"github.com/multiversx/mx-chain-go/config"
)

// ErrDRWAActiveStorageEpochs indicates that regular native history serving
// cannot cover the selected bootstrap epoch and its two predecessors across
// the approved one-epoch serving-peer drift (owner decision 292).
var ErrDRWAActiveStorageEpochs = errors.New("DRWA requires at least four active storage epochs")

func validateDRWAActiveStorage(general *config.Config) error {
	// Match the effective width passed to native pruning.StorerArgs by
	// storage/factory/storageServiceFactory.go, not the uint64 TOML width.
	if general == nil || uint32(general.StoragePruning.NumActivePersisters) < 4 {
		return ErrDRWAActiveStorageEpochs
	}
	return nil
}
