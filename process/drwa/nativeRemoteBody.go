package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
)

// readHistoricalRemoteBody returns detached bytes from one exact native
// storage unit and epoch. The selected route must supply the hash and epoch;
// this read alone establishes neither canonical membership nor paid custody.
func (f *FinalityImport) readHistoricalRemoteBody(source dataRetriever.StorageService, unit dataRetriever.UnitType,
	epoch uint32, hash []byte, limit int) ([]byte, error) {
	if f == nil || check.IfNil(f.args.Hasher) || check.IfNil(source) ||
		len(hash) != f.args.Hasher.Size() || limit <= 0 {
		return nil, ErrFinalityImport
	}
	storer, err := source.GetStorer(unit)
	if err != nil {
		// The unit is this node's storage configuration.
		return nil, vm.DRWAConfigFault("historical remote body unit", ErrFinalityImport, err)
	}
	if check.IfNil(storer) {
		return nil, ErrFinalityImport
	}
	exact, ok := storer.(interface {
		GetFromExactEpoch([]byte, uint32) ([]byte, error)
	})
	if !ok {
		return nil, ErrFinalityImport
	}
	raw, err := exact.GetFromExactEpoch(bytes.Clone(hash), epoch)
	if err != nil {
		if storage.IsNotFoundInStorageErr(err) {
			return nil, ErrFinalityImport
		}
		return nil, err
	}
	if len(raw) == 0 || len(raw) > limit {
		return nil, ErrFinalityImport
	}
	raw = bytes.Clone(raw)
	if !bytes.Equal(f.args.Hasher.Compute(string(raw)), hash) {
		return nil, ErrFinalityImport
	}
	return raw, nil
}
