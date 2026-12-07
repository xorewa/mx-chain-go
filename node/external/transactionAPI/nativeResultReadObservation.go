package transactionAPI

import (
	"bytes"

	"github.com/multiversx/mx-chain-go/dataRetriever"
)

// nativeResultReadLocation is the existing result owner's exact native
// lookup coordinate. A lookup key is not itself proof of matching content,
// membership, finality, admitted origin or execution.
type nativeResultReadLocation struct {
	unit      dataRetriever.UnitType
	epoch     uint32
	lookupKey []byte
}

// nativeResultRead keeps the source coordinate with the decoded value so
// the ordinary SCR and ordinary receipt paths remain separate. It is private
// local DATA, not a public observation schema or a lifecycle outcome.
type nativeResultRead[T any] struct {
	location nativeResultReadLocation
	value    T
}

// readNativeResultAt shares the original native storage operation. No
// current-epoch fallback, cache, history inference or new store is added.
func (arp *apiTransactionResultsProcessor) readNativeResultAt(unit dataRetriever.UnitType, hash []byte, epoch uint32) (nativeResultReadLocation, []byte, error) {
	location := nativeResultReadLocation{unit: unit, epoch: epoch, lookupKey: bytes.Clone(hash)}
	storer, err := arp.storageService.GetStorer(unit)
	if err != nil {
		return nativeResultReadLocation{}, nil, err
	}
	raw, err := storer.GetFromEpoch(hash, epoch)
	if err != nil {
		return nativeResultReadLocation{}, nil, err
	}
	return location, raw, nil
}
