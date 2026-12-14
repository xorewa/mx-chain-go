package factory

import (
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/pruning"
)

func (psf *StorageServiceFactory) createDRWAWriterStorer(args pruning.StorerArgs) (storage.Storer, error) {
	fullArchive := psf.prefsConfig.FullArchive
	lookup := psf.generalConfig.DbLookupExtensions.Enabled
	var oldActive uint32
	if fullArchive || lookup {
		oldActive = psf.getNumActivePersistersForFullHistoryStorer(fullArchive, lookup)
	}
	owner, nativeFactory := args.PersisterFactory.(*persisterFactory)
	capture := psf.originalStorageOrigins != nil && nativeFactory
	if capture {
		psf.originalStorageOrigins.begin(owner)
	}
	writer, err := pruning.NewDRWAWriterStorer(args, fullArchive || lookup, oldActive)
	if err != nil {
		return nil, err
	}
	if capture {
		psf.originalStorageOrigins.remember(writer, owner)
	}
	return writer, nil
}
