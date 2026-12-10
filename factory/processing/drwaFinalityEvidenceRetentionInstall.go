package processing

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage/database"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/syndtr/goleveldb/leveldb/opt"
)

// DRWAFinalityEvidenceRetention is the existing native retention owner.
// The state-composition factory may hold this exact owner before account
// adapters are created; it is not a new history reader or a checkpoint
// inventory supplier.
type DRWAFinalityEvidenceRetention = drwaFinalityEvidenceRetention

// OpenDRWAFinalityEvidenceRetention exposes the existing bounded native
// storage constructor to early state composition. The original database
// identity, settings and fresh/reopen decision remain explicit. Neither
// opening this owner nor its record-pin inventory proves checkpoint
// completeness or checkpoint last use.
func OpenDRWAFinalityEvidenceRetention(service dataRetriever.StorageService, root string, parameters config.DBConfig,
	hashBytes int, limits config.DRWAInitialProgrammeLimits, fresh bool) (*DRWAFinalityEvidenceRetention, error) {
	return openDRWAFinalityEvidenceRetention(service, root, parameters, hashBytes, limits, fresh)
}

// Open a native, synchronous storage unit under the same admitted database
// root. It is not a new storage service and ordinary storers are unchanged.
// The unit is owned/closed by the existing node storage service. Its creation
// and persisted restart modes must not be inferred from missing data.
func openDRWAFinalityEvidenceRetention(service dataRetriever.StorageService, root string, parameters config.DBConfig,
	hashBytes int, limits config.DRWAInitialProgrammeLimits, fresh bool) (*drwaFinalityEvidenceRetention, error) {
	if check.IfNil(service) || !filepath.IsAbs(root) || parameters.MaxBatchSize != 1 ||
		parameters.BatchDelaySeconds <= 0 || parameters.MaxOpenFiles <= 0 || parameters.BloomFilterBitsPerKey < 0 ||
		limits.RecordBytes <= 0 || limits.AggregateBytes < 2 || parameters.UseTmpAsFilePath {
		return nil, drwa.ErrFinalityImport
	}
	// Stay on the selected native database's synchronous batch path (metadata
	// key + value + frame overhead). These are conservative technical bounds,
	// not a funded tariff or a new economic allocation.
	maxBytes := min(limits.AggregateBytes, opt.DefaultWriteBuffer-len(finalityRetentionKey)-8)
	if hashBytes <= 0 || hashBytes > maxBytes || hashBytes > limits.RecordBytes {
		return nil, drwa.ErrFinalityImport
	}
	// Use the admitted technical framing ceilings, not the metachain's
	// pre-registration accounting budget. The hash count is itself bounded
	// by one admitted record frame, and all encoded pin bytes by the
	// admitted aggregate frame. D07-funded allocation is a separate gate.
	maxEntries := min(limits.RecordBytes, maxBytes) / hashBytes
	path := filepath.Join(root, dataRetriever.DRWAFinalityEvidenceRetentionUnit.String())
	for current := path; ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err == nil && (info.Mode()&os.ModeSymlink != 0 || !info.IsDir()) {
			return nil, drwa.ErrFinalityImport
		}
		if err != nil && (!os.IsNotExist(err) || current != path) {
			return nil, err
		}
		if current == path && (fresh == (err == nil)) {
			return nil, drwa.ErrFinalityImport
		}
		if filepath.Dir(current) == current {
			break
		}
	}
	if _, err := service.GetStorer(dataRetriever.DRWAFinalityEvidenceRetentionUnit); !errors.Is(err, dataRetriever.ErrStorerNotFound) {
		return nil, drwa.ErrFinalityImport
	}
	cache, err := storageunit.NewCache(storageunit.CacheConfig{Type: storageunit.LRUCache, Capacity: 1, Shards: 1})
	if err != nil {
		return nil, err
	}
	db, err := database.NewLevelDB(path, parameters.BatchDelaySeconds, parameters.MaxBatchSize, parameters.MaxOpenFiles, parameters.BloomFilterBitsPerKey)
	if err != nil {
		return nil, err
	}
	storer, err := storageunit.NewStorageUnit(cache, db)
	if err != nil {
		return nil, errors.Join(err, db.Close())
	}
	retention, err := newDRWAFinalityEvidenceRetention(storer, hashBytes, maxEntries, maxBytes, fresh)
	if err != nil {
		return nil, errors.Join(err, storer.Close())
	}
	service.AddStorer(dataRetriever.DRWAFinalityEvidenceRetentionUnit, storer)
	return retention, nil
}
