package factory

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/filter"
	"github.com/syndtr/goleveldb/leveldb/opt"
)

// OpenExistingForKey opens only the persisted reader selected by the native
// writer's layout. It does not create, recover, or save database configuration.
func (pf *persisterFactory) OpenExistingForKey(path string, key []byte) (storage.PersisterReader, error) {
	if path == "" {
		return nil, storage.ErrInvalidFilePath
	}

	dbConfig := new(config.DBConfig)
	err := readCorrectConfigurationFromToml(dbConfig, getPersisterConfigFilePath(path))
	if errors.Is(err, fs.ErrNotExist) {
		// Older databases without a configuration use the existing factory default.
		dbConfig, err = pf.dbConfigHandler.GetDBConfig(path)
	}
	if err != nil {
		return nil, err
	}
	if dbConfig.UseTmpAsFilePath || storageunit.DBType(dbConfig.Type) == storageunit.MemoryDB {
		return nil, storage.ErrPersisterNotFoundForEpoch
	}
	switch storageunit.DBType(dbConfig.Type) {
	case storageunit.LvlDB, storageunit.LvlDBSerial:
	default:
		return nil, storage.ErrNotSupportedDBType
	}

	if dbConfig.NumShards >= minNumShards {
		provider, providerErr := newPersisterCreator(*dbConfig).createShardIDProvider()
		if providerErr != nil {
			return nil, providerErr
		}
		path = filepath.Join(path, fmt.Sprint(provider.ComputeId(key)))
	}

	return openExistingLevelDB(path, dbConfig)
}

func openExistingLevelDB(path string, dbConfig *config.DBConfig) (storage.PersisterReader, error) {
	// The pinned LevelDB library may create LOCK even for a read-only open.
	// This reader is called while the epoch owner holds its storage lock.
	if _, err := os.Stat(filepath.Join(path, "LOCK")); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, missingExistingLevelDB(path, err)
		}
		return nil, err
	}
	options := &opt.Options{
		ReadOnly:               true,
		ErrorIfMissing:         true,
		BlockCacheCapacity:     -1,
		OpenFilesCacheCapacity: dbConfig.MaxOpenFiles,
	}
	if dbConfig.BloomFilterBitsPerKey > 0 {
		options.Filter = filter.NewBloomFilter(dbConfig.BloomFilterBitsPerKey)
	}
	db, err := leveldb.OpenFile(path, options)
	if err != nil {
		return nil, err
	}
	return &existingLevelDBReader{db}, nil
}

// An empty or absent directory contains no persister. A nonempty directory
// without its native lock file retains the physical open failure.
func missingExistingLevelDB(path string, lockErr error) error {
	directory, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return storage.ErrPersisterNotFoundForEpoch
	}
	if err != nil {
		return err
	}

	_, err = directory.Readdirnames(1)
	if closeErr := directory.Close(); closeErr != nil {
		return errors.Join(err, closeErr)
	}
	if err == io.EOF {
		return storage.ErrPersisterNotFoundForEpoch
	}
	if err != nil {
		return err
	}
	return lockErr
}

type existingLevelDBReader struct {
	*leveldb.DB
}

func (r *existingLevelDBReader) Get(key []byte) ([]byte, error) {
	value, err := r.DB.Get(key, nil)
	if err == leveldb.ErrNotFound {
		return nil, storage.ErrKeyNotFound
	}
	return value, err
}
