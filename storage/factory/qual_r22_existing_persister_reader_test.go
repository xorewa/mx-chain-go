package factory

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/stretchr/testify/require"
)

func TestQualR22ExistingPersisterReader(t *testing.T) {
	cfg := config.DBConfig{
		Type: string(storageunit.LvlDBSerial), BatchDelaySeconds: 1, MaxBatchSize: 1,
		MaxOpenFiles: 8, BloomFilterBitsPerKey: 5,
	}
	key, value := []byte{0, 2, 3}, []byte("native writer bytes")
	native, err := NewPersisterFactory(cfg)
	require.NoError(t, err)

	t.Run("legacy_database_without_config", func(t *testing.T) {
		dir := t.TempDir()
		db, err := newPersisterCreator(cfg).Create(dir)
		require.NoError(t, err)
		require.NoError(t, db.Put(key, value))
		require.NoError(t, db.Close())
		require.NoFileExists(t, getPersisterConfigFilePath(dir))

		reader, err := native.OpenExistingForKey(dir, key)
		require.NoError(t, err)
		raw, err := reader.Get(key)
		require.NoError(t, err)
		require.Equal(t, value, raw)
		raw, err = reader.Get([]byte("missing"))
		require.Equal(t, storage.ErrKeyNotFound, err)
		require.Nil(t, raw)
		require.NoError(t, reader.Close())
		require.NoFileExists(t, getPersisterConfigFilePath(dir))
	})

	t.Run("missing_and_incomplete_directories", func(t *testing.T) {
		dir := t.TempDir()
		absent := filepath.Join(dir, "absent")
		reader, err := native.OpenExistingForKey(absent, key)
		require.Equal(t, storage.ErrPersisterNotFoundForEpoch, err)
		require.Nil(t, reader)
		require.NoDirExists(t, absent)
		reader, err = native.OpenExistingForKey(dir, key)
		require.Equal(t, storage.ErrPersisterNotFoundForEpoch, err)
		require.Nil(t, reader)
		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		require.Empty(t, entries)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "MANIFEST-000000"), []byte("incomplete"), 0600))
		reader, err = native.OpenExistingForKey(dir, key)
		require.ErrorIs(t, err, fs.ErrNotExist)
		require.NotErrorIs(t, err, storage.ErrPersisterNotFoundForEpoch)
		require.Nil(t, reader)
		require.NoFileExists(t, filepath.Join(dir, "LOCK"))
	})

	t.Run("present_non_directory_preserves_filesystem_cause", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "writer")
		data := []byte("occupied path")
		require.NoError(t, os.WriteFile(path, data, 0600))
		reader, err := openExistingLevelDB(path, &cfg)
		require.ErrorIs(t, err, syscall.ENOTDIR)
		require.Nil(t, reader)

		mark := &os.PathError{Op: "stat", Path: path, Err: fs.ErrNotExist}
		for _, invalid := range []string{path, filepath.Join(path, "epoch")} {
			err = missingExistingLevelDB(invalid, mark)
			require.ErrorIs(t, err, syscall.ENOTDIR)
			require.NotErrorIs(t, err, storage.ErrPersisterNotFoundForEpoch)
		}
		after, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, data, after)
	})

	t.Run("locked_database_preserves_physical_failure", func(t *testing.T) {
		dir := t.TempDir()
		db, err := native.Create(dir)
		require.NoError(t, err)
		require.NoError(t, db.Put(key, value))
		defer func() { require.NoError(t, db.Close()) }()
		current := filepath.Join(dir, "CURRENT")
		prior, err := os.ReadFile(current)
		require.NoError(t, err)
		reader, err := native.OpenExistingForKey(dir, key)
		require.Error(t, err)
		require.NotErrorIs(t, err, storage.ErrPersisterNotFoundForEpoch)
		require.Nil(t, reader)
		after, err := os.ReadFile(current)
		require.NoError(t, err)
		require.Equal(t, prior, after)
		raw, err := db.Get(key)
		require.NoError(t, err)
		require.Equal(t, value, raw)
	})

	t.Run("configuration_refusals_never_create", func(t *testing.T) {
		reader, err := native.OpenExistingForKey("", key)
		require.Equal(t, storage.ErrInvalidFilePath, err)
		require.Nil(t, reader)
		for _, tc := range []struct {
			name, dbType, provider string
			shards                 int32
			temporary              bool
			want                   error
		}{
			{"memory", string(storageunit.MemoryDB), "", 0, false, storage.ErrPersisterNotFoundForEpoch},
			{"temporary", cfg.Type, "", 0, true, storage.ErrPersisterNotFoundForEpoch},
			{"invalid_db_type", "unknown", "", 0, false, storage.ErrNotSupportedDBType},
			{"invalid_shard_provider", cfg.Type, "unknown", 2, false, storage.ErrNotSupportedShardIDProviderType},
			{"invalid_config", "", "", 0, false, errInvalidConfiguration},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				persisted := cfg
				persisted.Type, persisted.ShardIDProviderType = tc.dbType, tc.provider
				persisted.NumShards, persisted.UseTmpAsFilePath = tc.shards, tc.temporary
				path := getPersisterConfigFilePath(dir)
				require.NoError(t, core.SaveTomlFile(&persisted, path))
				before, err := os.ReadFile(path)
				require.NoError(t, err)
				reader, err := native.OpenExistingForKey(dir, key)
				require.Equal(t, tc.want, err)
				require.Nil(t, reader)
				after, err := os.ReadFile(path)
				require.NoError(t, err)
				require.Equal(t, before, after)
				entries, err := os.ReadDir(dir)
				require.NoError(t, err)
				require.Len(t, entries, 1)
				require.Equal(t, filepath.Base(path), entries[0].Name())
			})
		}
	})
}
