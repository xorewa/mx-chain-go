package pruning_test

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/factory"
	"github.com/multiversx/mx-chain-go/storage/pruning"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

func TestFullHistoryUnprunedSelectedReaderKeepsNativeDatabase(t *testing.T) {
	for _, epoch := range []uint32{1, 7} {
		t.Run(fmt.Sprintf("epoch_%d", epoch), func(t *testing.T) {
			for _, layout := range []struct {
				name   string
				dbType string
				shards int32
			}{
				{name: "leveldb", dbType: "LvlDB"},
				{name: "serial", dbType: "LvlDBSerial"},
				{name: "sharded_serial", dbType: "LvlDBSerial", shards: 2},
			} {
				t.Run(layout.name, func(t *testing.T) {
					for _, scenario := range []string{"empty_directory", "existing_database", "missing_lock"} {
						t.Run(scenario, func(t *testing.T) {
							dir := t.TempDir()
							writerPath := filepath.Join(dir, fmt.Sprint(epoch))
							persisterFactory, err := factory.NewPersisterFactory(config.DBConfig{
								Type: layout.dbType, BatchDelaySeconds: 1, MaxBatchSize: 1, MaxOpenFiles: 10,
								NumShards: layout.shards, ShardIDProviderType: "BinarySplit",
							})
							require.NoError(t, err)
							open := func() *pruning.FullHistoryPruningStorer {
								args := getDefaultArgs()
								args.PruningEnabled = false
								args.EpochsData.StartingEpoch = epoch
								args.PersistersTracker = pruning.NewPersistersTracker(args.EpochsData)
								args.PersisterFactory = persisterFactory
								args.PathManager = &testscommon.PathManagerStub{
									PathForEpochCalled: func(_ string, e uint32, _ string) string {
										return filepath.Join(dir, fmt.Sprint(e))
									},
								}
								storer, openErr := pruning.NewFullHistoryPruningStorer(pruning.FullHistoryStorerArgs{
									StorerArgs: args, NumOfOldActivePersisters: 2,
								})
								require.NoError(t, openErr)
								return storer
							}

							key, value := []byte{0, 1, 2}, []byte("settled execution result")
							if scenario == "empty_directory" {
								require.NoError(t, os.Mkdir(writerPath, 0o700))
							} else {
								writer := open()
								require.NoError(t, writer.PutInEpoch(key, value, epoch))
								require.NoError(t, writer.Close())

								configPath := filepath.Join(writerPath, "config.toml")
								configBytes, err := os.ReadFile(configPath)
								require.NoError(t, err)
								require.NoError(t, os.WriteFile(configPath, append(configBytes, []byte("\n# original native writer metadata\n")...), 0o600))
								if scenario == "missing_lock" {
									lockPaths, err := filepath.Glob(filepath.Join(writerPath, "*", "LOCK"))
									require.NoError(t, err)
									if layout.shards == 0 {
										lockPaths = []string{filepath.Join(writerPath, "LOCK")}
									} else {
										require.Len(t, lockPaths, int(layout.shards))
									}
									for _, lockPath := range lockPaths {
										require.NoError(t, os.Remove(lockPath))
									}
								}
							}
							before := r22NativeDatabaseFiles(t, writerPath)
							cold := open()
							t.Cleanup(func() { require.NoError(t, cold.Close()) })
							if epoch > 1 {
								raw, err := cold.GetFromEpoch(key, epoch)
								require.ErrorIs(t, err, storage.ErrPersisterNotFoundForEpoch)
								require.Nil(t, raw)
							}

							raw, err := cold.GetFromEpochWithReadCause(key, epoch)
							switch scenario {
							case "empty_directory":
								require.Equal(t, storage.ErrPersisterNotFoundForEpoch, err, "empty epoch must stay absent")
								require.Nil(t, raw)
							case "missing_lock":
								require.ErrorIs(t, err, storage.ErrPersisterAccess, "incomplete existing database must retain its open cause")
								require.ErrorIs(t, err, fs.ErrNotExist)
								require.Nil(t, raw)
							default:
								require.NoError(t, err)
								require.Equal(t, value, raw)
								raw, err = cold.GetFromEpochWithReadCause([]byte{0, 1, 3}, epoch)
								require.Equal(t, storage.ErrKeyNotFound, err)
								require.Nil(t, raw)
							}
							require.Equal(t, before, r22NativeDatabaseFiles(t, writerPath), "native read must preserve directory entries and metadata bytes")
							if epoch > 1 {
								raw, err = cold.GetFromEpoch(key, epoch)
								require.ErrorIs(t, err, storage.ErrPersisterNotFoundForEpoch)
								require.Nil(t, raw)
							} else if scenario == "existing_database" {
								raw, err = cold.GetFromEpoch(key, epoch)
								require.NoError(t, err)
								require.Equal(t, value, raw)
							}
						})
					}
				})
			}
		})
	}
}

func r22NativeDatabaseFiles(t *testing.T, directory string) map[string]string {
	t.Helper()
	files := make(map[string]string)
	err := filepath.WalkDir(directory, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name, err := filepath.Rel(directory, path)
		if err != nil {
			return err
		}
		if entry.IsDir() {
			files[name+"/"] = ""
			return nil
		}
		raw, err := os.ReadFile(path)
		if err == nil {
			files[name] = string(raw)
		}
		return err
	})
	require.NoError(t, err)
	return files
}
