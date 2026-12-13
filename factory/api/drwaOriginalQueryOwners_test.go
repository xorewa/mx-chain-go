package api_test

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/factory/api"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/cache"
	"github.com/multiversx/mx-chain-go/storage/database"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/stretchr/testify/require"
)

type originalQueryAccountsStorer struct {
	storage.Storer
	closeErr error
	closes   int
}

func (s *originalQueryAccountsStorer) Close() error {
	s.closes++
	return errors.Join(s.Storer.Close(), s.closeErr)
}

func TestDRWAOriginalGenerationAPIFailureReleasesQueryStorage(t *testing.T) {
	t.Run("resolver validation", func(t *testing.T) {
		args := createMockArgs(t)
		args.Configs.GeneralConfig.HardforkRoundExclusions = []config.HardforkRoundExclusionConfig{
			{StartRound: 100, EndRound: 199},
			{StartRound: 150, EndRound: 250},
		}
		requireOriginalQueryStorageReleased(t, args, common.ErrOverlappingHardforkRoundExclusions)
	})

	t.Run("query service validation after VM construction", func(t *testing.T) {
		args := createMockArgs(t)
		args.Bootstrapper = nil
		requireOriginalQueryStorageReleased(t, args, process.ErrNilBootstrapper)
	})
}

func requireOriginalQueryStorageReleased(t *testing.T, args *api.ApiResolverArgs, cause error) {
	t.Helper()
	args.Configs.DRWAInitialProgrammeStartup = &config.DRWAInitialProgrammeStartup{}
	args.Configs.GeneralConfig.VirtualMachine.Querying.NumConcurrentVMs = 1

	dbPath := filepath.Join(t.TempDir(), "accounts")
	db, err := database.NewLevelDB(dbPath, 1, 1, 16, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	lru, err := cache.NewLRUCache(16)
	require.NoError(t, err)
	unit, err := storageunit.NewStorageUnit(lru, db)
	require.NoError(t, err)
	key, value := []byte("account"), []byte("retained")
	require.NoError(t, unit.Put(key, value))

	closeErr := errors.New("query storage close")
	storer := &originalQueryAccountsStorer{Storer: unit, closeErr: closeErr}
	args.DataComponents.StorageService().AddStorer(dataRetriever.UserAccountsUnit, storer)

	resolver, err := api.CreateApiResolver(args)

	require.True(t, check.IfNil(resolver))
	require.ErrorIs(t, err, cause)
	require.ErrorIs(t, err, closeErr)
	require.Equal(t, 1, storer.closes)
	reopened, err := database.NewLevelDB(dbPath, 1, 1, 16, 0)
	require.NoError(t, err, "the failing API factory must release the database lock")
	t.Cleanup(func() { require.NoError(t, reopened.Close()) })
	retained, err := reopened.Get(key)
	require.NoError(t, err)
	require.Equal(t, value, retained)
}
