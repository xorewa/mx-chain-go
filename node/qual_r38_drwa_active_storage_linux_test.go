//go:build linux

package node

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/stretchr/testify/require"
)

func TestQualR38DRWAActiveStorageStartup(t *testing.T) {
	for _, count := range []uint64{0, 1, 2, 3, uint64(math.MaxUint32) + 2} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			r, persist := qualR22SoftRestartFixture(t, qualR22ExecutingPin(t))
			cfg := r.configs
			cfg.GeneralConfig.StoragePruning.NumActivePersisters = count
			dir := cfg.DRWAInitialProgrammeStartup.OriginalDatabasePath
			marker := filepath.Join(dir, "retention-control")
			require.NoError(t, os.WriteFile(marker, []byte("unchanged"), 0600))
			before, err := os.ReadDir(dir)
			require.NoError(t, err)

			unchanged := func() {
				t.Helper()
				after, err := os.ReadDir(dir)
				require.NoError(t, err)
				require.Len(t, after, len(before))
				for i := range before {
					require.Equal(t, before[i].Name(), after[i].Name())
				}
				data, err := os.ReadFile(marker)
				require.NoError(t, err)
				require.Equal(t, []byte("unchanged"), data)
				require.False(t, r.drwaOriginalCycleStarted.Load())
				require.Equal(t, count, cfg.GeneralConfig.StoragePruning.NumActivePersisters)
			}
			got, err := NewNodeRunner(cfg)
			require.Nil(t, got)
			require.ErrorIs(t, err, ErrDRWAActiveStorageEpochs)
			unchanged()
			require.ErrorIs(t, r.Start(), ErrDRWAActiveStorageEpochs)
			unchanged()
			require.ErrorIs(t, r.prepareDRWAComponentCycle(), ErrDRWAActiveStorageEpochs)
			unchanged()

			// Correct the same local configuration to the approved minimum.
			// This is construction only, not a node launch.
			cfg.GeneralConfig.StoragePruning.NumActivePersisters = 4
			require.NoError(t, validateDRWAActiveStorage(cfg.GeneralConfig))
			require.NoError(t, ValidateDRWAStartupMode(cfg))
			// The marker was created by this test solely to observe refusal
			// preservation. Restore the original empty backing directory
			// before the positive original-to-persisted lifecycle.
			require.NoError(t, os.Remove(marker))
			clean, err := os.ReadDir(dir)
			require.NoError(t, err)
			require.Empty(t, clean)
			require.NoError(t, r.prepareDRWAComponentCycle())
			persist()
			qualR22FinishShuffle(t, r)
			got, err = NewNodeRunner(r.configs)
			require.NoError(t, err)
			require.NotNil(t, got)
		})
	}
	t.Run("four admits native persisted runner", func(t *testing.T) {
		r, persist := qualR22SoftRestartFixture(t, qualR22ExecutingPin(t))
		r.configs.GeneralConfig.StoragePruning.NumActivePersisters = 4
		require.NoError(t, r.prepareDRWAComponentCycle())
		persist()
		qualR22FinishShuffle(t, r)
		got, err := NewNodeRunner(r.configs)
		require.NoError(t, err)
		require.NotNil(t, got)
		require.EqualValues(t, 4, got.configs.GeneralConfig.StoragePruning.NumActivePersisters)
		require.NoError(t, got.prepareDRWAComponentCycle())
		// The next higher valid configuration is not treated as a special
		// exact-value setting. The same validator accepts it too.
		got.configs.GeneralConfig.StoragePruning.NumActivePersisters = 5
		require.NoError(t, validateDRWAActiveStorage(got.configs.GeneralConfig))
	})
	qualR38RequireNilActiveStorageRefusal(t)
}

func qualR38RequireNilActiveStorageRefusal(t *testing.T) {
	t.Helper()
	var refusal error
	require.NotPanics(t, func() {
		refusal = validateDRWAActiveStorage(nil)
	}, "absent general configuration must return a typed startup error, not panic")
	require.ErrorIs(t, refusal, ErrDRWAActiveStorageEpochs)
}

func TestQualR38DRWAActiveStorageNilConfiguration(t *testing.T) {
	qualR38RequireNilActiveStorageRefusal(t)
	general := &config.Config{}
	general.StoragePruning.NumActivePersisters = 4
	require.NoError(t, validateDRWAActiveStorage(general))
	require.EqualValues(t, 4, general.StoragePruning.NumActivePersisters)
}

func TestQualR38OrdinaryActiveStorageStartupUnchanged(t *testing.T) {
	for _, count := range []uint64{1, 2, 3} {
		cfg := &config.Configs{GeneralConfig: &config.Config{}}
		cfg.GeneralConfig.StoragePruning.NumActivePersisters = count
		got, err := NewNodeRunner(cfg)
		require.NoError(t, err)
		require.NotNil(t, got)
		require.Same(t, cfg, got.configs)
		require.Equal(t, count, got.configs.GeneralConfig.StoragePruning.NumActivePersisters)
		require.NoError(t, got.prepareDRWAComponentCycle())
	}
}
