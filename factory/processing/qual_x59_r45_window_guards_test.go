package processing

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/stretchr/testify/require"
)

type x59WindowReadFault struct {
	storage.Storer
	fault error
}

func (s *x59WindowReadFault) Get(key []byte) ([]byte, error) {
	if string(key) == string(nativeWindowCutoverKey) {
		return nil, s.fault
	}
	return s.Storer.Get(key)
}

func TestQualX59R45NativeWindowInstallationRefusals(t *testing.T) {
	maxFiles := qualEvidenceDBConfig().MaxOpenFiles
	checkUninstalled := func(t *testing.T, e *drwaFinalityEvidence) {
		t.Helper()
		require.Nil(t, e.windowStore)
		require.Nil(t, e.retention.window)
	}

	t.Run("cutover read fault", func(t *testing.T) {
		e, startup := qualR22WindowInstallCoverage(t, 4096)
		fault := errors.New("selected cutover read failed")
		e.retention.store = &x59WindowReadFault{Storer: e.retention.store, fault: fault}
		require.ErrorIs(t, e.installNativeWindow(startup, maxFiles), fault)
		checkUninstalled(t, e)
	})

	t.Run("marked disabled history", func(t *testing.T) {
		e, startup := qualR22WindowInstallCoverage(t, 4096)
		require.NoError(t, e.retention.store.Put(nativeWindowCutoverKey, []byte("existing marker")))
		e.nativeHistorySelection = config.DRWANativeHistoryLimits{}
		require.ErrorIs(t, e.installNativeWindow(startup, maxFiles), drwa.ErrFinalityImport)
		checkUninstalled(t, e)
	})

	t.Run("retention fault", func(t *testing.T) {
		e, startup := qualR22WindowInstallCoverage(t, 4096)
		fault := errors.New("retained native window fault")
		e.retention.failure = fault
		require.ErrorIs(t, e.installNativeWindow(startup, maxFiles), fault)
		checkUninstalled(t, e)
	})

	t.Run("marked capacity differs", func(t *testing.T) {
		e, startup := qualR22WindowInstallCoverage(t, 4096)
		require.NoError(t, e.retention.store.Put(nativeWindowCutoverKey, []byte("foreign capacity!")))
		require.ErrorIs(t, e.installNativeWindow(startup, maxFiles), drwa.ErrFinalityImport)
		checkUninstalled(t, e)
	})

	t.Run("history path stat error", func(t *testing.T) {
		e, startup := qualR22WindowInstallCoverage(t, 4096)
		parent := filepath.Join(t.TempDir(), "ordinary-file")
		require.NoError(t, os.WriteFile(parent, []byte("unchanged"), 0600))
		startup.OriginalDatabasePath = parent
		require.ErrorIs(t, e.installNativeWindow(startup, maxFiles), syscall.ENOTDIR)
		checkUninstalled(t, e)
		content, err := os.ReadFile(parent)
		require.NoError(t, err)
		require.Equal(t, []byte("unchanged"), content)
	})

	t.Run("persisted history missing", func(t *testing.T) {
		e, startup := qualR22WindowInstallCoverage(t, 4096)
		startup.Persisted = true
		require.ErrorIs(t, e.installNativeWindow(startup, maxFiles), errNativeWindowContinuity)
		checkUninstalled(t, e)
	})
}
