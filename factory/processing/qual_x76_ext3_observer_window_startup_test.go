package processing

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/stretchr/testify/require"
)

// The original and cold observer must not start with the legacy ACK journal
// as its sole certificate-window owner. The legacy journal admits startup
// without a selection, then cannot retain the first V3 ACK anchor at the
// Supernova boundary once the native window pins approach its 8 KiB ceiling.
func TestQualX76EXT3ObserverWindowRequiredBeforeV3Settlement(t *testing.T) {
	for _, role := range []struct {
		name       string
		classified bool
	}{
		{"observer3", true}, {"observer0", true}, {"validator0", true},
		{"validator3", true}, {"ordinary", false},
	} {
		t.Run(role.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), role.name, "db", "storage")
			require.NoError(t, os.MkdirAll(root, 0700))
			limits := config.DRWAInitialProgrammeLimits{RecordBytes: 4096, AggregateBytes: 8192}
			fresh := dataRetriever.NewChainStorer()
			_, err := openDRWAFinalityEvidenceRetention(fresh, root, qualEvidenceDBConfig(), 32, limits, true)
			require.NoError(t, err)
			require.NoError(t, fresh.CloseAll())
			for _, persisted := range []bool{false, true} {
				service := dataRetriever.NewChainStorer()
				retention, openErr := openDRWAFinalityEvidenceRetention(service, root, qualEvidenceDBConfig(), 32, limits, false)
				require.NoError(t, openErr)
				source := &drwaFinalityEvidence{storage: service, retention: retention}
				if role.classified {
					source.windowValidity = 596000
				}
				startup := &config.DRWAInitialProgrammeStartup{Persisted: persisted, OriginalDatabasePath: root, RecordDigest: [32]byte{1}, Limits: limits}
				preflight := requireDRWANativeHistorySelection(startup, config.DRWANativeHistoryLimits{}, role.classified)
				if role.classified {
					require.ErrorIs(t, preflight, errNativeWindowSelectionMissing)
				} else {
					require.NoError(t, preflight)
				}
				got := source.installNativeWindow(startup, qualEvidenceDBConfig().MaxOpenFiles)
				if role.classified {
					require.ErrorIs(t, got, drwa.ErrFinalityImport)
					require.ErrorContains(t, got, "native-history allocation missing")
					require.Nil(t, source.windowStore)
				} else {
					require.NoError(t, got)
				}
				require.NoError(t, service.CloseAll())
			}
		})
	}
}

func TestQualX76EXT3NativeHistoryPreflightBeforeJournalCreation(t *testing.T) {
	root := filepath.Join(t.TempDir(), "observer3", "db", "local-testnet")
	startup := &config.DRWAInitialProgrammeStartup{OriginalDatabasePath: root, RecordDigest: [32]byte{1}, Limits: config.DRWAInitialProgrammeLimits{AggregateBytes: 8192}}
	require.ErrorIs(t, requireDRWANativeHistorySelection(startup, config.DRWANativeHistoryLimits{}, true), errNativeWindowSelectionMissing)
	require.NoDirExists(t, root)
	require.NoError(t, requireDRWANativeHistorySelection(startup, config.DRWANativeHistoryLimits{Bytes: 1, Entries: 1}, true))
	require.ErrorIs(t, requireDRWANativeHistorySelection(startup, config.DRWANativeHistoryLimits{Bytes: 1}, true), errNativeWindowSelectionMissing)
	require.NoError(t, requireDRWANativeHistorySelection(startup, config.DRWANativeHistoryLimits{}, false))
	require.NoError(t, requireDRWANativeHistorySelection(&config.DRWAInitialProgrammeStartup{}, config.DRWANativeHistoryLimits{}, true))
	require.NoError(t, requireDRWANativeHistorySelection(&config.DRWAInitialProgrammeStartup{OriginalDatabasePath: root}, config.DRWANativeHistoryLimits{}, true))
	require.NoError(t, requireDRWANativeHistorySelection(&config.DRWAInitialProgrammeStartup{OriginalDatabasePath: root, RecordDigest: [32]byte{1}, Limits: config.DRWAInitialProgrammeLimits{AggregateBytes: 65536}}, config.DRWANativeHistoryLimits{}, true))
	require.ErrorIs(t, requireDRWANativeHistorySelection(nil, config.DRWANativeHistoryLimits{}, true), drwa.ErrFinalityImport)
}

func TestQualX76EXT3ObserverMissingSelectedHistoryCannotColdCutover(t *testing.T) {
	root := filepath.Join(t.TempDir(), "observer3", "db", "storage")
	require.NoError(t, os.MkdirAll(root, 0700))
	limits := config.DRWAInitialProgrammeLimits{RecordBytes: 4096, AggregateBytes: 8192}
	fresh := dataRetriever.NewChainStorer()
	_, err := openDRWAFinalityEvidenceRetention(fresh, root, qualEvidenceDBConfig(), 32, limits, true)
	require.NoError(t, err)
	require.NoError(t, fresh.CloseAll())
	service := dataRetriever.NewChainStorer()
	defer func() { require.NoError(t, service.CloseAll()) }()
	retention, err := openDRWAFinalityEvidenceRetention(service, root, qualEvidenceDBConfig(), 32, limits, false)
	require.NoError(t, err)
	source := &drwaFinalityEvidence{storage: service, retention: retention,
		windowValidity: 596000, windowTimeFlags: qualWindowTimeFlags(),
		nativeHistorySelection: config.DRWANativeHistoryLimits{Bytes: 8 << 20, Entries: 32768}}
	startup := &config.DRWAInitialProgrammeStartup{OriginalDatabasePath: root, Persisted: true}
	require.ErrorIs(t, source.installNativeWindow(startup, qualEvidenceDBConfig().MaxOpenFiles), errNativeWindowContinuity)
	require.Nil(t, source.windowStore)
	_, err = retention.store.Get(nativeWindowCutoverKey)
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
}
