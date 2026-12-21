package processing

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/stretchr/testify/require"
)

// The direct factory path documents the unselected wide legacy frame. The
// supported testnet script must refuse the same startup before node creation.
func TestQualY02WideUnselectedNativeHistoryStartup(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "ext6", "meta_epoch7_nonce501.bin"))
	require.NoError(t, err)
	require.Greater(t, len(raw), 9000)
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	header, err := process.UnmarshalHeader(core.MetachainShardId, mar, raw)
	require.NoError(t, err)
	hash := hasher.Compute(string(raw))

	t.Run("direct factory frame cannot retain the valid native record", func(t *testing.T) {
		root := t.TempDir()
		service := dataRetriever.NewChainStorer()
		t.Cleanup(func() { require.NoError(t, service.CloseAll()) })
		limits := qualEvidenceLimits()
		limits.AggregateBytes = 9000
		retention, openErr := openDRWAFinalityEvidenceRetention(service, root, qualEvidenceDBConfig(), hasher.Size(), limits, true)
		require.NoError(t, openErr)
		startup := &config.DRWAInitialProgrammeStartup{OriginalDatabasePath: root, RecordDigest: [32]byte{1}, Limits: limits}
		evidence := &drwaFinalityEvidence{storage: service, marshaller: mar, hasher: hasher, retention: retention,
			windowValidity: 596000, windowTimeFlags: qualWindowTimeFlags(), history: &nativeAcceptedHistory{shard: core.MetachainShardId}}
		require.NoError(t, requireDRWANativeHistorySelection(startup, config.DRWANativeHistoryLimits{}, true))
		require.NoError(t, evidence.installNativeWindow(startup, qualEvidenceDBConfig().MaxOpenFiles))
		require.Nil(t, evidence.windowStore)
		_, markErr := retention.store.Get(nativeWindowCutoverKey)
		require.ErrorIs(t, markErr, storage.ErrKeyNotFound)
		require.Equal(t, 9000, evidence.nativeRecordBound())
		require.ErrorIs(t, evidence.PinNativeWindowRecord(dataRetriever.MetaBlockUnit, header, hash, raw, nil, nil), drwa.ErrFinalityImport)
	})

	t.Run("supported testnet script refuses the wide startup record", func(t *testing.T) {
		record := filepath.Join(t.TempDir(), "startup.toml")
		contents := "[Limits]\nAggregateBytes = 9000\n[[Roles]]\nOriginalDatabasePath = \"db/local-testnet\"\n"
		require.NoError(t, os.WriteFile(record, []byte(contents), 0600))
		include, err := filepath.Abs(filepath.Join("..", "..", "scripts", "testnet", "include", "config.sh"))
		require.NoError(t, err)
		cmd := exec.Command("bash", "-c", "source \"$1\"; requireNativeDRWANativeHistory", "bash", include)
		cmd.Env = append(os.Environ(), "NATIVE_DRWA_STARTUP_RECORD=original:sha256:"+record)
		output, runErr := cmd.CombinedOutput()
		require.Error(t, runErr)
		require.True(t, strings.Contains(string(output), "DRWA startup refused: every role needs admitted NativeHistory Bytes and Entries"), string(output))
	})
}
