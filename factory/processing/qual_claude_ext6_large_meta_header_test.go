package processing

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// EXT-6: run d (Round 55, 095c1e2) stopped every metachain node at epoch 7,
// round 624, nonce 501: "pin MetaBlockUnit step = verify record error = DRWA
// execution context unavailable: DRWA finalized-result import refused". The
// block is a native V3 metablock notarizing 60 shard headers after a 19-round
// metachain gap; it encodes to 11783 bytes. testdata/ext6 holds its exact
// bytes, read from a copy of the run's MetaBlock storage (blake2b
// 2b8bc13bbb32fbb16dd1e0fdedf2c410a67ff855bbada2a41de3f79083866710).
func TestQualClaudeExt6LargeNativeMetaHeaderIsRetained(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "ext6", "meta_epoch7_nonce501.bin"))
	require.NoError(t, err)
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	hash := hasher.Compute(string(raw))
	require.Equal(t, "2b8bc13bbb32fbb16dd1e0fdedf2c410a67ff855bbada2a41de3f79083866710", ext6Hex(hash))
	require.Len(t, raw, 11783)
	header, err := process.UnmarshalHeader(core.MetachainShardId, mar, raw)
	require.NoError(t, err)
	require.EqualValues(t, 501, header.GetNonce())

	dir := t.TempDir()
	service := dataRetriever.NewChainStorer()
	t.Cleanup(func() { _ = service.CloseAll() })
	limits := qualEvidenceLimits()
	limits.AggregateBytes = 8192
	pins, err := openDRWAFinalityEvidenceRetention(service, dir, qualEvidenceDBConfig(), hasher.Size(), limits, true)
	require.NoError(t, err)
	e := &drwaFinalityEvidence{storage: service, marshaller: mar, hasher: hasher, retention: pins, windowValidity: 596000, windowTimeFlags: qualWindowTimeFlags(),
		history: &nativeAcceptedHistory{shard: core.MetachainShardId}}
	e.nativeHistorySelection = config.DRWANativeHistoryLimits{Bytes: 8388608, Entries: 32768}
	require.NoError(t, e.installNativeWindow(&config.DRWAInitialProgrammeStartup{OriginalDatabasePath: dir}, qualEvidenceDBConfig().MaxOpenFiles))

	require.NoError(t, e.PinNativeWindowRecord(dataRetriever.MetaBlockUnit, header, hash, raw, nil, nil),
		"a valid native metablock larger than the 8 KiB journal frame is native history, not a fault")
	got, err := e.windowStore.read(dataRetriever.MetaBlockUnit, hash, nil)
	require.NoError(t, err)
	require.Equal(t, raw, got)
}

func ext6Hex(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, 2*len(b))
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&15])
	}
	return string(out)
}

// The native record bound is the separate store's admitted budget; the
// legacy journal layout keeps its 8 KiB frame, and the store's capacity
// check still refuses a record beyond its budget (confined).
func TestQualClaudeExt6NativeRecordBound(t *testing.T) {
	e := &drwaFinalityEvidence{retention: &drwaFinalityEvidenceRetention{maxBytes: 8192}}
	require.Equal(t, 8192, e.nativeRecordBound())
	e.windowStore = &nativeWindowStore{limits: nativeWindowLimits{bytes: 8388608, entries: 32768}}
	require.Equal(t, 8388608, e.nativeRecordBound())
}

// F-3 (review of ae5fdd50): a valid native record larger than the selected
// native-history budget is a confined capacity refusal of the history store,
// not a "verify record" stop (entry 326; drwaFinalityImport.go nativeRecordBound).
func TestQualClaudeF3NativeRecordOverSelectedBudgetIsCapacity(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "ext6", "meta_epoch7_nonce501.bin"))
	require.NoError(t, err)
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	hash := hasher.Compute(string(raw))
	header, err := process.UnmarshalHeader(core.MetachainShardId, mar, raw)
	require.NoError(t, err)
	dir := t.TempDir()
	service := dataRetriever.NewChainStorer()
	t.Cleanup(func() { _ = service.CloseAll() })
	limits := qualEvidenceLimits()
	limits.AggregateBytes = 8192
	pins, err := openDRWAFinalityEvidenceRetention(service, dir, qualEvidenceDBConfig(), hasher.Size(), limits, true)
	require.NoError(t, err)
	e := &drwaFinalityEvidence{storage: service, marshaller: mar, hasher: hasher, retention: pins, windowValidity: 596000, windowTimeFlags: qualWindowTimeFlags(),
		history: &nativeAcceptedHistory{shard: core.MetachainShardId}}
	e.nativeHistorySelection = config.DRWANativeHistoryLimits{Bytes: 10000, Entries: 32}
	require.NoError(t, e.installNativeWindow(&config.DRWAInitialProgrammeStartup{OriginalDatabasePath: dir}, qualEvidenceDBConfig().MaxOpenFiles))
	err = e.PinNativeWindowRecord(dataRetriever.MetaBlockUnit, header, hash, raw, nil, nil)
	require.ErrorIs(t, err, errNativeWindowCapacity)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.True(t, nativeHistoryFaultConfined(err), "capacity of the history store is confined")
	// A record whose identity is wrong is still a verify-record stop.
	tampered := append([]byte(nil), raw...)
	tampered[len(tampered)-1] ^= 1
	err = e.PinNativeWindowRecord(dataRetriever.MetaBlockUnit, header, hash, tampered, nil, nil)
	require.Error(t, err)
	require.False(t, nativeHistoryFaultConfined(err))
}
