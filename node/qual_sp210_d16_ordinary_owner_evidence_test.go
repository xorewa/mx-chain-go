package node

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/drwa/d16qualification"
	logger "github.com/multiversx/mx-chain-logger-go"
	"github.com/stretchr/testify/require"
	"strings"
)

type ordinaryD16FinalTuple struct {
	calls         int
	executedCalls int
}

func (f *ordinaryD16FinalTuple) GetFinalBlockInfo() (uint64, []byte, []byte) {
	f.calls++
	return 3, bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
}
func (f *ordinaryD16FinalTuple) GetLastExecutedBlockInfo() (uint64, []byte, []byte) {
	f.executedCalls++
	return 4, bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{4}, 32)
}

// This invokes the owner reporting hooks with inert aggregate values only:
// no original-store acquisition, directory, startup or native services.
func TestQualD16OrdinaryNodeOwnerEvidence(t *testing.T) {
	record, main, binary := [32]byte{1}, [32]byte{2}, config.DRWAStartupReleaseBinary{Digest: [32]byte{3}, Bytes: 7}
	startup := &config.DRWAInitialProgrammeStartup{
		RecordDigest: record, ReleaseBinary: binary,
		SelectedConfiguration: &config.DRWAStartupConfiguration{
			RecordDigest: record, MainConfigDigest: main, ReleaseBinary: binary,
		},
	}
	working := "/ordinary-fixture/observer2"
	binding, ok := d16qualification.NativeBinding(startup, working)
	require.True(t, ok)
	acquired := &acquiredDRWAOriginal{}
	nr := &nodeRunner{configs: &config.Configs{
		DRWAInitialProgrammeStartup: startup,
		FlagsConfig:                 &config.ContextFlagsConfig{WorkingDir: working},
	}}
	var output bytes.Buffer
	at := time.UnixMilli(1720000000000)
	acquired.captureD16OriginalStore(binding, at, 0)
	nr.d16Transport = acquired.d16Transport
	subject := logger.NewLogOutputSubject()
	require.NoError(t, subject.AddObserver(&output, &logger.PlainFormatter{}))
	require.Empty(t, output.String())
	nr.AttachD16QualificationLogger(logger.NewLogger("ordinary", logger.LogInfo, subject))
	tuple := &ordinaryD16FinalTuple{}
	retained := &d16qualification.RetainedACKEvidence{
		Snapshot: d16qualification.RetentionSnapshotDigest([32]byte{6}),
		Scope: d16qualification.ObservedScope("ACKs", "drwaFinalityEvidenceRetention",
			"native_retained_registration_ACK_references", "distinct_registration_references", 1,
			"retention_snapshot_sha256", "durable_native_retention_envelope", 0),
	}
	nr.observeD16PostStartup(nr.d16Transport.Observe, at.Add(time.Second), tuple, retained)
	require.Equal(t, 1, tuple.calls)
	require.Equal(t, 1, tuple.executedCalls)
	rows := bytes.Split(bytes.TrimSpace(output.Bytes()), []byte("\n"))
	require.Len(t, rows, 2)
	var original, post d16qualification.Observation
	_, first, ok := strings.Cut(string(rows[0]), d16qualification.Prefix)
	require.True(t, ok)
	_, second, ok := strings.Cut(string(rows[1]), d16qualification.Prefix)
	require.True(t, ok)
	require.NoError(t, json.Unmarshal([]byte(first), &original))
	require.NoError(t, json.Unmarshal([]byte(second), &post))
	require.Equal(t, at.UnixMilli(), original.ObservedUnixMS)
	require.Equal(t, at.Add(time.Second).UnixMilli(), post.ObservedUnixMS)
	require.Equal(t, "pre_genesis_original_store", original.Phase)
	require.Equal(t, uint64(0), *original.OriginalEntries.Count)
	require.Equal(t, "post_startup", post.Phase)
	require.Equal(t, uint64(3), *post.FinalBlockNonce)
	require.Equal(t, uint64(4), *post.LastExecutedNonce)
	require.Equal(t, "hex32", post.FinalBlockRoot.Encoding)
	require.Equal(t, original.Binding, post.Binding)
	require.Equal(t, "observer2", post.Binding.Role)
	require.Nil(t, post.Classes.ACKs.Count)
	require.Equal(t, retained.Snapshot, post.RetentionSnapshotSHA256)
	require.Equal(t, []d16qualification.ClassScopeCount{retained.Scope}, post.ClassScopes)
}

// The native runner owns diagnostic sampling; the processing factory receives
// only the already sampled observation coordinate through the transport.
func TestQualR24NativeDiagnosticSample(t *testing.T) {
	acquired := &acquiredDRWAOriginal{}
	at := time.UnixMilli(1720000000123)
	binding := d16qualification.Binding{Role: "observer2"}
	acquired.captureD16OriginalStore(binding, at, 0)
	calls := 0
	acquired.d16Transport.CaptureDiagnostic(func(stamp d16qualification.ObservationInstant) {
		calls++
		require.Positive(t, stamp.UnixMilli())
		require.True(t, acquired.d16Transport.OriginalStoreEmptyFor(binding, stamp.UnixMilli()))
	})
	require.Equal(t, 1, calls)
}
