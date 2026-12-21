package processing

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/drwa/d16qualification"
	logger "github.com/multiversx/mx-chain-logger-go"

	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/stretchr/testify/require"
)

// Real local native constructor and its actual installed service. The
// diagnostic read is not an execution or admission.
func TestQualD16RetentionInstallationOwnership(t *testing.T) {
	service := dataRetriever.NewChainStorer()
	root := t.TempDir()
	owner, err := openDRWAFinalityEvidenceRetention(service, root, qualEvidenceDBConfig(), 32, qualEvidenceLimits(), true)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, service.CloseAll()) })

	good := qualificationRetentionInstallation(service, owner, 1, root)
	require.NotNil(t, good)
	empty := sha256.Sum256([]byte("[]"))
	require.Equal(t, hex.EncodeToString(empty[:]), *good.Snapshot.Hex)
	require.Equal(t, uint64(0), *good.Scope.Count.Count)
	require.False(t, *good.Scope.Count.Present)
	require.Equal(t, uint32(1), good.Scope.ShardID)

	require.Nil(t, qualificationRetentionInstallation(nil, owner, 1, root))
	require.Nil(t, qualificationRetentionInstallation(service, nil, 1, root))
	require.Nil(t, qualificationRetentionInstallation(dataRetriever.NewChainStorer(), owner, 1, root))

	foreignService := dataRetriever.NewChainStorer()
	foreignRoot := t.TempDir()
	foreign, err := openDRWAFinalityEvidenceRetention(foreignService, foreignRoot, qualEvidenceDBConfig(), 32, qualEvidenceLimits(), true)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, foreignService.CloseAll()) })
	require.NotNil(t, qualificationRetentionInstallation(foreignService, foreign, 1, foreignRoot))
	require.Nil(t, qualificationRetentionInstallation(service, foreign, 1, foreignRoot))
	require.Nil(t, qualificationRetentionInstallation(foreignService, owner, 1, root))

	// A durable source with ordinary retained evidence is not the newly
	// initialized empty envelope, regardless of its registration count.
	require.NoError(t, owner.retain(dataRetriever.BlockHeaderUnit, 1, bytes.Repeat([]byte{1}, 32),
		[]byte("synthetic-retained-record"), bytes.Repeat([]byte{2}, 32)))
	require.Nil(t, qualificationRetentionInstallation(service, owner, 1, root))

	// An incomplete/failed in-memory observation refuses even when the
	// native store itself is the correct one and has an empty envelope.
	foreign.failure = errors.New("fixture unavailable")
	require.Nil(t, qualificationRetentionInstallation(foreignService, foreign, 1, foreignRoot))
	foreign.failure = nil
	foreign.entries = nil
	require.Nil(t, qualificationRetentionInstallation(foreignService, foreign, 1, foreignRoot))
	foreign.entries = []finalityEvidencePin{{}}
	require.Nil(t, qualificationRetentionInstallation(foreignService, foreign, 1, foreignRoot))
	foreign.entries = []finalityEvidencePin{}
	// A mismatched durable envelope must refuse even with a zero in-memory
	// report. The synthetic fault is confined to this temporary native store.
	require.NoError(t, foreign.store.Put([]byte(finalityRetentionKey), []byte("[1]")))
	require.Nil(t, qualificationRetentionInstallation(foreignService, foreign, 1, foreignRoot))
	require.NoError(t, foreign.store.Remove([]byte(finalityRetentionKey)))
	require.Nil(t, qualificationRetentionInstallation(foreignService, foreign, 1, foreignRoot))
}

func TestQualD16RetentionInstallationDiagnostic(t *testing.T) {
	service := dataRetriever.NewChainStorer()
	root := t.TempDir()
	owner, err := openDRWAFinalityEvidenceRetention(service, root, qualEvidenceDBConfig(), 32, qualEvidenceLimits(), true)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, service.CloseAll()) })
	record, main, binary := [32]byte{1}, [32]byte{2}, config.DRWAStartupReleaseBinary{Digest: [32]byte{3}, Bytes: 7}
	startup := &config.DRWAInitialProgrammeStartup{
		OriginalDatabasePath: root, RecordDigest: record, ReleaseBinary: binary,
		SelectedConfiguration: &config.DRWAStartupConfiguration{RecordDigest: record, MainConfigDigest: main, ReleaseBinary: binary},
	}
	pcf := &processComponentsFactory{drwaInitialProgrammeStartup: startup, flagsConfig: config.ContextFlagsConfig{WorkingDir: "validator0"}}
	binding, ok := d16qualification.NativeBinding(startup, "validator0")
	require.True(t, ok)
	at := time.UnixMilli(1720000000000)
	var output bytes.Buffer
	subject := logger.NewLogOutputSubject()
	require.NoError(t, subject.AddObserver(&output, &logger.PlainFormatter{}))
	log := logger.NewLogger("ordinary", logger.LogInfo, subject)

	pcf.observeD16RetentionInstallation(service, owner, 1)
	require.Empty(t, output.String())
	transport := d16qualification.NewTransportWithDiagnosticSample(d16qualification.OriginalStore(binding, at, 0),
		func() d16qualification.ObservationInstant { return at.Add(time.Second) })
	pcf.d16QualificationTransport = transport
	transport.Attach(log)
	output.Reset()
	startup.Persisted = true
	pcf.observeD16RetentionInstallation(service, owner, 1)
	require.Empty(t, output.String())
	startup.Persisted = false
	pcf.flagsConfig.WorkingDir = "validator1"
	pcf.observeD16RetentionInstallation(service, owner, 1)
	require.Empty(t, output.String(), "another original runner cannot establish placement")
	pcf.flagsConfig.WorkingDir = "validator0"
	pcf.observeD16RetentionInstallation(service, owner, 1)
	_, payload, found := strings.Cut(output.String(), d16qualification.Prefix)
	require.True(t, found)
	var o d16qualification.Observation
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(payload)), &o))
	require.Equal(t, "finality_evidence_retention_installation", o.Phase)
	require.Equal(t, binding, o.Binding)
	require.Equal(t, at.Add(time.Second).UnixMilli(), o.ObservedUnixMS)
	require.Equal(t, &d16qualification.RetentionInstallationDeclaration{
		UnitKind: "DRWAFinalityEvidenceRetentionUnit", Owner: "nativeFinalityEvidenceRetention", Placement: "configured_original_database",
	}, o.RetentionInstallation)
	require.Len(t, o.ClassScopes, 1)
	require.Zero(t, *o.ClassScopes[0].Count.Count)
	require.Nil(t, o.Classes.ACKs.Count, "scope remains distinct from class count")
	output.Reset()
	pcf.observeD16RetentionInstallation(dataRetriever.NewChainStorer(), owner, 1)
	_, payload, found = strings.Cut(output.String(), d16qualification.Prefix)
	require.True(t, found)
	o = d16qualification.Observation{}
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(payload)), &o))
	require.Equal(t, "finality_evidence_retention_installation", o.Phase)
	require.Nil(t, o.RetentionInstallation)
	require.Nil(t, o.RetentionSnapshotSHA256)
	require.Empty(t, o.ClassScopes)
}
