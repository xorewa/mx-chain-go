package processing

import (
	"bytes"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/epochStart"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/pruning"
	consensusMock "github.com/multiversx/mx-chain-go/testscommon/consensus"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/stretchr/testify/require"
)

// Ordinary codec specimens only. These bytes carry no finality, admission,
// authenticated origin, payment, or authority.
func qualFresh19OrdinarySpecimen(t *testing.T, shard, epoch uint32) ([]byte, []byte) {
	t.Helper()
	hasher, mar := blake2b.NewBlake2b(), &marshal.GogoProtoMarshalizer{}
	hash := hasher.Compute(fmt.Sprintf("local result specimen/%d/%d", shard, epoch))
	base := &block.BaseExecutionResult{HeaderHash: hash, HeaderEpoch: epoch, HeaderNonce: 13, HeaderRound: 19, RootHash: hasher.Compute("local ordinary specimen"), GasUsed: 31}
	var value interface{} = &block.ExecutionResult{BaseExecutionResult: base, AccumulatedFees: big.NewInt(41), DeveloperFees: big.NewInt(3)}
	if shard == core.MetachainShardId {
		value = &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{BaseExecutionResult: base}, AccumulatedFees: big.NewInt(41), DeveloperFees: big.NewInt(3)}
	}
	raw, err := mar.Marshal(value)
	require.NoError(t, err)
	return hash, raw
}

type qualFresh19OrdinaryReaderFixture struct {
	source      *drwaFinalityEvidence
	writer      *pruning.PruningStorer
	epochAction epochStart.ActionHandler
	service     *dataRetriever.ChainStorer
}

func qualFresh19OrdinaryInstalledReader(t *testing.T, dir string) (func(uint32, bool) qualFresh19OrdinaryReaderFixture, func()) {
	t.Helper()
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	accounts := nativeHistoryTestAccounts(t, mar, hasher)
	t.Cleanup(func() { require.NoError(t, accounts.Close()) })
	root, err := accounts.Commit()
	require.NoError(t, err)
	root = bytes.Clone(root)
	journal := accounts.JournalLen()
	unchanged := func() {
		t.Helper()
		got, err := accounts.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, got)
		require.Equal(t, journal, accounts.JournalLen())
	}
	pcf, _ := qualSP222Factory(t)
	validator := &processMocks.HeaderValidatorMock{}
	ordinary, err := pcf.newDRWAFinalityImport(accounts, validator)
	require.NoError(t, err)
	require.Nil(t, ordinary)
	unchanged()
	pcf.drwaConfigurationCandidate, _, _ = qualS1OverlayCandidate(t, 12)
	pcf.drwaHeaderProofVerifier = &consensusMock.HeaderSigVerifierMock{}
	limits := qualEvidenceLimits()
	limits.RecordBytes = 4096
	pcf.drwaInitialProgrammeStartup = &config.DRWAInitialProgrammeStartup{OriginalDatabasePath: dir, Limits: limits}
	pcf.drwaDeploymentIdentity = &config.DRWADeploymentIdentityConfig{DB: qualEvidenceDBConfig()}
	open := func(epoch uint32, persisted bool) qualFresh19OrdinaryReaderFixture {
		t.Helper()
		service := dataRetriever.NewChainStorer()
		writer, action := qualEvidenceNativeStorer(t, dir, dataRetriever.ExecutionResultsUnit, epoch)
		service.AddStorer(dataRetriever.ExecutionResultsUnit, writer)
		pcf.data.(*factoryMock.DataComponentsMock).Storage = service
		pcf.drwaInitialProgrammeStartup.Persisted = persisted
		owner, err := pcf.newDRWAFinalityImport(accounts, validator)
		require.NoError(t, err)
		require.Same(t, pcf.drwaFinalityImport, owner)
		importer := owner.(*drwa.FinalityImport)
		source := importer.EvidenceRetention().(*drwaFinalityEvidence)
		require.NotNil(t, source.retention)
		unchanged()
		return qualFresh19OrdinaryReaderFixture{source, writer, action, service}
	}
	return open, unchanged
}

// Frozen exact ordinary codec/storer observations from pinned upstream 5123176d1f.
// See the independent normal and race capture; not a canonical result fixture.
var qualFresh19UpstreamOrdinaryReadback = map[[2]uint32]string{
	{0, 0}:          "0a4a0a20c357f91a3462e1336d429502b25364ddc7f5c3f064891cbf7cb2fe2dd97a67c0100d18132a20aa9bc108be1393b58afd05e616a183d550b555402235d691cd11aa444d1d8d69301f220200032a020029",
	{0, 3}:          "0a4c0a20a92653b9da0e96b141eaf3e2d4cf1bfbf7f9a025110cd890caf0691dcb2946df100d181320032a20aa9bc108be1393b58afd05e616a183d550b555402235d691cd11aa444d1d8d69301f220200032a020029",
	{1, 0}:          "0a4a0a20f1a7db52484a0fc19bd0b42910d065fe9dbd543b6e7997f8073d9ed664f558ed100d18132a20aa9bc108be1393b58afd05e616a183d550b555402235d691cd11aa444d1d8d69301f220200032a020029",
	{1, 3}:          "0a4c0a205a8e4bfad3699e6731adbef88cea1e2743323bb7fe52bb38842267a170caa425100d181320032a20aa9bc108be1393b58afd05e616a183d550b555402235d691cd11aa444d1d8d69301f220200032a020029",
	{2, 0}:          "0a4a0a2043b676260eef5949b68cd470036040f0e25dab1374a9010960a9d0d0c3018385100d18132a20aa9bc108be1393b58afd05e616a183d550b555402235d691cd11aa444d1d8d69301f220200032a020029",
	{2, 3}:          "0a4c0a204e21db8c1d237d26678a9faa1276f7b8932087e20a5b0a8b121d3c57879314fa100d181320032a20aa9bc108be1393b58afd05e616a183d550b555402235d691cd11aa444d1d8d69301f220200032a020029",
	{4294967295, 0}: "0a520a4a0a20ba9afb08fd38d20d426db0ad05ac2763e9fb6c714a1fa8dc86b2a489466bb8f1100d18132a20aa9bc108be1393b58afd05e616a183d550b555402235d691cd11aa444d1d8d69301f1a0100220100220200032a020029",
	{4294967295, 3}: "0a540a4c0a202b8241446e1da6e6315db040b771b095305ebfd33be20f521d9eb78ad5559d86100d181320032a20aa9bc108be1393b58afd05e616a183d550b555402235d691cd11aa444d1d8d69301f1a0100220100220200032a020029",
}

func TestQualSP222OrdinaryNativeReadbackMatrix(t *testing.T) {
	for _, shard := range []uint32{0, 1, 2, core.MetachainShardId} {
		for _, epoch := range []uint32{0, 3} {
			t.Run(fmt.Sprintf("%d_%d", shard, epoch), func(t *testing.T) {
				hash, raw := qualFresh19OrdinarySpecimen(t, shard, epoch)
				open, unchanged := qualFresh19OrdinaryInstalledReader(t, t.TempDir())
				f := open(epoch, false)
				require.NoError(t, f.writer.PutInEpoch(hash, raw, epoch))
				require.NoError(t, f.service.CloseAll())
				f = open(epoch, true)
				t.Cleanup(func() { require.NoError(t, f.service.CloseAll()) })
				f.writer.ClearCache()
				got, err := f.source.ExecutionResult(hash, epoch)
				require.NoError(t, err)
				require.Equal(t, raw, got)
				upstream, ok := qualFresh19UpstreamOrdinaryReadback[[2]uint32{shard, epoch}]
				require.True(t, ok)
				require.Equal(t, upstream, fmt.Sprintf("%x", got))
				require.Empty(t, f.source.retention.entries)
				unchanged()
				// Receipt is compared with a separate execution of the native upstream
				// storer at 5123176d1f. Both normal and race transcripts are retained.
				t.Logf("READBACK %d %d %x %x", shard, epoch, hash, got)
				missing := blake2b.NewBlake2b().Compute("ordinary missing specimen")
				before, err := f.source.retention.store.Get([]byte(finalityRetentionKey))
				require.NoError(t, err)
				got, err = f.source.ExecutionResult(missing, epoch)
				require.EqualError(t, err, fmt.Sprintf("key %x not found in %s", missing, dataRetriever.ExecutionResultsUnit.String()))
				require.True(t, storage.IsNotFoundInStorageErr(err))
				require.Empty(t, got)
				after, err := f.source.retention.store.Get([]byte(finalityRetentionKey))
				require.NoError(t, err)
				require.Equal(t, before, after)
				unchanged()
			})
		}
	}
}

func TestQualSP222ProducerReceiverSourceCorrespondence(t *testing.T) {
	for _, epoch := range []uint32{0, 3} {
		t.Run(fmt.Sprint(epoch), func(t *testing.T) {
			hash, raw := qualFresh19OrdinarySpecimen(t, 1, epoch)
			open, unchanged := qualFresh19OrdinaryInstalledReader(t, t.TempDir())
			f := open(epoch, false)
			defer func() { require.NoError(t, f.service.CloseAll()) }()
			require.NoError(t, f.writer.PutInEpoch(hash, raw, epoch))
			f.writer.ClearCache()
			record := drwa.RegistrationAckRecordSnapshot{Unit: dataRetriever.ExecutionResultsUnit, Shard: 1, Epoch: epoch, Hash: hash, Record: raw}
			got, err := f.source.readRegistrationApplicationWriterResult(record)
			require.NoError(t, err)
			require.Equal(t, raw, got)
			unchanged()
			// Missing ordinary writer data is not a successful read.
			otherHash, _ := qualFresh19OrdinarySpecimen(t, 2, epoch)
			record.Hash = otherHash
			before, err := f.source.retention.store.Get([]byte(finalityRetentionKey))
			require.NoError(t, err)
			got, err = f.source.readRegistrationApplicationWriterResult(record)
			require.ErrorIs(t, err, drwa.ErrFinalityImport)
			require.Nil(t, got)
			after, err := f.source.retention.store.Get([]byte(finalityRetentionKey))
			require.NoError(t, err)
			require.Equal(t, before, after)
			unchanged()
		})
	}
}

// Only ordinary reference management, not the authentic irreversible
// last-use decision of any regulated record class.
func TestQualSP222NativeAllConsumerLastUse(t *testing.T) {
	const epoch = uint32(3)
	hash, raw := qualFresh19OrdinarySpecimen(t, 1, epoch)
	dir := t.TempDir()
	open, unchanged := qualFresh19OrdinaryInstalledReader(t, dir)
	f := open(epoch, false)
	hasher := blake2b.NewBlake2b()
	consumers := [][]byte{hasher.Compute("ordinary reader one"), hasher.Compute("ordinary reader two"), hasher.Compute("ordinary reader three")}
	require.NoError(t, f.writer.PutInEpoch(hash, raw, epoch))
	require.NoError(t, f.source.RetainNativeRecord(dataRetriever.ExecutionResultsUnit, 1, epoch, hash, raw, consumers...))
	require.Len(t, f.source.retention.entries, 1)
	for ep := epoch + 1; ep <= epoch+4; ep++ {
		f.epochAction.EpochStartAction(&block.Header{Epoch: ep})
		next := filepath.Join(dir, dataRetriever.ExecutionResultsUnit.String(), fmt.Sprint(ep+1), "CURRENT")
		require.Eventually(t, func() bool { _, err := os.Stat(next); return err == nil }, 3*time.Second, 10*time.Millisecond)
	}
	f.writer.ClearCache()
	require.NoFileExists(t, filepath.Join(dir, dataRetriever.ExecutionResultsUnit.String(), fmt.Sprint(epoch), "CURRENT"))
	for i, consumer := range consumers {
		require.NoError(t, f.service.CloseAll())
		f = open(epoch+4, true)
		got, err := f.source.ExecutionResult(hash, epoch)
		require.NoError(t, err)
		require.Equal(t, raw, got)
		require.Len(t, f.source.retention.entries, 1)
		require.Len(t, f.source.retention.entries[0].Consumers, len(consumers)-i)
		unchanged()
		require.NoError(t, f.source.ReleaseNativeRecord(dataRetriever.ExecutionResultsUnit, hash, consumer))
		unchanged()
	}
	require.NoError(t, f.service.CloseAll())
	f = open(epoch+4, true)
	t.Cleanup(func() { require.NoError(t, f.service.CloseAll()) })
	require.Empty(t, f.source.retention.entries)
	got, err := f.source.retention.read(dataRetriever.ExecutionResultsUnit, epoch, hash)
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
	require.Empty(t, got)
	unchanged()
}

// Local logical bytes and reference counts, not paid work or funded booking.
func TestQualSP222OrdinaryAndBoundedWorkObservations(t *testing.T) {
	hash, raw := qualFresh19OrdinarySpecimen(t, 1, 3)
	open, unchanged := qualFresh19OrdinaryInstalledReader(t, t.TempDir())
	f := open(3, false)
	defer func() { require.NoError(t, f.service.CloseAll()) }()
	require.NoError(t, f.writer.PutInEpoch(hash, raw, 3))
	consumer := blake2b.NewBlake2b().Compute("ordinary bounded read specimen")
	require.NoError(t, f.source.RetainNativeRecord(dataRetriever.ExecutionResultsUnit, 1, 3, hash, raw, consumer))
	snapshot, err := f.source.retention.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	require.NotEmpty(t, snapshot)
	require.Len(t, f.source.retention.entries, 1)
	require.Len(t, f.source.retention.entries[0].Consumers, 1)
	t.Logf("ordinary logical observation: result_bytes=%d durable_bytes=%d records=1 consumers=1", len(raw), len(snapshot))
	for i := 0; i < 3; i++ {
		got, err := f.source.ExecutionResult(hash, 3)
		require.NoError(t, err)
		require.Equal(t, raw, got)
		after, err := f.source.retention.store.Get([]byte(finalityRetentionKey))
		require.NoError(t, err)
		require.Equal(t, snapshot, after)
		require.Len(t, f.source.retention.entries, 1)
		require.Len(t, f.source.retention.entries[0].Consumers, 1)
		unchanged()
	}
	missing := blake2b.NewBlake2b().Compute("ordinary missing bounded read")
	got, err := f.source.ExecutionResult(missing, 3)
	require.EqualError(t, err, fmt.Sprintf("key %x not found in %s", missing, dataRetriever.ExecutionResultsUnit.String()))
	require.True(t, storage.IsNotFoundInStorageErr(err))
	require.Empty(t, got)
	after, err := f.source.retention.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	require.Equal(t, snapshot, after)
	unchanged()
}
