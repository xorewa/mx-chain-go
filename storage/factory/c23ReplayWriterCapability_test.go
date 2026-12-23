package factory

import (
	"bytes"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/pruning"
	storageStub "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"
)

// The persisted registry snapshot's writer capability
// (factory/processing persistedRegistryWriter).
type c23PersistedRegistryWriter interface {
	VerifyPersistedWriterBatch(uint32, map[string][]byte) error
	EpochStorageRevision() (uint64, bool)
}

func c23ReplayResultsUnit(t *testing.T, retain bool) (dataRetriever.StorageService, storage.Storer) {
	t.Helper()
	args := createMockArgument(t)
	args.RetainDRWAReplayHistory = retain
	args.DRWAReplayHashSize = sha256.Size
	f, err := NewStorageServiceFactory(args)
	require.NoError(t, err)
	service, err := f.CreateForShard()
	require.NoError(t, err)
	t.Cleanup(func() { _ = service.CloseAll() })
	results, err := service.GetStorer(dataRetriever.ExecutionResultsUnit)
	require.NoError(t, err)
	return service, results
}

// C30 P-1 (probe c30_e360_probe_test): a persisted DRWA start retains the
// replay archive (nodeRunner sets RetainDRWAReplayHistory). The replay
// wrapper of the execution-results unit must keep the writer capability, and
// the INITIAL archive read must still find the wrapped unit.
func TestC23ReplayWrappedResultsUnitKeepsWriterCapability(t *testing.T) {
	for _, retain := range []bool{false, true} {
		service, results := c23ReplayResultsUnit(t, retain)
		writer, ok := results.(c23PersistedRegistryWriter)
		require.True(t, ok, "retain=%v: results unit %T has the persisted writer capability", retain, results)
		revision, _ := writer.EpochStorageRevision()
		key, raw := bytes.Repeat([]byte{0x23}, sha256.Size), []byte("labelled synthetic execution result")
		require.NoError(t, results.PutInEpoch(key, raw, 0))
		require.Equal(t, revision, func() uint64 { r, _ := writer.EpochStorageRevision(); return r }())
		if retain {
			archived, err := ReadDRWAReplayRecord(service, dataRetriever.ExecutionResultsUnit, key)
			require.NoError(t, err)
			require.Equal(t, raw, archived)
		}
	}
	// A unit without the capability stays without it behind the wrapper.
	service, _ := c23ReplayResultsUnit(t, true)
	blocks, err := service.GetStorer(dataRetriever.BlockHeaderUnit)
	require.NoError(t, err)
	_, ok := blocks.(c23PersistedRegistryWriter)
	require.False(t, ok, "the replay wrapper adds no writer capability")
}

// C30 C-1: header, proof and result reads of this node fall back to its
// replay archive. Writer verification reads the archive only for an epoch the
// native store no longer holds, compares every byte, and never replaces a
// present native epoch (its removal fences stay in force).
func TestC23ReplayWriterVerifiesRetiredEpochFromArchive(t *testing.T) {
	service, results := c23ReplayResultsUnit(t, true)
	writer := results.(c23PersistedRegistryWriter)
	key, raw := bytes.Repeat([]byte{0x31}, sha256.Size), []byte("labelled synthetic execution result")
	require.NoError(t, results.PutInEpoch(key, raw, 0))
	require.Eventually(t, func() bool {
		return writer.VerifyPersistedWriterBatch(0, map[string][]byte{string(key): raw}) == nil
	}, time.Minute, 10*time.Millisecond, "the native batch commits and proves the native epoch")

	// The native store holds no persister for this epoch.
	const retired = 99

	require.NoError(t, writer.VerifyPersistedWriterBatch(retired, map[string][]byte{string(key): raw}),
		"this node's archived record proves the retired epoch")
	err := writer.VerifyPersistedWriterBatch(retired, map[string][]byte{string(key): []byte("other expected bytes")})
	require.ErrorIs(t, err, pruning.ErrDRWAWriterRecordMismatch, "archived bytes are compared, not trusted")
	absent := bytes.Repeat([]byte{0x32}, sha256.Size)
	err = writer.VerifyPersistedWriterBatch(retired, map[string][]byte{string(key): raw, string(absent): raw})
	require.ErrorIs(t, err, storage.ErrPersisterNotFoundForEpoch, "a record in neither store stays not held")
	require.NotErrorIs(t, err, storage.ErrPersisterAccess)
	require.NotErrorIs(t, err, pruning.ErrDRWAWriterRecordMismatch)

	require.NoError(t, results.RemoveFromCurrentEpoch(key))
	_, archivedErr := ReadDRWAReplayRecord(service, dataRetriever.ExecutionResultsUnit, key)
	require.NoError(t, archivedErr, "the archive keeps its copy")
	err = writer.VerifyPersistedWriterBatch(0, map[string][]byte{string(key): raw})
	require.ErrorIs(t, err, storage.ErrKeyNotFound, "a present native epoch keeps its removal fence")
	require.NotErrorIs(t, err, storage.ErrPersisterNotFoundForEpoch)

	require.NoError(t, service.(*replayHistoryService).history.Close())
	err = writer.VerifyPersistedWriterBatch(retired, map[string][]byte{string(key): raw})
	require.ErrorIs(t, err, storage.ErrPersisterAccess, "a closed archive is this node's store fault")
	require.ErrorIs(t, err, storage.ErrDBIsClosed)
	require.NotErrorIs(t, err, leveldb.ErrClosed)
}

// The INITIAL archive read finds the replay wrapper of either kind, never a
// nil wrapper or an ordinary storer.
func TestC23RetainedReplayStorerKinds(t *testing.T) {
	plain := &replayHistoryStorer{unit: dataRetriever.MetaBlockUnit, hashSize: sha256.Size}
	got, ok := retainedReplayStorer(plain)
	require.True(t, ok)
	require.Same(t, plain, got)
	got, ok = retainedReplayStorer(&replayHistoryWriterStorer{replayHistoryStorer: plain})
	require.True(t, ok)
	require.Same(t, plain, got)
	for _, absent := range []storage.Storer{(*replayHistoryStorer)(nil), (*replayHistoryWriterStorer)(nil),
		&replayHistoryWriterStorer{}, &storageStub.StorerStub{}} {
		_, ok = retainedReplayStorer(absent)
		require.False(t, ok, "%T", absent)
	}
}

// C30 audit of 28936f43219, L-1 (mutant R6; probe c30_l1_probe_test): in a
// retired-epoch batch, an archived record with other bytes outranks a record
// held in neither store. The batch is a mismatch, which stops, never absent
// history, which holds; whichever key sorts first.
func TestC23ReplayArchiveMismatchOutranksMissing(t *testing.T) {
	_, results := c23ReplayResultsUnit(t, true)
	writer := results.(c23PersistedRegistryWriter)
	for _, archivedFirst := range []bool{true, false} {
		archived, absent := bytes.Repeat([]byte{0x41}, sha256.Size), bytes.Repeat([]byte{0x42}, sha256.Size)
		if !archivedFirst {
			archived, absent = absent, archived
		}
		require.NoError(t, results.PutInEpoch(archived, []byte("stored bytes"), 0))
		require.Eventually(t, func() bool {
			return writer.VerifyPersistedWriterBatch(0, map[string][]byte{string(archived): []byte("stored bytes")}) == nil
		}, time.Minute, 10*time.Millisecond)
		const retired = 99
		err := writer.VerifyPersistedWriterBatch(retired, map[string][]byte{
			string(archived): []byte("expected other bytes"), string(absent): []byte("absent record")})
		require.ErrorIs(t, err, storage.ErrKeyNotFound, "archivedFirst=%v", archivedFirst)
		require.ErrorIs(t, err, pruning.ErrDRWAWriterRecordMismatch, "archivedFirst=%v", archivedFirst)
		require.NotErrorIs(t, err, storage.ErrPersisterNotFoundForEpoch, "archivedFirst=%v", archivedFirst)
		require.NotErrorIs(t, err, storage.ErrPersisterAccess, "archivedFirst=%v", archivedFirst)
		require.NoError(t, results.RemoveFromCurrentEpoch(archived))
	}
}
