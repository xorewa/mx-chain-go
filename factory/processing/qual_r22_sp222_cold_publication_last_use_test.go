package processing

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/epochStart"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/pruning"
	"github.com/multiversx/mx-chain-go/testscommon/pool"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

type r22ColdPublicationStores struct {
	dir       string
	storers   map[dataRetriever.UnitType]*pruning.PruningStorer
	notifiers map[dataRetriever.UnitType]epochStart.ActionHandler
}

func newR22ColdPublicationStores(t *testing.T) *r22ColdPublicationStores {
	t.Helper()
	return &r22ColdPublicationStores{dir: t.TempDir(), storers: make(map[dataRetriever.UnitType]*pruning.PruningStorer),
		notifiers: make(map[dataRetriever.UnitType]epochStart.ActionHandler)}
}
func (p *r22ColdPublicationStores) native(t *testing.T, unit dataRetriever.UnitType, epoch uint32) storage.Storer {
	t.Helper()
	storer, action := qualEvidenceNativeStorer(t, p.dir, unit, epoch)
	p.storers[unit], p.notifiers[unit] = storer, action
	return storer
}

// Native producer and durable consumer lifetime at local component scope.
// The producer is the existing installed ordinary block/result writer; the
// two observers are labelled local readers, not authenticated C-RECEIPT,
// F09, or actual irreversible last-use authorities.
func TestQualR22SP222ColdPublicationLastUse(t *testing.T) {
	r22ClassifiedMetaCarryingResultPublication(t, false, false, r22PublicationColdLastUse)
}

func TestQualR22EXT3InstalledHistoryThroughLastUse(t *testing.T) {
	r22ClassifiedMetaCarryingResultPublication(t, false, false, r22PublicationSeparateColdLastUse)
}

func r22ColdPublicationLastUse(t *testing.T, c *qualF6Chain, p *r22MetaPublication, source *drwaFinalityEvidence,
	origin *block.MetaBlockV3, hash, headerRaw, resultRaw []byte) {
	t.Helper()
	require.Equal(t, uint32(12), origin.Epoch)
	user, peer := c.w.node.user, c.w.node.peer
	root, err := user.RootHash()
	require.NoError(t, err)
	peerRoot, err := peer.RootHash()
	require.NoError(t, err)
	journal, peerJournal := user.JournalLen(), peer.JournalLen()
	assertState := func() {
		t.Helper()
		got, err := user.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, got)
		require.Equal(t, journal, user.JournalLen())
		got, err = peer.RootHash()
		require.NoError(t, err)
		require.Equal(t, peerRoot, got)
		require.Equal(t, peerJournal, peer.JournalLen())
	}
	records := []struct {
		unit dataRetriever.UnitType
		raw  []byte
	}{
		{dataRetriever.MetaBlockUnit, headerRaw}, {dataRetriever.ExecutionResultsUnit, resultRaw},
	}
	first := source.hasher.Compute("R22 cold local consumer one")
	last := source.hasher.Compute("R22 cold local consumer two")
	require.NotEqual(t, first, last)
	for _, r := range records {
		ordinary, err := p.cold.storers[r.unit].GetFromEpoch(hash, origin.Epoch)
		require.NoError(t, err)
		require.Equal(t, r.raw, ordinary)
		var got []byte
		if p.separateHistory {
			got, err = source.windowStore.read(r.unit, hash, &origin.Epoch)
		} else {
			got, err = source.retention.readWindow(r.unit, origin.Epoch, hash, source.windowConsumer(hash))
		}
		require.NoError(t, err)
		require.Equal(t, r.raw, got)
		require.NoError(t, source.RetainNativeRecord(r.unit, core.MetachainShardId, origin.Epoch, hash, got, first, last))
	}
	frontier := func(delta uint64) (*block.MetaBlockV3, []byte) {
		h := &block.MetaBlockV3{Nonce: origin.Nonce + 2, Round: origin.Round + 2, Epoch: origin.Epoch,
			TimestampMs: origin.TimestampMs + delta, ChainID: bytes.Clone(origin.ChainID), LastExecutionResult: &block.MetaExecutionResultInfo{}}
		return h, c.hashOf(h)
	}
	contents := func(s *drwaFinalityEvidence) []byte {
		t.Helper()
		raw, err := s.retention.store.Get([]byte(finalityRetentionKey))
		require.NoError(t, err)
		return bytes.Clone(raw)
	}
	assertPinned := func(s *drwaFinalityEvidence, consumer []byte) {
		t.Helper()
		for _, r := range records {
			got, err := s.retention.readWindow(r.unit, origin.Epoch, hash, consumer)
			require.NoError(t, err)
			require.Equal(t, r.raw, got)
		}
		h, err := s.RetainedMetaHeader(hash)
		require.NoError(t, err)
		require.Equal(t, headerRaw, h)
		got, err := s.ExecutionResult(hash, origin.Epoch)
		require.NoError(t, err)
		require.Equal(t, resultRaw, got)
		assertState()
	}
	edge, edgeHash := frontier(source.windowValidity)
	both := contents(source)
	require.NoError(t, source.AdvanceNativeWindow(edge, edgeHash))
	require.Equal(t, both, contents(source))
	if p.separateHistory {
		// The origin is still within the certificate window, but this
		// writer did not retain a proof. Close the retained-only lookup
		// without substituting data from another store.
		got, err := qualReadNativeWindowRecord(t, source, dataRetriever.ProofsUnit, origin, hash, edge, edgeHash)
		// Lane I2 I1: the vm creator of the site's class (S2), node-local.
		require.ErrorIs(t, err, vm.ErrDRWAExecution)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		require.Nil(t, got)
		require.Equal(t, both, contents(source))
		assertState()
	}
	assertPinned(source, first)
	assertPinned(source, last)
	// Advance original native epoch stores through real production pruning.
	// Neither native record is recreated by the test.
	for _, r := range records {
		s := p.cold.storers[r.unit]
		for ep := origin.Epoch + 1; ep <= origin.Epoch+4; ep++ {
			p.cold.notifiers[r.unit].EpochStartAction(&block.Header{Epoch: ep})
			next := filepath.Join(p.cold.dir, r.unit.String(), fmt.Sprint(ep+1), "CURRENT")
			require.Eventually(t, func() bool { _, err := os.Stat(next); return err == nil }, 3*time.Second, 10*time.Millisecond)
		}
		s.ClearCache()
		_, err := s.GetFromEpoch(hash, origin.Epoch)
		require.Error(t, err)
		require.NoFileExists(t, filepath.Join(p.cold.dir, r.unit.String(), fmt.Sprint(origin.Epoch), "CURRENT"))
	}
	require.Equal(t, both, contents(source))
	assertState()

	// Close the real native and dedicated retention databases, then reopen
	// using exactly the limits/codec/clock selected by the installed owner.
	// Fresh caches and pruned epoch data prevent ordinary fallback.
	reopen := func() *drwaFinalityEvidence {
		t.Helper()
		require.NoError(t, p.service.CloseAll())
		p.service = nil
		p.service = dataRetriever.NewChainStorer()
		pins, err := OpenDRWAFinalityEvidenceRetention(p.service, p.cold.dir, qualEvidenceDBConfig(), source.hasher.Size(), c.w.node.pcf.drwaInitialProgrammeStartup.Limits, false)
		require.NoError(t, err)
		require.Equal(t, source.retention.maxBytes, pins.maxBytes)
		require.Equal(t, source.retention.maxEntries, pins.maxEntries)
		for _, r := range records {
			s := p.cold.native(t, r.unit, origin.Epoch+4)
			p.service.AddStorer(r.unit, s)
			_, err := s.GetFromEpoch(hash, origin.Epoch)
			require.Error(t, err)
		}
		next := &drwaFinalityEvidence{storage: p.service, retention: pins, marshaller: source.marshaller, hasher: source.hasher,
			windowValidity: source.windowValidity, windowTimeFlags: source.windowTimeFlags,
			headers: &pool.HeadersPoolStub{GetHeaderByHashCalled: func([]byte) (data.HeaderHandler, error) { return nil, storage.ErrKeyNotFound }}}
		if p.separateHistory {
			startup := &config.DRWAInitialProgrammeStartup{OriginalDatabasePath: p.cold.dir, Persisted: true}
			next.nativeHistorySelection = c.w.node.pcf.drwaInitialProgrammeCompanion.NativeHistory
			require.NoError(t, next.installNativeWindow(startup, qualEvidenceDBConfig().MaxOpenFiles))
		}
		return next
	}
	restarted := reopen()
	require.Equal(t, both, contents(restarted))
	// A release attempt before the inclusive boundary after actual reopen
	// and pruning is a no-op; both readers still have the exact records.
	require.NoError(t, restarted.AdvanceNativeWindow(edge, edgeHash))
	require.Equal(t, both, contents(restarted))
	assertPinned(restarted, first)
	assertPinned(restarted, last)
	if p.separateHistory {
		for _, r := range records {
			got, err := qualReadNativeWindowRecord(t, restarted, r.unit, origin, hash, edge, edgeHash)
			require.NoError(t, err)
			require.Equal(t, r.raw, got)
		}
		absent := *origin
		absent.Nonce++
		absent.Round++
		got, err := qualReadNativeWindowRecord(t, restarted, dataRetriever.MetaBlockUnit,
			&absent, c.hashOf(&absent), edge, edgeHash)
		// Lane I2 I1: the vm creator of the site's class (S2), node-local.
		require.ErrorIs(t, err, vm.ErrDRWAExecution)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		require.Nil(t, got)
		assertState()
	}
	require.Equal(t, both, contents(restarted))
	// First labelled observer really reads both records before its local
	// completion notification; the other observer has not completed.
	for _, r := range records {
		require.NoError(t, restarted.ReleaseNativeRecord(r.unit, hash, first))
		assertState()
		afterRelease := contents(restarted)
		got, err := restarted.retention.readWindow(r.unit, origin.Epoch, hash, first)
		require.ErrorIs(t, err, vm.ErrDRWAExecution)
		require.Nil(t, got)
		assertState()
		require.Equal(t, afterRelease, contents(restarted))
	}
	assertPinned(restarted, last)
	expired, expiredHash := frontier(source.windowValidity + 1)
	require.NoError(t, restarted.AdvanceNativeWindow(expired, expiredHash))
	for _, r := range records {
		_, err := qualReadNativeWindowRecord(t, restarted, r.unit, origin, hash, expired, expiredHash)
		require.ErrorIs(t, err, drwa.ErrRetainedMetaOutsideWindow)
	}
	assertPinned(restarted, last)
	if p.separateHistory {
		for _, r := range records {
			raw, err := restarted.windowStore.read(r.unit, hash, &origin.Epoch)
			require.ErrorIs(t, err, storage.ErrKeyNotFound)
			require.Nil(t, raw)
		}
	}
	remaining := contents(restarted)
	restarted = reopen()
	require.Equal(t, remaining, contents(restarted))
	assertPinned(restarted, last)
	// The first reader's completion survived the cold reopen. Repeating its
	// release must refuse, without affecting either account or the surviving
	// reference. The same record is still available to the last reader.
	for _, r := range records {
		require.ErrorIs(t, restarted.ReleaseNativeRecord(r.unit, hash, first), drwa.ErrFinalityImport)
		assertState()
		require.Equal(t, remaining, contents(restarted))
		got, err := restarted.retention.readWindow(r.unit, origin.Epoch, hash, last)
		require.NoError(t, err)
		require.Equal(t, r.raw, got)
		assertState()
		require.Equal(t, remaining, contents(restarted))
	}
	// Second labelled reader now completes. Only this final use permits
	// release of both records; subsequent reopen must not resurrect them.
	for _, r := range records {
		require.NoError(t, restarted.ReleaseNativeRecord(r.unit, hash, last))
		_, err := restarted.retention.read(r.unit, origin.Epoch, hash)
		require.ErrorIs(t, err, storage.ErrKeyNotFound)
	}
	restarted = reopen()
	for _, r := range records {
		_, err := restarted.retention.read(r.unit, origin.Epoch, hash)
		require.ErrorIs(t, err, storage.ErrKeyNotFound)
		_, err = p.cold.storers[r.unit].GetFromEpoch(hash, origin.Epoch)
		require.Error(t, err)
	}
	assertState()
}
