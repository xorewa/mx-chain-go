package processing

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// qualExt5Window is a separate native window (the production layout) with
// a registry-local header retained past the unchanged 596000 ms validity.
// The settled selection is the fork detector's: pinNativeWindow reads it
// before PinNativeWindowRecord, and other goroutines move it forward.
type qualExt5Window struct {
	t             *testing.T
	e             *drwaFinalityEvidence
	encode        func(interface{}) []byte
	hash          []byte
	registry      *block.HeaderV3
	selectedNonce uint64
	selected      []byte
	duringRead    func()
	readers       int
}

func newQualExt5Window(t *testing.T) *qualExt5Window {
	const validity = uint64(596000)
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	w := &qualExt5Window{t: t}
	w.encode = func(v interface{}) []byte {
		raw, err := mar.Marshal(v)
		require.NoError(t, err)
		return raw
	}
	w.registry = &block.HeaderV3{Nonce: 13, Round: 19, Epoch: 3, TimestampMs: 1000, LastExecutionResult: &block.ExecutionResultInfo{}}
	w.hash = hasher.Compute(string(w.encode(w.registry)))
	dir := t.TempDir()
	service := dataRetriever.NewChainStorer()
	limits := qualEvidenceLimits()
	limits.AggregateBytes = 8192
	pins, err := openDRWAFinalityEvidenceRetention(service, dir, qualEvidenceDBConfig(), hasher.Size(), limits, true)
	require.NoError(t, err)
	w.e = &drwaFinalityEvidence{storage: service, marshaller: mar, hasher: hasher, retention: pins, windowValidity: validity, windowTimeFlags: qualWindowTimeFlags(),
		history: &nativeAcceptedHistory{shard: 0, registrationSettledHead: func() (uint64, []byte) { return w.selectedNonce, w.selected }}}
	w.e.nativeHistorySelection = config.DRWANativeHistoryLimits{Bytes: 8192, Entries: 16}
	require.NoError(t, w.e.installNativeWindow(&config.DRWAInitialProgrammeStartup{OriginalDatabasePath: dir}, qualEvidenceDBConfig().MaxOpenFiles))
	t.Cleanup(func() { _ = service.CloseAll() })
	// Labelled synthetic registry-origin reader at the settled result root.
	require.NoError(t, w.e.BindRegistryOriginRetention(func([]byte) (map[string]struct{}, error) {
		w.readers++
		if w.duringRead != nil {
			w.duringRead()
		}
		return map[string]struct{}{}, nil
	}))
	require.NoError(t, w.e.PinNativeWindowRecord(dataRetriever.BlockHeaderUnit, w.registry, w.hash, w.encode(w.registry), nil, nil))
	return w
}

// settled returns a settled V3 header past the validity of the retained origin.
func (w *qualExt5Window) settled(nonce uint64) (*block.HeaderV3, []byte) {
	h := &block.HeaderV3{Nonce: nonce, Round: nonce + 1, Epoch: 4, TimestampMs: 1000 + w.e.windowValidity + 600*(nonce-149),
		LastExecutionResult: &block.ExecutionResultInfo{ExecutionResult: &block.BaseExecutionResult{HeaderNonce: nonce - 1,
			HeaderHash: w.e.hasher.Compute("labelled synthetic last result"), RootHash: w.e.hasher.Compute("labelled synthetic settled root")}}}
	return h, w.e.hasher.Compute(string(w.encode(h)))
}

// EXT-5 reproduction, factory/processing/drwaRegistryOriginRetention.go:111-113
// on 095c1e2: the fork detector settles the next header between the caller's
// settled read (process/block/drwaFinalityImport.go:54) and the owner's check.
// The pin must not become a native-window fault; nothing is released on the
// stale header, and the next pin with the current settled head reconciles.
func TestQualClaudeExt5SettledAdvanceBeforeCheckIsNotAFault(t *testing.T) {
	w := newQualExt5Window(t)
	stale, staleHash := w.settled(150)
	next, nextHash := w.settled(151)
	w.selectedNonce, w.selected = next.Nonce, nextHash // moved on before the owner's check
	ordinary := &block.HeaderV3{Nonce: 152, Round: 153, Epoch: 4, TimestampMs: next.TimestampMs + 600, LastExecutionResult: &block.ExecutionResultInfo{}}
	ordinaryHash := w.e.hasher.Compute(string(w.encode(ordinary)))
	err := w.e.PinNativeWindowRecord(dataRetriever.BlockHeaderUnit, ordinary, ordinaryHash, w.encode(ordinary), stale, staleHash)
	require.NoError(t, err, "a settled head that moved forward is not a native-history fault")
	require.Nil(t, w.e.windowFault)
	require.Zero(t, w.readers, "nothing is read at the stale header's root")
	_, err = w.e.windowStore.read(dataRetriever.BlockHeaderUnit, w.hash, &w.registry.Epoch)
	require.NoError(t, err, "the expired origin is not released on a stale settled header")
	require.NoError(t, w.e.PinNativeWindowRecord(dataRetriever.ProofsUnit, ordinary, ordinaryHash,
		w.encode(&block.HeaderProof{HeaderHash: ordinaryHash, HeaderNonce: 152, HeaderRound: 153, HeaderEpoch: 4}), next, nextHash))
	require.Equal(t, 1, w.readers, "the current settled head reconciles")
	require.Nil(t, w.e.windowFault)
}

// EXT-5 reproduction, drwaRegistryOriginRetention.go:124-126 on 095c1e2: the
// fork detector settles the next header while the registry is read.
func TestQualClaudeExt5SettledAdvanceDuringReadIsNotAFault(t *testing.T) {
	w := newQualExt5Window(t)
	settled, settledHash := w.settled(150)
	_, nextHash := w.settled(151)
	w.selectedNonce, w.selected = settled.Nonce, settledHash
	w.duringRead = func() { w.selectedNonce, w.selected = 151, nextHash }
	ordinary := &block.HeaderV3{Nonce: 152, Round: 153, Epoch: 4, TimestampMs: settled.TimestampMs + 1200, LastExecutionResult: &block.ExecutionResultInfo{}}
	ordinaryHash := w.e.hasher.Compute(string(w.encode(ordinary)))
	err := w.e.PinNativeWindowRecord(dataRetriever.BlockHeaderUnit, ordinary, ordinaryHash, w.encode(ordinary), settled, settledHash)
	require.NoError(t, err, "a settled head that moved forward during the read is not a native-history fault")
	require.Nil(t, w.e.windowFault)
}

// Guards kept: a selection at the same height with another hash, or below
// the given header, is still refused as before.
func TestQualClaudeExt5SettledSelectionConflictStillRefused(t *testing.T) {
	for _, c := range []struct {
		name  string
		nonce uint64
		hash  string
	}{{"same height, other hash", 150, "other"}, {"selection below the given header", 149, "older"}} {
		t.Run(c.name, func(t *testing.T) {
			w := newQualExt5Window(t)
			settled, settledHash := w.settled(150)
			w.selectedNonce, w.selected = c.nonce, w.e.hasher.Compute(c.hash)
			ordinary := &block.HeaderV3{Nonce: 152, Round: 153, Epoch: 4, TimestampMs: settled.TimestampMs + 1200, LastExecutionResult: &block.ExecutionResultInfo{}}
			ordinaryHash := w.e.hasher.Compute(string(w.encode(ordinary)))
			err := w.e.PinNativeWindowRecord(dataRetriever.BlockHeaderUnit, ordinary, ordinaryHash, w.encode(ordinary), settled, settledHash)
			require.ErrorIs(t, err, vm.ErrDRWAExecution)
			require.False(t, errors.Is(err, errSettledSelectionAdvanced))
			require.False(t, nativeHistoryFaultConfined(err), "a genuine conflict still stops the node (entry 326)")
			require.Zero(t, w.readers)
		})
	}
}

// Deferral resolves: the next pin that carries the current settled head
// reconciles, releases the expired origin and clears the deferral.
func TestQualClaudeExt5DeferralResolvesOnLaterFrontier(t *testing.T) {
	w := newQualExt5Window(t)
	stale, staleHash := w.settled(150)
	next, nextHash := w.settled(151)
	w.selectedNonce, w.selected = next.Nonce, nextHash
	require.NoError(t, w.e.AdvanceNativeWindow(stale, staleHash))
	require.Equal(t, stale.TimestampMs, w.e.settledDeferredSince)
	require.Zero(t, w.e.windowFrontier, "the overtaken header did not move the frontier")
	_, err := w.e.windowStore.read(dataRetriever.BlockHeaderUnit, w.hash, &w.registry.Epoch)
	require.NoError(t, err, "the expired origin is held while deferred")
	require.NoError(t, w.e.AdvanceNativeWindow(next, nextHash))
	require.Equal(t, 1, w.readers)
	require.Zero(t, w.e.settledDeferredSince)
	require.Equal(t, next.TimestampMs, w.e.windowFrontier)
	_, err = w.e.windowStore.read(dataRetriever.BlockHeaderUnit, w.hash, &w.registry.Epoch)
	require.ErrorIs(t, err, storage.ErrKeyNotFound, "the unconfirmed expired origin is released once reconciled")
}

// Deferral is bounded by one certificate validity of frontier progress: a
// selection that overtakes every given settled header for longer becomes a
// native-window fault that stops the node.
func TestQualClaudeExt5DeferralBoundedByCertificateValidity(t *testing.T) {
	w := newQualExt5Window(t)
	first, firstHash := w.settled(150)
	w.selectedNonce, w.selected = 151, w.e.hasher.Compute("ahead")
	require.NoError(t, w.e.AdvanceNativeWindow(first, firstHash))
	at := *first
	at.Nonce, at.TimestampMs = 160, first.TimestampMs+w.e.windowValidity // exactly one validity later: still deferred
	atHash := w.e.hasher.Compute(string(w.encode(&at)))
	w.selectedNonce = 161
	require.NoError(t, w.e.AdvanceNativeWindow(&at, atHash))
	beyond := at
	beyond.Nonce, beyond.TimestampMs = 170, at.TimestampMs+1
	beyondHash := w.e.hasher.Compute(string(w.encode(&beyond)))
	w.selectedNonce = 171
	err := w.e.AdvanceNativeWindow(&beyond, beyondHash)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Contains(t, err.Error(), "for more than the certificate validity")
	require.False(t, nativeHistoryFaultConfined(err))
	require.Zero(t, w.readers)
	_, err = w.e.windowStore.read(dataRetriever.BlockHeaderUnit, w.hash, &w.registry.Epoch)
	require.NoError(t, err, "nothing was released on any overtaken header")
}

// Persisted shards: only a forward settlement in the same revision defers. A
// changed revision, a regression or a replacement at the same height is a
// reset and refuses exactly as before.
func TestQualClaudeExt5PersistedSelectionResetIsNotDeferred(t *testing.T) {
	hasher := blake2b.NewBlake2b()
	h10, h11 := hasher.Compute("10"), hasher.Compute("11")
	for _, c := range []struct {
		name     string
		nonce    uint64
		hash     []byte
		revision uint64
		deferred bool
	}{
		{"forward, same revision", 11, h11, 1, true},
		{"forward, revision changed", 11, h11, 2, false},
		{"regression", 9, hasher.Compute("9"), 1, false},
		{"same height, other hash", 10, hasher.Compute("x"), 1, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			shard := uint32(1)
			e := &drwaFinalityEvidence{hasher: hasher, persistedRegistryShard: &shard,
				history:                  &nativeAcceptedHistory{shard: shard, registrationSettledHead: func() (uint64, []byte) { return c.nonce, c.hash }},
				persistedRegistryOrigins: func([]byte) (map[string]struct{}, error) { return map[string]struct{}{}, nil },
				persistedRegistrySelect:  func() (uint64, []byte, uint64) { return c.nonce, c.hash, c.revision },
				persistedRegistryProof:   &persistedRegistrySnapshot{headNonce: 10, headHash: h10, revision: 1},
			}
			_, _, err := e.persistedRegistryWindowSnapshot(10, h10)
			require.ErrorIs(t, err, drwa.ErrFinalityImport)
			require.Equal(t, c.deferred, errors.Is(err, errSettledSelectionAdvanced))
		})
	}
}

// EXT-5 on the transaction path: RegistrySettlementReady (persisted shards)
// joins any refusal with vm.ErrDRWAExecution, which stops block processing.
// It read the selection, then the snapshot read it again: a header settled in
// between was an execution fault. It now reads again at the newer selection.
// G-2 (error class rules r2 1.2, lane I): a selection that did not move on
// is this node's own settlement lagging the snapshot's: pending work (the
// block fails and is retried), never a stop and never latched.
func TestQualClaudeExt5RegistryReadinessRereadsAdvancedSelection(t *testing.T) {
	hasher := blake2b.NewBlake2b()
	h10, h11 := hasher.Compute("10"), hasher.Compute("11")
	for _, c := range []struct {
		name   string
		heads  []uint64
		reads  int
		reread bool
	}{
		{"selection advanced: read again at the newer head", []uint64{10, 11}, 2, true},
		{"selection did not move on: pending", []uint64{10, 10}, 2, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			shard := uint32(1)
			heads := 0
			selects := 0
			e := &drwaFinalityEvidence{hasher: hasher, persistedRegistryShard: &shard, storage: dataRetriever.NewChainStorer(),
				history: &nativeAcceptedHistory{shard: shard, deployment: func() *drwa.DeploymentIdentity { return nil },
					registrationSettledHead: func() (uint64, []byte) {
						n := c.heads[min(heads, len(c.heads)-1)]
						heads++
						if n == 11 {
							return n, h11
						}
						return n, h10
					}},
				persistedRegistryOrigins: func([]byte) (map[string]struct{}, error) { return map[string]struct{}{}, nil },
				persistedRegistrySelect: func() (uint64, []byte, uint64) {
					selects++
					return 11, h11, 1
				},
			}
			err := e.RegistrySettlementReady()
			require.ErrorIs(t, err, vm.ErrDRWAExecution)
			require.Equal(t, c.reads, heads)
			if c.reread {
				require.False(t, errors.Is(err, errSettledSelectionAdvanced), "the second read used the newer head")
				require.ErrorIs(t, err, drwa.ErrFinalityImport, "this fixture has no execution-results storage")
				require.Equal(t, 2, selects, "one snapshot per selection")
				require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err), "a genuine read refusal keeps its stop")
			} else {
				require.ErrorIs(t, err, errSettledSelectionAdvanced)
				require.ErrorIs(t, err, vm.ErrDRWANativeWorkPending)
				require.Equal(t, vm.DRWAPending, vm.ClassOfDRWAError(err))
			}
		})
	}
}
