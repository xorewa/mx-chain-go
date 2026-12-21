package processing

import (
	"encoding/json"
	"errors"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
)

// OQ-1 (B), owner entry 337 item 2 ("(B) now, with (C) designed before any
// production network"); entry 292 retention unchanged; entry 326 degraded
// stop. This file is the ONE policy point for a DRWA validator that has no
// verified INITIAL checkpoint and whose storage does not hold the history the
// INITIAL walk reads. Every INITIAL walk ends here: the factory's resumable
// walk (meteredInitialNativeHistory: canonical, state and own-shard modes)
// and the process shard metachain-header walk
// (process/drwa nativeInitialShardMetaReader.verify, through
// drwa.InitialHistoryAvailabilityPolicy).
//
// Why a first-INITIAL-execution guard and not a check at startup: the walk is
// a function of the executed head (readSelectedNativeHistoryParent compares
// the binding with the chain's last executed header, root and result). On a
// persisted restart processComponentsFactory.Create starts execution
// (processComponents.go, execManager.StartExecution when freshIdentity is
// nil) before the storage bootstrapper restores that head
// (process/sync/shardblock.go and metablock.go StartSyncingBlocks ->
// storageBootstrapper.LoadFromStorage, run from consensus component
// creation), and newDRWAFinalityImport runs inside Create. The first point at
// which the head is restored and nothing of a DRWA operation has executed is
// the operation's own INITIAL walk, which this guard intercepts.
//
// Behaviour:
//   - with this node's checkpoint: the walk splices at X and proceeds;
//   - without it, history not held: a node-local configuration fault (never a
//     public refusal), a persisted degraded marker, status "degraded", the
//     cause logged and the node stopped;
//   - without it, operator-supplied history: the walk verifies it, writes the
//     checkpoint and clears the marker;
//   - tampered supplied history (stored bytes not the committed record, or a
//     nonce index naming another hash): node-local corruption; the node stops
//     and keeps its marker (entry 326); no checkpoint is written;
//   - a corrupt checkpoint: a local record fault; marker, stop and resync.
//
// A restart with a marker publishes "degraded" and logs the persisted cause at
// once (loadInitialHistoryDegraded). It does not refuse the start: the only
// verification of supplied history is the walk at the next INITIAL operation,
// and no operator act can lift a startup refusal by verification. Ordinary
// block processing reads none of this history (entry 326: it continues while
// its correctness is established).
const initialHistoryDegradedPrefix = "DRWA/initial-history-degraded/1/"

const initialHistoryDegradedMaxBytes = 1024

var initialHistoryWalks = []string{drwa.InitialHistoryWalkCanonical, drwa.InitialHistoryWalkState,
	drwa.InitialHistoryWalkOwnShard, drwa.InitialHistoryWalkShardMeta}

type initialHistoryDegradedMarker struct {
	Version uint32
	Walk    string
	Cause   string
}

func initialHistoryDegradedKey(walk string) []byte {
	return []byte(initialHistoryDegradedPrefix + walk)
}

func initialHistoryWalkName(mode uint8) string {
	switch mode {
	case initialNativeCanonical:
		return drwa.InitialHistoryWalkCanonical
	case initialNativeState:
		return drwa.InitialHistoryWalkState
	case initialNativeOwnShard:
		return drwa.InitialHistoryWalkOwnShard
	}
	return ""
}

func (e *drwaFinalityEvidence) applyInitialHistoryPolicy(walk string, err error) error {
	if err == nil {
		e.InitialHistoryVerified(walk)
		return nil
	}
	return e.InitialHistoryUnavailable(walk, err)
}

// InitialHistoryUnavailable applies OQ-1 (B) to the final error of one walk
// invocation.
func (e *drwaFinalityEvidence) InitialHistoryUnavailable(walk string, err error) error {
	var cause string
	switch {
	case errors.Is(err, drwa.ErrInitialCheckpointCorrupt):
		cause = "DRWA INITIAL checkpoint of this node is corrupt: the node stops and must be resynced"
	case errors.Is(err, drwa.ErrInitialHistoryCorrupt):
		cause = "DRWA INITIAL native history record of this node is corrupt (entry 326): the node stops and stays degraded " +
			"until the history is replaced with records that verify"
	case errors.Is(err, drwa.ErrInitialHistoryUnavailable):
		cause = "DRWA INITIAL native history is not held by this node and it has no verified checkpoint (OQ-1 B): " +
			"the node is degraded and stops until an operator copies the raw history to it from another node"
	default:
		return err
	}
	if e == nil {
		return err
	}
	e.windowMu.Lock()
	defer e.windowMu.Unlock()
	markErr := e.writeInitialHistoryDegraded(walk, cause)
	e.setNativeHistoryStatus(nativeHistoryStatusDegraded)
	// Entry 326: stop at once; also when the marker cannot be made durable.
	e.requestNativeHistoryStop(cause+" (walk "+walk+")", errors.Join(err, markErr))
	return err
}

// InitialHistoryVerified clears the walk's marker after it completed: this
// node holds and verified the history (its checkpoint is written by the walk).
func (e *drwaFinalityEvidence) InitialHistoryVerified(walk string) {
	if e == nil {
		return
	}
	e.windowMu.Lock()
	defer e.windowMu.Unlock()
	if !e.initialHistoryDegraded[walk] || e.retention == nil || e.retention.store == nil {
		return
	}
	e.retention.mut.Lock()
	err := e.retention.store.Remove(initialHistoryDegradedKey(walk))
	e.retention.mut.Unlock()
	if err != nil {
		log.Error("DRWA INITIAL history verified, degraded marker not cleared", "walk", walk, "error", err)
		return
	}
	delete(e.initialHistoryDegraded, walk)
	log.Info("DRWA INITIAL native history verified by this node, degraded marker cleared", "walk", walk)
	if len(e.initialHistoryDegraded) == 0 && e.windowFault == nil {
		e.setNativeHistoryStatus(nativeHistoryStatusOK)
	}
}

// writeInitialHistoryDegraded persists the marker. The caller holds windowMu.
func (e *drwaFinalityEvidence) writeInitialHistoryDegraded(walk, cause string) error {
	if e.initialHistoryDegraded == nil {
		e.initialHistoryDegraded = make(map[string]bool)
	}
	e.initialHistoryDegraded[walk] = true
	if e.retention == nil || e.retention.store == nil {
		return nil // detached fixtures: no persisted marker
	}
	raw, err := json.Marshal(initialHistoryDegradedMarker{Version: 1, Walk: walk, Cause: cause})
	if err != nil || len(raw) > initialHistoryDegradedMaxBytes {
		return drwa.ErrFinalityImport
	}
	e.retention.mut.Lock()
	err = e.retention.store.Put(initialHistoryDegradedKey(walk), raw)
	e.retention.mut.Unlock()
	return err
}

// loadInitialHistoryDegraded runs once at construction, after the retention
// store is open: a persisted marker publishes "degraded" and logs its cause.
// A marker that cannot be read is a local record fault: the start is refused.
func (e *drwaFinalityEvidence) loadInitialHistoryDegraded() error {
	if e == nil || e.retention == nil || e.retention.store == nil {
		return nil
	}
	e.windowMu.Lock()
	defer e.windowMu.Unlock()
	for _, walk := range initialHistoryWalks {
		e.retention.mut.Lock()
		raw, err := e.retention.store.Get(initialHistoryDegradedKey(walk))
		e.retention.mut.Unlock()
		if errors.Is(err, storage.ErrKeyNotFound) {
			continue
		}
		if err != nil {
			return errors.Join(vm.DRWALocalRecordFault("INITIAL history degraded marker"), err)
		}
		var marker initialHistoryDegradedMarker
		if len(raw) > initialHistoryDegradedMaxBytes || json.Unmarshal(raw, &marker) != nil || marker.Walk != walk {
			marker.Cause = "unreadable degraded marker"
		}
		if e.initialHistoryDegraded == nil {
			e.initialHistoryDegraded = make(map[string]bool)
		}
		e.initialHistoryDegraded[walk] = true
		log.Error("DRWA node is degraded: INITIAL native history is not verified on this node; "+
			"its next INITIAL operation verifies any supplied history or stops the node again",
			"walk", walk, "cause", marker.Cause)
		e.setNativeHistoryStatus(nativeHistoryStatusDegraded)
	}
	return nil
}

// RequestDRWANodeStop is the process-side startup refusal's stop (R1
// A-6/P-8): the cause is logged, the node is marked degraded and stopped.
func (e *drwaFinalityEvidence) RequestDRWANodeStop(cause string, err error) {
	if e == nil {
		return
	}
	e.windowMu.Lock()
	defer e.windowMu.Unlock()
	e.setNativeHistoryStatus(nativeHistoryStatusDegraded)
	e.requestNativeHistoryStop(cause, err)
}

var _ drwa.InitialHistoryAvailabilityPolicy = (*drwaFinalityEvidence)(nil)
var _ drwa.NodeStopRequester = (*drwaFinalityEvidence)(nil)
