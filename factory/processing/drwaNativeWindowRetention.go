package processing

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/drwa/headertime"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
)

// Entry 163: the rolling certificate-window reference uses the existing
// retained-record consumer list; it does not change native bytes or its format.
func (e *drwaFinalityEvidence) windowConsumer(hash []byte) []byte {
	return e.hasher.Compute("DRWA/native-certificate-window/1:" + string(hash))
}

func (e *drwaFinalityEvidence) NativeWindowRetention() process.DRWANativeWindowRetention {
	if e == nil || e.retention == nil || e.windowValidity == 0 {
		return nil
	}
	return e
}

func (e *drwaFinalityEvidence) windowHeader(header data.HeaderHandler, hash []byte) ([]byte, drwa.HeaderMilliseconds, error) {
	if check.IfNil(header) {
		return nil, 0, vm.DRWAConfigFault("windowHeader")
	}
	raw, err := e.marshaller.Marshal(header)
	if err != nil {
		return nil, 0, vm.DRWAMarkNodeLocal(err)
	}
	if !bytes.Equal(e.hasher.Compute(string(raw)), hash) {
		return nil, 0, vm.DRWALocalRecordFault("windowHeader")
	}
	milliseconds, err := headertime.NativeHeaderMilliseconds(header, e.windowTimeFlags)
	if err != nil {
		return nil, 0, vm.DRWAMarkNodeLocal(err)
	}
	return raw, milliseconds, nil
}

func windowHeaderUnit(shard uint32) dataRetriever.UnitType {
	if shard == core.MetachainShardId {
		return dataRetriever.MetaBlockUnit
	}
	return dataRetriever.BlockHeaderUnit
}

// A settled native header (not the proposed tip or local clock) is the release
// frontier. An item at the inclusive expiry boundary is still retained.
func (e *drwaFinalityEvidence) AdvanceNativeWindow(header data.HeaderHandler, hash []byte) error {
	e.windowMu.Lock()
	defer e.windowMu.Unlock()
	if err := e.advanceNativeWindow(header, hash); err != nil {
		return nativeWindowStep("advance frontier", err)
	}
	if e.windowStore == nil {
		err := e.releaseSettledRegistryOrigins(header, hash)
		if errors.Is(err, errSettledSelectionAdvanced) || errors.Is(err, vm.ErrDRWANativeWorkPending) {
			_, frontier, headerErr := e.windowHeader(header, hash)
			if headerErr != nil {
				return nativeWindowStep("release registry origins", headerErr)
			}
			err = e.deferSettledAdvance(uint64(frontier))
		}
		return nativeWindowStep("release registry origins", err)
	}
	return nil
}

// nativeWindowStepError names the capture step that refused for the fault
// report only. Its text and wrapped error are the refusal's own.
type nativeWindowStepError struct {
	step  string
	err   error
	store bool
}

func (s *nativeWindowStepError) Error() string { return s.err.Error() }
func (s *nativeWindowStepError) Unwrap() error { return s.err }

func nativeWindowStep(step string, err error) error {
	if err == nil {
		return nil
	}
	return &nativeWindowStepError{step: step, err: err}
}

// nativeWindowStoreStep labels a step whose failure is the DRWA history
// store's own (owner entry 326: confined to native DRWA history).
func nativeWindowStoreStep(step string, err error) error {
	if err == nil {
		return nil
	}
	return &nativeWindowStepError{step: step, err: err, store: true}
}

// nativeWindowSteps lists the named steps from the outermost inwards.
func nativeWindowSteps(err error) string {
	var steps []string
	for {
		var step *nativeWindowStepError
		if !errors.As(err, &step) {
			break
		}
		steps = append(steps, step.step)
		err = step.err
	}
	if len(steps) == 0 {
		return "unnamed"
	}
	return strings.Join(steps, " / ")
}

func (e *drwaFinalityEvidence) advanceNativeWindow(header data.HeaderHandler, hash []byte) error {
	_, frontier, err := e.windowHeader(header, hash)
	if err != nil {
		return err
	}
	if uint64(frontier) < e.windowFrontier {
		return nil
	}
	if e.windowStore != nil {
		return e.advanceSeparateNativeWindow(header, hash, uint64(frontier))
	}
	var registryThrough uint64
	var registryOrigins map[string]struct{}
	registryShard, registryScoped := e.registryRetentionShard()
	preserveWindow := false
	if registryScoped && e.needsRegistrySnapshot(frontier) {
		var err error
		registryThrough, registryOrigins, err = e.registryWindowSnapshot(header, hash)
		if errors.Is(err, errSettledSelectionAdvanced) || errors.Is(err, vm.ErrDRWANativeWorkPending) {
			// Nothing was released on the overtaken header; see deferSettledAdvance.
			return e.deferSettledAdvance(uint64(frontier))
		}
		if e.registryOriginsUnknown(err, "advance window", header) {
			// The exact registry origins are unknown. Still validate the
			// retention journal and its records before withholding release.
			preserveWindow = true
		} else if err != nil {
			return err
		}
	}
	p := e.retention
	p.mut.Lock()
	defer p.mut.Unlock()
	if p.failure != nil {
		return vm.DRWALocalRecordFault("advanceNativeWindow", p.failure)
	}
	times := make(map[string]drwa.HeaderMilliseconds)
	localNonces := make(map[string]uint64)
	for _, entry := range p.entries {
		if !finalityContainsConsumer(entry.Consumers, e.windowConsumer(entry.Hash)) ||
			(entry.Unit != dataRetriever.BlockHeaderUnit && entry.Unit != dataRetriever.MetaBlockUnit) {
			continue
		}
		// Decode the writer's retained bytes, not a nonce index or cache.
		ts, err := e.windowTimestamp(entry)
		if err != nil {
			return err
		}
		times[string(entry.Hash)] = ts
		if registryScoped && entry.Unit == dataRetriever.BlockHeaderUnit {
			h, readErr := process.UnmarshalHeader(registryShard, e.marshaller, entry.Record)
			if readErr != nil || check.IfNil(h) {
				return vm.DRWALocalRecordFault("advanceNativeWindow")
			}
			if h.GetShardID() == registryShard {
				localNonces[string(entry.Hash)] = h.GetNonce()
			}
		}
	}
	if preserveWindow {
		// The snapshot completed at the given selection: the deferral
		// episode ends; the hold has its own bound (see deferSettledAdvance).
		e.settledDeferredSince = 0
		return nil
	}
	entries := make([]finalityEvidencePin, 0, len(p.entries))
	changed := false
	for _, entry := range p.entries {
		consumer := e.windowConsumer(entry.Hash)
		if !finalityContainsConsumer(entry.Consumers, consumer) {
			entries = append(entries, entry)
			continue
		}
		ts, found := times[string(entry.Hash)]
		if !found {
			return vm.DRWALocalRecordFault("advanceNativeWindow")
		}
		if frontier <= ts || frontier-ts <= drwa.HeaderMilliseconds(e.windowValidity) {
			entries = append(entries, entry)
			continue
		}
		// A header newer than the last notarized execution result cannot
		// be classified as a non-registry origin yet. Keep its window
		// reference until the authentic root covers it.
		if nonce, local := localNonces[string(entry.Hash)]; local && (registryOrigins == nil || nonce > registryThrough) {
			entries = append(entries, entry)
			continue
		}
		changed = true
		entry.Consumers = append([][]byte(nil), entry.Consumers...)
		for i, c := range entry.Consumers {
			if bytes.Equal(c, consumer) {
				entry.Consumers = append(entry.Consumers[:i], entry.Consumers[i+1:]...)
				break
			}
		}
		if _, local := localNonces[string(entry.Hash)]; local {
			if _, confirmed := registryOrigins[string(entry.Hash)]; confirmed {
				ref := e.registryConsumer(entry.Hash)
				if !finalityContainsConsumer(entry.Consumers, ref) {
					entry.Consumers = append(entry.Consumers, ref)
					sort.Slice(entry.Consumers, func(i, j int) bool {
						return bytes.Compare(entry.Consumers[i], entry.Consumers[j]) < 0
					})
				}
			}
		}
		if len(entry.Consumers) != 0 || entry.Anchor != nil {
			entries = append(entries, entry)
		}
	}
	if changed {
		if err := p.persist(entries); err != nil {
			return vm.DRWALocalRecordFault("advanceNativeWindow", err)
		}
	}
	e.windowFrontier = uint64(frontier)
	e.settledDeferredSince = 0
	return nil
}

// Test only whether a local registry candidate could leave the window.
// Never take an account/trie lock while holding the retention mutex.
func (e *drwaFinalityEvidence) needsRegistrySnapshot(frontier drwa.HeaderMilliseconds) bool {
	p := e.retention
	p.mut.Lock()
	defer p.mut.Unlock()
	for _, entry := range p.entries {
		if entry.Unit != dataRetriever.BlockHeaderUnit || !finalityContainsConsumer(entry.Consumers, e.windowConsumer(entry.Hash)) {
			continue
		}
		ts, err := e.windowTimestamp(entry)
		if err != nil || (frontier > ts && frontier-ts > drwa.HeaderMilliseconds(e.windowValidity)) {
			return true
		}
	}
	return false
}

// windowTimestamp obtains the typed timestamp from exact retained header bytes.
func (e *drwaFinalityEvidence) windowTimestamp(entry finalityEvidencePin) (drwa.HeaderMilliseconds, error) {
	shard := uint32(0)
	if entry.Unit == dataRetriever.MetaBlockUnit {
		shard = core.MetachainShardId
	}
	header, err := process.UnmarshalHeader(shard, e.marshaller, entry.Record)
	if err != nil {
		return 0, vm.DRWALocalRecordFault("windowTimestamp", err)
	}
	_, milliseconds, err := e.windowHeader(header, entry.Hash)
	if err != nil {
		return 0, vm.DRWAMarkNodeLocal(err)
	}
	if windowHeaderUnit(header.GetShardID()) != entry.Unit {
		return 0, vm.DRWALocalRecordFault("windowTimestamp")
	}
	return milliseconds, nil
}

// PinNativeWindowRecord is called only by the native save owner. The origin
// header supplies the timestamp for proof/result records, which have no time
// field of their own. Keep its exact bytes under the same window consumer.
func (e *drwaFinalityEvidence) PinNativeWindowRecord(unit dataRetriever.UnitType, header data.HeaderHandler, hash, record []byte, settled data.HeaderHandler, settledHash []byte) error {
	e.windowMu.Lock()
	defer e.windowMu.Unlock()
	raw, milliseconds, err := e.windowHeader(header, hash)
	if err != nil {
		return nativeWindowStep("origin header", err)
	}
	if !check.IfNil(settled) {
		if err = e.advanceNativeWindow(settled, settledHash); err != nil {
			return nativeWindowStep("advance frontier", err)
		}
	}
	outsideWindow := e.windowFrontier > uint64(milliseconds) && e.windowFrontier-uint64(milliseconds) > e.windowValidity
	registryShard, registryScoped := e.registryRetentionShard()
	if outsideWindow && (!registryScoped || header.GetShardID() != registryShard) {
		return nil
	}
	headerUnit := windowHeaderUnit(header.GetShardID())
	if unit != headerUnit && unit != dataRetriever.ProofsUnit && unit != dataRetriever.ExecutionResultsUnit {
		return nativeWindowStep("record unit", vm.DRWAConfigFault("PinNativeWindowRecord"))
	}
	if unit == headerUnit && !bytes.Equal(record, raw) {
		return nativeWindowStep("record unit", vm.DRWAConfigFault("PinNativeWindowRecord"))
	}
	if bound := e.nativeRecordBound(); e.windowStore != nil && (len(record) > bound || len(raw) > bound) {
		// F-3: a valid native record larger than the selected native-history
		// budget cannot be retained: a confined capacity refusal of the
		// history store (entry 326), not a "verify record" stop. Its identity
		// is still verified first, without the size bound.
		if err = e.verifyWindowRecordWithin(unit, header, hash, record, math.MaxInt); err != nil {
			return nativeWindowStep("verify record", vm.DRWAConfigFault("PinNativeWindowRecord", err))
		}
		return nativeWindowStoreStep("retain history", vm.DRWAConfigFault("PinNativeWindowRecord", errNativeWindowCapacity))
	}
	if err = e.verifyWindowRecord(unit, header, hash, record); err != nil {
		return nativeWindowStep("verify record", vm.DRWAConfigFault("PinNativeWindowRecord", err))
	}
	if e.windowStore != nil {
		origin := nativeWindowOrigin{time: uint64(milliseconds), epoch: header.GetEpoch(), shard: header.GetShardID()}
		if err = e.retention.retainSeparateWindow(hash, origin, raw, unit, record); err != nil {
			return nativeWindowStoreStep("retain history", vm.DRWALocalRecordFault("PinNativeWindowRecord", err))
		}
		if outsideWindow && !check.IfNil(settled) {
			return nativeWindowStep("advance frontier", e.advanceNativeWindow(settled, settledHash))
		}
		return nil
	}
	consumer := e.windowConsumer(hash)
	if err = e.RetainNativeRecord(headerUnit, header.GetShardID(), header.GetEpoch(), hash, raw, consumer); err != nil {
		return nativeWindowStoreStep("retain journal", vm.DRWALocalRecordFault("PinNativeWindowRecord", err))
	}
	if unit != headerUnit {
		if err = e.RetainNativeRecord(unit, header.GetShardID(), header.GetEpoch(), hash, record, consumer); err != nil {
			return nativeWindowStoreStep("retain journal", vm.DRWALocalRecordFault("PinNativeWindowRecord", err))
		}
	}
	if outsideWindow && !check.IfNil(settled) {
		return nativeWindowStep("advance frontier", e.advanceNativeWindow(settled, settledHash))
	}
	return nil
}

// ReadNativeWindowRecord is a retained-only lookup for an independently
// authenticated origin and evaluated header. Expiry is not a storage fault.
func (e *drwaFinalityEvidence) ReadNativeWindowRecord(unit dataRetriever.UnitType, origin data.HeaderHandler, hash []byte, evaluated data.HeaderHandler, evaluatedHash []byte, context *drwa.HeaderTimeContext) ([]byte, error) {
	// Acquire the live evaluated operation before the retention lock. The
	// historical writer path never acquires or manufactures such a context.
	current, _, release, err := context.Lease()
	if err != nil {
		return nil, vm.DRWAContextChanged(err)
	}
	defer release()
	e.windowMu.Lock()
	defer e.windowMu.Unlock()
	_, originTime, err := e.windowHeader(origin, hash)
	if err != nil {
		return nil, err
	}
	_, evaluatedTime, err := e.windowHeader(evaluated, evaluatedHash)
	if err != nil {
		return nil, err
	}
	identity, shard := context.HeaderIdentity()
	if shard != evaluated.GetShardID() || !bytes.Equal(identity, evaluatedHash) || current != evaluatedTime {
		return nil, vm.DRWAContextChanged(nil)
	}
	if current < originTime || current-originTime > drwa.HeaderMilliseconds(e.windowValidity) {
		return nil, drwa.ErrRetainedMetaOutsideWindow
	}
	if e.windowFault != nil {
		// A live evaluated operation is block execution on this node.
		e.requestNativeHistoryStop("DRWA block execution needs native history whose continuity is revoked", e.windowFault)
		return nil, e.windowFault
	}
	var raw []byte
	if e.windowStore == nil {
		raw, err = e.retention.readWindow(unit, origin.GetEpoch(), hash, e.windowConsumer(hash))
	} else {
		epoch := origin.GetEpoch()
		raw, err = e.windowStore.read(unit, hash, &epoch)
		if errors.Is(err, storage.ErrKeyNotFound) || errors.Is(err, drwa.ErrFinalityImport) {
			return nil, vm.DRWALocalRecordFault("ReadNativeWindowRecord", err)
		}
	}
	if err != nil {
		return nil, vm.DRWALocalRecordFault("ReadNativeWindowRecord", err)
	}
	if err = e.verifyWindowRecord(unit, origin, hash, raw); err != nil {
		return nil, vm.DRWALocalRecordFault("ReadNativeWindowRecord", err)
	}
	return raw, nil
}

// Verify the native record has the source header's exact coordinates, not only
// a matching lookup key. Origin finality remains a separate consumer proof.
func (e *drwaFinalityEvidence) verifyWindowRecord(unit dataRetriever.UnitType, header data.HeaderHandler, hash, raw []byte) error {
	return e.verifyWindowRecordWithin(unit, header, hash, raw, e.nativeRecordBound())
}

func (e *drwaFinalityEvidence) verifyWindowRecordWithin(unit dataRetriever.UnitType, header data.HeaderHandler, hash, raw []byte, maxBytes int) error {
	if err := e.verifyWriterRecord(unit, header.GetShardID(), header.GetEpoch(), hash, raw, maxBytes); err != nil {
		return err
	}
	switch unit {
	case dataRetriever.ProofsUnit:
		proof := &block.HeaderProof{}
		if err := e.marshaller.Unmarshal(proof, raw); err != nil {
			return vm.DRWALocalRecordFault("verifyWindowRecordWithin", err)
		}
		if proof.HeaderNonce != header.GetNonce() || proof.HeaderRound != header.GetRound() ||
			proof.HeaderEpoch != header.GetEpoch() || proof.IsStartOfEpoch != header.IsStartOfEpochBlock() {
			return vm.DRWALocalRecordFault("verifyWindowRecordWithin")
		}
	case dataRetriever.ExecutionResultsUnit:
		var result data.BaseExecutionResultHandler
		var err error
		if header.GetShardID() == core.MetachainShardId {
			result, err = process.UnmarshallMetaExecutionResult(e.marshaller, raw)
		} else {
			result, err = process.UnmarshalShardExecutionResult(e.marshaller, raw)
		}
		if err != nil {
			return vm.DRWALocalRecordFault("verifyWindowRecordWithin", err)
		}
		if check.IfNil(result) || result.GetHeaderNonce() != header.GetNonce() || result.GetHeaderRound() != header.GetRound() {
			return vm.DRWALocalRecordFault("verifyWindowRecordWithin")
		}
	}
	return nil
}

func (p *drwaFinalityEvidenceRetention) readWindow(unit dataRetriever.UnitType, epoch uint32, hash, consumer []byte) ([]byte, error) {
	p.mut.Lock()
	defer p.mut.Unlock()
	if p.failure != nil {
		return nil, p.failure
	}
	at, found := p.position(unit, hash)
	if !found || !finalityContainsConsumer(p.entries[at].Consumers, consumer) {
		return nil, vm.DRWALocalRecordFault("readWindow")
	}
	entry := p.entries[at]
	if unit == dataRetriever.ExecutionResultsUnit && entry.Epoch != epoch {
		return nil, vm.DRWALocalRecordFault("readWindow")
	}
	return bytes.Clone(entry.Record), nil
}

// RecordNativeWindowFault prevents subsequent protected evidence use if an
// original save could not establish its durable retention reference (owner
// entry 326). The first fault is logged and the node is marked degraded. The
// native writer stores its record only after this returns, so the revocation
// is synchronously durable in one store first; afterwards a fault confined to
// native DRWA history lets ordinary processing continue, any other fault
// stops the node. If no store can make the revocation durable, the node stops
// and this save is held, so its native write never follows.
func (e *drwaFinalityEvidence) RecordNativeWindowFault(err error) {
	if !e.recordNativeWindowFault(err) {
		return
	}
	if e.parkNativeWindow != nil {
		e.parkNativeWindow()
	}
}

// recordNativeWindowFault runs under windowMu and reports whether the save
// must be held because the revocation is not durable.
func (e *drwaFinalityEvidence) recordNativeWindowFault(err error) bool {
	e.windowMu.Lock()
	defer e.windowMu.Unlock()
	fault := vm.DRWALocalRecordFault("recordNativeWindowFault", fmt.Errorf("native window retention: %w", err))
	if e.windowFault == nil {
		e.windowFault = fault
		e.reportFirstNativeWindowFault(err)
		e.setNativeHistoryStatus(nativeHistoryStatusDegraded)
	}
	if e.windowStore == nil {
		// The legacy journal has no separate continuity witness to revoke.
		e.requestNativeHistoryStop("DRWA native history revocation cannot be made durable without a separate history", err)
		return false
	}
	if e.windowRevoked {
		e.requireConfinedNativeHistoryFault(err)
		return false
	}
	markErr := e.windowStore.revoke()
	if markErr == nil {
		e.windowRevoked = true
		e.requireConfinedNativeHistoryFault(err)
		return false
	}
	// Revoke through the independent ACK store if the history cannot persist
	// the fault. Leave its journal frame intact.
	p := e.retention
	p.mut.Lock()
	revokeErr := p.store.Put(nativeWindowCutoverKey, nativeWindowIncompleteMark)
	p.mut.Unlock()
	var reopenErr error
	if revokeErr != nil {
		reopenErr = e.windowStore.revokeClosed()
	}
	failure := errors.Join(fault, markErr, revokeErr, reopenErr)
	if e.windowFault == fault {
		e.windowFault = failure
	}
	if revokeErr == nil || reopenErr == nil {
		// The closed-store route reopens the history and writes the same
		// fsynced witness the next start checks: durable.
		e.windowRevoked = true
		e.requireConfinedNativeHistoryFault(err)
		return false
	}
	// No store holds the revocation: stop, and hold this save so the native
	// writer cannot continue. A later fault retries because nothing is
	// marked revoked.
	e.requestNativeHistoryStop("DRWA native window revocation is not durable", failure)
	return true
}

// requireConfinedNativeHistoryFault stops the node after a durable revocation
// when the fault is not confined to native DRWA history.
func (e *drwaFinalityEvidence) requireConfinedNativeHistoryFault(err error) {
	if !nativeHistoryFaultConfined(err) {
		e.requestNativeHistoryStop("DRWA native history fault concerns data used to validate or execute blocks", err)
	}
}

// reportFirstNativeWindowFault logs the first refused capture of this node
// lifetime where it occurs: the native save, its step and error, the node
// role and the processed header. Later faults of the same lifetime are not
// logged again; the first one already disables protected evidence use.
func (e *drwaFinalityEvidence) reportFirstNativeWindowFault(err error) {
	role := "unknown"
	if !check.IfNil(e.nodeType) {
		role = string(e.nodeType.GetType())
	}
	operation := "unidentified"
	var selfShard, headerShard, epoch interface{} = "unknown", "unknown", "unknown"
	var round, nonce interface{} = "unknown", "unknown"
	var captured *process.DRWANativeWindowFault
	if errors.As(err, &captured) {
		operation = captured.Operation
		selfShard, headerShard, epoch = captured.SelfShard, captured.HeaderShard, captured.Epoch
		round, nonce = captured.Round, captured.Nonce
		err = captured.Err
	}
	errText := "<nil>"
	if err != nil {
		errText = err.Error()
	}
	log.Error("DRWA native window fault: continuity revoked until restart",
		"operation", operation, "step", nativeWindowSteps(err), "error", errText, "role", role, "shard", selfShard,
		"header shard", headerShard, "epoch", epoch, "round", round, "nonce", nonce)
}
