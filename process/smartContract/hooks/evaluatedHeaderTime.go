package hooks

import (
	"bytes"
	"sync"
	"sync/atomic"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-go/common"
	drwa "github.com/multiversx/mx-chain-go/process/drwa/headertime"
)

// T42's engineering adapter for the existing evaluated-header capability. Its
// owner is the actual hook shared by factories and native aliases, not a reader
// wrapper. All state is local lifecycle state, never a protocol generation.
type evaluatedHeaderTime struct {
	clock     *drwa.EvaluatedHeaderTime
	hasher    hashing.Hasher
	gate      sync.Mutex
	active    atomic.Pointer[evaluatedHeaderOperation]
	leases    atomic.Int32
	closed    atomic.Bool
	enabled   func() bool
	enabledAt func(uint32, uint64) bool
	// before is set while a block whose activation predicate is false is in
	// evaluation: from the begin of that evaluation to its end or to the
	// next begin, whichever is first. It issues no context; it only lets the
	// typed view say why there is none (DEFECTS item 28).
	before atomic.Pointer[evaluatedHeaderBefore]
}

// evaluatedHeaderBefore is the identity of one evaluation before enforcement.
type evaluatedHeaderBefore struct{ ended atomic.Bool }

type evaluatedHeaderOperation struct {
	hook              *BlockChainHookImpl
	valid             atomic.Bool
	ended             atomic.Bool
	context           *drwa.HeaderTimeContext // guarded by the native header mutex
	identity          []byte
	milliseconds      uint64
	timeError         error
	enabled           func() bool
	candidateIdentity []byte
	candidateError    error
}

func (bh *BlockChainHookImpl) initializeEvaluatedHeaderTime(hasher hashing.Hasher) error {
	if check.IfNil(hasher) {
		return nil
	}
	clock, err := drwa.NewEvaluatedHeaderTime(bh.enableEpochsHandler, bh.marshalizer, hasher)
	if err != nil {
		return err
	}
	bh.drwaTime = &evaluatedHeaderTime{clock: clock, hasher: hasher}
	return nil
}

// Same implementation as the ordinary CurrentTimeStampMs accessor, with its
// native error retained. The caller owns the native header read/write lock.
func (bh *BlockChainHookImpl) currentTimeStampMsLocked() (uint64, error) {
	_, milliseconds, err := common.GetHeaderTimestamps(bh.currentHdr, bh.enableEpochsHandler)
	return milliseconds, err
}

func (bh *BlockChainHookImpl) invalidateEvaluatedHeaderTime() {
	if bh.drwaTime != nil {
		if operation := bh.drwaTime.active.Load(); operation != nil {
			operation.valid.Store(false)
		}
	}
}

func (time *evaluatedHeaderTime) isEnabled() bool {
	return time.enabled != nil && time.enabled()
}

// BeginDRWAHeaderEvaluation is called by an admitted native operation owner.
// It returns its private installer and idempotent exit. Raw SetCurrentHeader
// cannot issue a context, even after A -> B -> A or an unsuccessful attempt.
// Availability errors belong to the typed view; native installation preserves
// its original error, and ordinary execution never gains a time requirement.
// BeginDRWAHeaderEvaluationForHeader freezes the candidate coordinate before
// round/epoch notifications. The native setter still owns all installation
// errors; an unhashable or replaced candidate only withholds the typed view.
func (bh *BlockChainHookImpl) BeginDRWAHeaderEvaluationForHeader(header data.HeaderHandler) (func(data.HeaderHandler) error, func(), error) {
	if bh == nil {
		return nil, nil, drwa.ErrUnavailableHeaderTime
	}
	if bh.drwaTime == nil || bh.drwaTime.enabledAt == nil {
		return bh.beginDRWAHeaderEvaluation(func() bool { return bh.drwaTime.isEnabled() }, nil, true)
	}
	if check.IfNil(header) {
		bh.drwaTime.before.Store(nil)
		bh.invalidateEvaluatedHeaderTime()
		return bh.SetCurrentHeader, func() {}, nil
	}
	epoch, round := header.GetEpoch(), header.GetRound()
	return bh.beginDRWAHeaderEvaluation(func() bool { return bh.drwaTime.enabledAt(epoch, round) }, header, true)
}

func (bh *BlockChainHookImpl) BeginDRWAHeaderEvaluation() (func(data.HeaderHandler) error, func(), error) {
	return bh.beginDRWAHeaderEvaluation(func() bool { return bh.drwaTime.isEnabled() }, nil, false)
}

func (bh *BlockChainHookImpl) beginDRWAHeaderEvaluation(enabled func() bool, candidate data.HeaderHandler, nativeProposal bool) (func(data.HeaderHandler) error, func(), error) {
	if bh == nil {
		return nil, nil, drwa.ErrUnavailableHeaderTime
	}
	if bh.drwaTime == nil {
		return bh.SetCurrentHeader, func() {}, nil
	}
	time := bh.drwaTime
	if time.closed.Load() {
		time.before.Store(nil)
		// Native proposal processing can finish during shutdown just as it
		// did upstream. The raw setter cannot grant typed time; explicit
		// DRWA acquisition still refuses a closed owner.
		if nativeProposal {
			return bh.SetCurrentHeader, func() {}, nil
		}
		return nil, nil, drwa.ErrInactiveHeaderTime
	}
	if !enabled() {
		bh.invalidateEvaluatedHeaderTime()
		if check.IfNil(candidate) {
			time.before.Store(nil)
			return bh.SetCurrentHeader, func() {}, nil
		}
		// A block of a known coordinate is in evaluation and DRWA is not
		// enforced for it. Native installation is the raw setter, as before.
		marker := &evaluatedHeaderBefore{}
		time.before.Store(marker)
		return bh.SetCurrentHeader, func() {
			if marker.ended.CompareAndSwap(false, true) {
				time.before.CompareAndSwap(marker, nil)
			}
		}, nil
	}
	time.before.Store(nil)
	if !time.gate.TryLock() {
		return nil, nil, drwa.ErrInactiveHeaderTime
	}
	transferred := false
	defer func() {
		if !transferred {
			time.gate.Unlock()
		}
	}()
	// A clock lease can outlive end(). Do not reset its clock or wait on a
	// lease held by this caller. This error belongs only to DRWA admission.
	if time.leases.Load() != 0 {
		return nil, nil, drwa.ErrInactiveHeaderTime
	}
	bh.mutCurrentHdr.Lock()
	defer bh.mutCurrentHdr.Unlock()
	time.clock.Reset()
	operation := &evaluatedHeaderOperation{hook: bh, enabled: enabled}
	if !check.IfNil(candidate) {
		operation.candidateIdentity, operation.candidateError = core.CalculateHash(bh.marshalizer, time.hasher, candidate)
	}
	operation.valid.Store(true)
	time.active.Store(operation)
	transferred = true
	return operation.install, operation.end, nil
}

func (operation *evaluatedHeaderOperation) end() {
	if !operation.ended.CompareAndSwap(false, true) {
		return
	}
	operation.valid.Store(false)
	time := operation.hook.drwaTime
	time.active.CompareAndSwap(operation, nil)
	// No blocking clock reset here: exit may be observed from a callback holding
	// a lease. The private clock's old context has an invalid operation binding.
	// A new evaluation resets it only after acquiring the actual header mutex.
	time.gate.Unlock()
}

func (operation *evaluatedHeaderOperation) install(header data.HeaderHandler) error {
	bh, time := operation.hook, operation.hook.drwaTime
	// Always perform native installation, even for an invalidated/ended owner.
	// Typed availability must never become a native installation error.
	if time.active.Load() != operation {
		bh.invalidateEvaluatedHeaderTime()
	}
	bh.mutCurrentHdr.Lock()
	defer bh.mutCurrentHdr.Unlock()
	if time.active.Load() != operation {
		bh.invalidateEvaluatedHeaderTime()
	}
	if err := bh.setCurrentHeaderLocked(header); err != nil {
		operation.valid.Store(false)
		return err
	}
	if time.active.Load() != operation || !operation.valid.Load() || operation.ended.Load() ||
		time.closed.Load() || !operation.enabled() || time.leases.Load() != 0 {
		operation.valid.Store(false)
		return nil
	}
	operation.context, operation.timeError = nil, nil
	time.clock.Reset()
	var context *drwa.HeaderTimeContext
	context, err := time.clock.BeginBound(header,
		func() (func(), error) { return operation.acquire(context) },
		func() error {
			bh.mutCurrentHdr.RLock()
			defer bh.mutCurrentHdr.RUnlock()
			return operation.validateLocked(context)
		})
	if err != nil {
		operation.timeError = err
		return nil
	}
	operation.context = context
	operation.identity, _ = context.HeaderIdentity()
	if operation.candidateError != nil {
		operation.timeError = operation.candidateError
		return nil
	}
	if operation.candidateIdentity != nil && !bytes.Equal(operation.candidateIdentity, operation.identity) {
		operation.valid.Store(false)
		return nil
	}
	operation.milliseconds, operation.timeError = bh.currentTimeStampMsLocked()
	return nil
}

func (operation *evaluatedHeaderOperation) acquire(context *drwa.HeaderTimeContext) (func(), error) {
	bh, time := operation.hook, operation.hook.drwaTime
	time.leases.Add(1)
	release := func() { time.leases.Add(-1) }
	transferred := false
	defer func() {
		if !transferred {
			release()
		}
	}()
	bh.mutCurrentHdr.RLock()
	defer bh.mutCurrentHdr.RUnlock()
	// The capability retains its immutable coordinate, not a native mutex
	// across callbacks. A raw install invalidates it before doing native work;
	// WithHeaderTime's final check makes the existing T04 owner roll back.
	if err := operation.validateLocked(context); err != nil {
		return nil, err
	}
	transferred = true
	return release, nil
}

func (operation *evaluatedHeaderOperation) validateLocked(context *drwa.HeaderTimeContext) error {
	bh, time := operation.hook, operation.hook.drwaTime
	if context == nil || time.closed.Load() || time.active.Load() != operation || !operation.valid.Load() ||
		operation.ended.Load() || operation.context != context {
		return drwa.ErrInactiveHeaderTime
	}
	if !operation.enabled() {
		operation.valid.Store(false)
		return drwa.ErrInactiveHeaderTime
	}
	if operation.timeError != nil {
		return operation.timeError
	}
	if check.IfNil(bh.currentHdr) || check.IfNil(bh.marshalizer) || check.IfNil(time.hasher) {
		return drwa.ErrUnavailableHeaderTime
	}
	milliseconds, err := bh.currentTimeStampMsLocked()
	if err != nil {
		return err
	}
	if !bh.currentHdr.IsHeaderV3() || !bh.enableEpochsHandler.IsFlagEnabledInEpoch(common.SupernovaFlag, bh.currentHdr.GetEpoch()) {
		return drwa.ErrUnavailableHeaderTime
	}
	identity, err := core.CalculateHash(bh.marshalizer, time.hasher, bh.currentHdr)
	if err != nil {
		return err
	}
	if !bytes.Equal(identity, operation.identity) || milliseconds != operation.milliseconds {
		return drwa.ErrInactiveHeaderTime
	}
	return nil
}

// DRWAHeaderTimeBound reports whether this hook owns the typed evaluated-header
// view together with the per-header activation predicate, that is, whether a
// block processor that installs a candidate header in it can issue a context.
// A hook built without a hasher or without that predicate never issues one.
func (bh *BlockChainHookImpl) DRWAHeaderTimeBound() bool {
	return bh != nil && bh.drwaTime != nil && bh.drwaTime.enabledAt != nil
}

// EvaluatedHeaderTimeContext exposes no native installer or clock alias.
// Genesis/query/simulation and plain raw installations have no owning proposal
// operation and therefore return an explicit error rather than authorizing zero.
func (bh *BlockChainHookImpl) EvaluatedHeaderTimeContext() (*drwa.HeaderTimeContext, error) {
	if bh == nil || bh.drwaTime == nil {
		return nil, drwa.ErrUnavailableHeaderTime
	}
	bh.mutCurrentHdr.RLock()
	defer bh.mutCurrentHdr.RUnlock()
	if bh.drwaTime.closed.Load() {
		return nil, drwa.ErrInactiveHeaderTime
	}
	operation := bh.drwaTime.active.Load()
	if operation == nil || !operation.valid.Load() || operation.ended.Load() {
		// The distinct answer exists only while that block's evaluation is
		// live on an open hook: its end, the next begin of either kind and
		// the hook's Close all leave the plain inactive answer. One window
		// is known and kept: the block's own installer is the raw setter, so
		// a raw installation by another owner between that begin and its end
		// does not clear the marker (a denial there instead of a fault, no
		// write either way).
		if marker := bh.drwaTime.before.Load(); marker != nil && !marker.ended.Load() && !bh.drwaTime.closed.Load() {
			return nil, drwa.ErrHeaderTimeBeforeEnforcement
		}
		return nil, drwa.ErrInactiveHeaderTime
	}
	if operation.timeError != nil {
		return nil, operation.timeError
	}
	if err := operation.validateLocked(operation.context); err != nil {
		return nil, err
	}
	return operation.context, nil
}
