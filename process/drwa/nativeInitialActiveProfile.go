package drwa

import (
	"bytes"
	"errors"
	"reflect"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// op02ColdProfileReader keeps the qualification-only handoff on the existing
// INITIAL owner. It introduces no second clock or time-source constructor.
type op02ColdProfileReader = func(*HeaderTimeContext) ([32]byte, error)

// Entry 276 applies only to the independently qualified INITIAL candidate.
// A newly defined convergence family invalidates this restricted route,
// even if no transition has yet been written. This is not a proof of the
// executable's global mechanism absence: that remains exact-candidate review.
func initialProfileMechanismsAbsent() bool {
	if len(convergenceFamilies) != 8 {
		return false
	}
	for _, family := range []string{
		ConvergenceFamilyBootstrap, ConvergenceFamilySetup, ConvergenceFamilyCEB,
		ConvergenceFamilyContinuation, ConvergenceFamilyRecoveryCEB,
		ConvergenceFamilyRebindFence, ConvergenceFamilyRoot, ConvergenceFamilyRetirement,
	} {
		if convergenceFamilies[family] == nil {
			return false
		}
	}
	return true
}

// NativeInitialActiveProfileReader is bound to the existing native history
// owner, not a transaction, supplied root or configured profile pin. It
// cannot substitute for the full original INITIAL history predicate.
func (f *FinalityImport) NativeInitialActiveProfileReader(source FinalityEvidenceSource) func(*HeaderTimeContext) ([32]byte, error) {
	if f == nil || !f.initialProfileConstructionAllowed() || check.IfNil(source) || reflect.TypeOf(source) != reflect.TypeOf(f.args.Source) ||
		!reflect.TypeOf(source).Comparable() || source != f.args.Source {
		return nil
	}
	return f.readNativeInitialActiveProfile
}

func (f *FinalityImport) initialProfileConstructionAllowed() bool {
	if f == nil || f.args.MetaControlInitial == nil || !initialProfileMechanismsAbsent() {
		return false
	}
	// A provisioned network GAS class would also invalidate the qualified
	// no-release-mechanism premise. Do not treat the list as a transition.
	for _, class := range f.args.MetaControlInitial.Minimum.ActionClasses {
		if class.Name == networkPlaneClass || class.Name == networkReleaseClass {
			return false
		}
	}
	return true
}

func (f *FinalityImport) readNativeInitialActiveProfile(header *HeaderTimeContext) ([32]byte, error) {
	actual, err := f.readNativeInitialMinimum(header)
	return actual.profileDigest, err
}

// The active profile consumer and the repair evidence source share the exact
// same authenticated INITIAL read. The release digest is returned from the
// native minimum record, never inferred from the proposed target.
func (f *FinalityImport) readNativeInitialMinimum(header *HeaderTimeContext) (minimumGenesis, error) {
	var none minimumGenesis
	if !f.initialProfileConstructionAllowed() {
		return none, ErrFinalityImport
	}
	binding, err := f.nativeInitialCandidate(header)
	if err != nil {
		return none, keepNodeLocalFault(err, ErrFinalityImport)
	}
	if err = f.verifyNativeInitialPlane(header, binding); err != nil {
		if errors.Is(err, vm.ErrDRWAExecution) {
			return none, err
		}
		// Preserve the owning source's explicit shard-history hold. A
		// structurally complete detached read is not the canonical source.
		if errors.Is(err, ErrInitialShardCanonicalHistoryUnavailable) {
			return none, ErrInitialShardCanonicalHistoryUnavailable
		}
		return none, keepNodeLocalFault(err, ErrFinalityImport)
	}
	bound, err := f.bindInitialDeployment(binding)
	if err != nil {
		return none, keepNodeLocalFault(err, ErrFinalityImport)
	}
	reader := f.holderPrior
	if bound.Shard == core.MetachainShardId {
		reader = f.metaControlPrior
	}
	if reader == nil {
		return none, ErrFinalityImport
	}
	var actual minimumGenesis
	err = reader.withNativeSystemTrie(bound.GenesisRoot, true, func(tracker state.DataTrieTracker) error {
		var readErr error
		actual, readErr = readMinimumGenesisItems(tracker.RetrieveValue)
		if readErr != nil {
			return keepNodeLocalFault(vm.DRWAStoreFault(readErr), ErrFinalityImport)
		}
		if actual != initialProgrammeMinimum(f.args.MetaControlInitial.Minimum) {
			return ErrFinalityImport
		}
		return reader.requireNativeInitialNonmembership(tracker)
	})
	if err != nil {
		// A pruned or unreadable genesis trie node is this node's storage.
		return none, keepNodeLocalFault(vm.DRWAStoreFault(err), ErrFinalityImport)
	}
	if !f.initialProfileConstructionAllowed() {
		return none, ErrFinalityImport
	}
	// The read must still be for the same original evaluated locus. Never
	// return an authenticated but stale genesis observation across a reorg.
	// These repeat observations that passed above in this invocation; a
	// change is this node's own state changing under the read: node-local.
	after, err := f.nativeInitialCandidate(header)
	if err != nil || !after.equal(binding) {
		return none, vm.DRWAContextChanged(ErrFinalityImport)
	}
	afterBound, err := f.bindInitialDeployment(after)
	if err != nil || !afterBound.equal(bound) ||
		!bytes.Equal(f.args.MetaControlInitial.DomainSource(), bound.Domain) {
		return none, vm.DRWAContextChanged(ErrFinalityImport)
	}
	return actual, nil
}
