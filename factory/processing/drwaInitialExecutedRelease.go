package processing

import (
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// verifyOriginalExecutedRelease binds the original native generation to the
// factory's accepted identity and protected native stores. A fresh generation
// additionally needs the same-process executable observer. On restart the
// sealed predecessor configuration and identity record are the authenticated
// continuity owner; requiring the already exited process to still be running
// would make every supported restart impossible.
func (pcf *processComponentsFactory) verifyOriginalExecutedRelease() bool {
	if pcf == nil || pcf.drwaInitialProgrammeStartup == nil ||
		!pcf.drwaInitialProgrammeStartup.ReleaseBinary.Present() ||
		pcf.drwaInitialHistoryIdentity() == nil || check.IfNil(pcf.state) {
		return false
	}
	startup := pcf.drwaInitialProgrammeStartup
	if !startup.Persisted && (!pcf.drwaOriginalGenesisStarted.Load() ||
		pcf.drwaOriginalExecutedRelease == nil || !pcf.drwaOriginalExecutedRelease(startup)) {
		return false
	}
	execution, ok := pcf.state.AccountsAdapter().(*state.AccountsDB)
	if !ok || execution == nil || execution.VerifyDRWANetworkPlaneHeadProtection() != nil {
		return false
	}
	proposal, ok := pcf.state.AccountsAdapterProposal().(*state.AccountsDB)
	return ok && proposal != nil && proposal.VerifyDRWANetworkPlaneHeadProtection() == nil
}

// VerifyNativeInitialExecutedRelease is the original native source's
// authenticated release-continuity and accepted selected-ancestry observation.
// Fresh generation uses the live executable owner; restart uses its sealed
// predecessor/identity continuity. It does not substitute for complete
// committed state or own-shard applicability.
func (e *drwaFinalityEvidence) VerifyNativeInitialExecutedRelease(binding drwa.NativeInitialPlaneBinding) error {
	if e == nil || e.history == nil {
		return e.nativeHistoryUnbound("INITIAL executed release")
	}
	if e.executedRelease == nil {
		// The only production construction always installs the owner
		// (newDRWAFinalityImport, drwaFinalityImport.go executedRelease:
		// pcf.verifyOriginalExecutedRelease; the OP02 qualification build
		// installs its own check): its absence is wiring, S4, node-local.
		return errors.Join(vm.DRWAConfigFault("INITIAL executed-release owner not installed"), drwa.ErrFinalityImport)
	}
	// verifyOriginalExecutedRelease observes this node's own process and
	// stores: the startup record and identity, the live executable observer
	// or the sealed restart continuity, and the protection of its execution
	// and proposal stores. Its absence is node-local.
	if !e.executedRelease() {
		return vm.DRWAConfigFault("executed release observer", drwa.ErrFinalityImport)
	}
	if err := e.verifySelectedNativeHistoryFullDepth(binding); err != nil {
		return err
	}
	if !e.executedRelease() {
		return vm.DRWAContextChanged(vm.DRWAConfigFault("executed release observer", drwa.ErrFinalityImport))
	}
	return nil
}

var _ drwa.NativeInitialExecutedReleaseSource = (*drwaFinalityEvidence)(nil)

// VerifyNativeInitialPlaneHistory composes the original metachain release and
// selection owner with its authoritative committed-state reader and exclusive
// classified execution/proposal reservation, including authenticated restart.
// A local shard's executable and root cannot prove authoritative metachain
// history; the FinalityImport joins that case to its independent C1 source.
func (e *drwaFinalityEvidence) VerifyNativeInitialPlaneHistory(binding drwa.NativeInitialPlaneBinding) error {
	if e == nil || e.history == nil {
		return e.nativeHistoryUnbound("INITIAL metachain plane history")
	}
	if e.retention == nil {
		// The history is installed only with the retention owner
		// (newDRWAFinalityImport opens retention first): wiring, S4.
		return vm.DRWAConfigFault("INITIAL metachain plane retention owner", drwa.ErrFinalityImport)
	}
	// Shard composition belongs to FinalityImport, which joins the selected
	// metachain predecessor, detached history and this source's independent
	// release continuity. This metachain-only method cannot be called alone.
	if e.history.shard != core.MetachainShardId || binding.Shard != core.MetachainShardId {
		return drwa.ErrInitialShardCanonicalHistoryUnavailable
	}
	if e.initialMetaHistoryData == nil {
		// Construction installs the data verifier whenever the history
		// owner exists (newDRWAFinalityImport): its absence is this node's
		// construction, never committed chain state (S4, node-local).
		return errors.Join(vm.DRWAConfigFault("INITIAL metachain history data verifier not installed"), drwa.ErrFinalityImport)
	}
	if err := e.VerifyNativeInitialExecutedRelease(binding); err != nil {
		return err
	}
	if err := e.initialMetaHistoryData(binding); err != nil {
		return err
	}
	return e.VerifyNativeInitialExecutedRelease(binding)
}

var _ drwa.NativeInitialPlaneHistorySource = (*drwaFinalityEvidence)(nil)
