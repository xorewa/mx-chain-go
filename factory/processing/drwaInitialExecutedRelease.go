package processing

import (
	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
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
	if e == nil || e.history == nil || e.executedRelease == nil || !e.executedRelease() {
		return drwa.ErrFinalityImport
	}
	if err := e.verifySelectedNativeHistoryFullDepth(binding); err != nil {
		return err
	}
	if !e.executedRelease() {
		return drwa.ErrFinalityImport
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
	if e == nil || e.history == nil || e.retention == nil {
		return drwa.ErrFinalityImport
	}
	// Shard composition belongs to FinalityImport, which joins the selected
	// metachain predecessor, detached history and this source's independent
	// release continuity. This metachain-only method cannot be called alone.
	if e.history.shard != core.MetachainShardId || binding.Shard != core.MetachainShardId {
		return drwa.ErrInitialShardCanonicalHistoryUnavailable
	}
	if e.initialMetaHistoryData == nil {
		return drwa.ErrFinalityImport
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
