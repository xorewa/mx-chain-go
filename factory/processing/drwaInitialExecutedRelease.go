package processing

import (
	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
)

// verifyOriginalExecutedRelease binds the same process that authenticated and
// consumed original native generation to the factory's actual accepted
// genesis and protected native stores. A recovered configuration alone cannot
// assert this fact about its earlier executable history.
func (pcf *processComponentsFactory) verifyOriginalExecutedRelease() bool {
	if pcf == nil || pcf.drwaInitialProgrammeStartup == nil ||
		pcf.drwaInitialProgrammeStartup.Persisted || !pcf.drwaOriginalGenesisStarted.Load() ||
		pcf.drwaOriginalExecutedRelease == nil ||
		!pcf.drwaInitialProgrammeStartup.ReleaseBinary.Present() ||
		!pcf.drwaOriginalExecutedRelease(pcf.drwaInitialProgrammeStartup) ||
		pcf.drwaInitialHistoryIdentity() == nil || check.IfNil(pcf.state) {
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
// same-process executed release and accepted selected ancestry observation.
// It does not substitute for complete committed state, own-shard
// applicability or independent recovery continuity.
func (e *drwaFinalityEvidence) VerifyNativeInitialExecutedRelease(binding drwa.NativeInitialPlaneBinding) error {
	if e == nil || e.history == nil || e.executedRelease == nil || !e.executedRelease() {
		return drwa.ErrFinalityImport
	}
	if err := e.verifySelectedNativeHistory(binding, nil); err != nil {
		return err
	}
	if !e.executedRelease() {
		return drwa.ErrFinalityImport
	}
	return nil
}

// VerifyNativeInitialPlaneHistory composes the original fresh metachain
// executable/selection owner with its own authoritative committed-state
// reader and exclusive classified execution/proposal reservation. It does
// not establish earlier executable continuity after recovery, nor can a
// local shard's executable and root prove authoritative metachain history.
func (e *drwaFinalityEvidence) VerifyNativeInitialPlaneHistory(binding drwa.NativeInitialPlaneBinding) error {
	if e == nil || e.history == nil || e.retention == nil {
		return drwa.ErrFinalityImport
	}
	// SP2-22 has not provided the authoritative canonical meta context for
	// this shard evaluation. The detached INITIAL history DATA verifier
	// cannot replace it or the original executable continuity owner.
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
