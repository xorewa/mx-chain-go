package processing

import (
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/state"
)

// installDRWANetworkPlaneHead is called at both native block processor
// constructors before publishing either original finality owner. The
// classified execution and proposal stores must both enforce the reserved
// head. This does not install a runtime transition or attest past history.
func (pcf *processComponentsFactory) installDRWANetworkPlaneHead() error {
	if pcf.drwaConfigurationCandidate == nil || pcf.drwaInitialProgrammeStartup == nil {
		return nil
	}
	if _, classified := pcf.drwaConfigurationCandidate.SyntheticLifecycleInputs(); !classified {
		return nil
	}
	if check.IfNil(pcf.state) {
		return state.ErrDRWANetworkPlaneHead
	}
	execution, ok := pcf.state.AccountsAdapter().(*state.AccountsDB)
	if !ok || execution == nil {
		return state.ErrDRWANetworkPlaneHead
	}
	proposal, ok := pcf.state.AccountsAdapterProposal().(*state.AccountsDB)
	if !ok || proposal == nil {
		return state.ErrDRWANetworkPlaneHead
	}
	if err := execution.EnforceDRWANetworkPlaneHead(); err != nil {
		return err
	}
	return proposal.EnforceDRWANetworkPlaneHead()
}
