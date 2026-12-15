package processing

import "github.com/multiversx/mx-chain-go/process/drwa"

// AttachDRWAConvergenceRootWriter installs the independently selected native
// root writer before the metachain finality/convergence host is constructed.
// The owner binding checks that it reads this node's native account store and
// the canonical authenticated selected-root source. There is no default.
func (pcf *processComponentsFactory) AttachDRWAConvergenceRootWriter(writer *drwa.RootNativeWriter) error {
	if pcf == nil || pcf.drwaFinalityImport != nil || pcf.drwaConvergenceRootWriter != nil || writer == nil ||
		pcf.drwaConfigurationCandidate == nil || pcf.drwaInitialProgrammeStartup == nil {
		return drwa.ErrNativeConvergenceFamilyUnavailable
	}
	pcf.drwaConvergenceRootWriter = writer
	return nil
}

// AttachDRWAConvergenceRetirementReader selects the retained terminal-plan
// and shard-evidence reader before the same host is constructed. Its native
// owner binding checks the node's account store. An absent reader keeps every
// terminal convergence phase closed.
func (pcf *processComponentsFactory) AttachDRWAConvergenceRetirementReader(reader *drwa.NativeTerminalRetirementReader) error {
	if pcf == nil || pcf.drwaFinalityImport != nil || pcf.drwaConvergenceRetirementReader != nil || reader == nil ||
		pcf.drwaConfigurationCandidate == nil || pcf.drwaInitialProgrammeStartup == nil {
		return drwa.ErrNativeConvergenceFamilyUnavailable
	}
	pcf.drwaConvergenceRetirementReader = reader
	return nil
}
