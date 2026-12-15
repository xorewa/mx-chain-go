package processing

import "github.com/multiversx/mx-chain-go/process/drwa"

// AttachDRWAPrivateProducerInputs selects the explicit P07/P11 construction
// package before the original finality owner exists, as with the native D01
// attachment. The factory never creates a verifier, policy value or source.
// Missing fields are named by NewNativePrivateProducerLease at the scoped
// binding point; no fallback to the C7 callback follows an attached package.
func (pcf *processComponentsFactory) AttachDRWAPrivateProducerInputs(in *drwa.NativePrivateProducerInputs) error {
	if pcf == nil || pcf.drwaFinalityImport != nil || pcf.drwaPrivateProducerInputs != nil || in == nil {
		return drwa.ErrNativePrivateProducerInputs
	}
	pcf.drwaPrivateProducerInputs = in.Clone()
	return nil
}
