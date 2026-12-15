package processing

import "github.com/multiversx/mx-chain-go/process/drwa"

// The R4 native-asset escrow route is withdrawn. No factory can attach it.
func (pcf *processComponentsFactory) AttachDRWARootStartFunding(*drwa.RootStartFundingOwner) error {
	return drwa.ErrCarrierFunding
}

func (pcf *processComponentsFactory) AttachDRWARootGasPhase(owner *drwa.RootGasPhaseOwner) error {
	if pcf == nil || owner == nil || pcf.drwaRootGasPhase != nil || pcf.drwaMetaClassification != nil {
		return drwa.ErrCarrierFunding
	}
	pcf.drwaRootGasPhase = owner
	return nil
}

func (pcf *processComponentsFactory) installDRWARootGasPhase(classification *drwa.MetaClassification) error {
	if pcf == nil || pcf.drwaRootGasPhase == nil {
		return nil
	}
	if !pcf.isDRWADeployment() || classification == nil {
		return drwa.ErrCarrierFunding
	}
	return drwa.InstallRootGasPhaseOwner(classification, pcf.drwaRootGasPhase)
}

func (pcf *processComponentsFactory) AttachDRWARootPhaseAck(outcome *drwa.RootGasPhaseAckOutcome) error {
	if pcf == nil || outcome == nil || pcf.drwaRootPhaseAck != nil || pcf.drwaMetaClassification != nil ||
		pcf.drwaRootGasPhase == nil || outcome.GasOwner() != pcf.drwaRootGasPhase {
		return drwa.ErrRootEffectivity
	}
	pcf.drwaRootPhaseAck = outcome
	return nil
}

func (pcf *processComponentsFactory) installDRWARootPhaseAck(classification *drwa.MetaClassification) error {
	if pcf == nil || pcf.drwaRootPhaseAck == nil {
		return nil
	}
	if !pcf.isDRWADeployment() || classification == nil {
		return drwa.ErrRootEffectivity
	}
	return drwa.InstallRootGasPhaseAckOutcome(classification, pcf.drwaRootPhaseAck)
}
