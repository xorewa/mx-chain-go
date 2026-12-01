package processing

// configureDRWASyntheticLifecycle is the sole product assignment of the
// registration and activation switches. The constructor has matched the
// resolved candidate to the admitted startup record before invoking it.
// Values are explicit synthetic inputs; neither a zero value nor an absent
// section installs a dependent entry. No production profile is classified
// synthetic implicitly.
func (pcf *processComponentsFactory) configureDRWASyntheticLifecycle() {
	if !pcf.isDRWADeployment() {
		return
	}
	inputs, classified := pcf.drwaConfigurationCandidate.SyntheticLifecycleInputs()
	if !classified || inputs.MaxCertificateValidityMilliseconds == 0 {
		return
	}

	pcf.drwaRegistrationIngressInputs = &drwaRegistrationIngressInputs{
		maxValidity: inputs.MaxCertificateValidityMilliseconds,
		intentGas:   inputs.IntentGas,
		installGas:  inputs.AuthorityInstallationGas,
		withdrawGas: inputs.AdmissionWithdrawalGas,
		cancelGas:   inputs.IntentCancellationGas,
		enrolGas:    inputs.ProgrammeEnrolmentGas,
		admitGas:    inputs.IssuerAdmissionGas,
	}

	// Phase acknowledgement is independently priced; it does not imply
	// permission to activate. Preserve the D03 nonzero protected reservation,
	// the exact partition, and every activation/replication admission guard.
	activation := &drwaActivationInputs{synthetic: true, acknowledgeGas: inputs.PhaseAcknowledgementGas}
	if inputs.ActivationGas != 0 && inputs.ActionTotalCapacity != 0 &&
		inputs.ActionOrdinaryCapacity != 0 && inputs.ActionProtectedCapacity != 0 &&
		inputs.ActionOrdinaryCapacity <= inputs.ActionTotalCapacity &&
		inputs.ActionProtectedCapacity == inputs.ActionTotalCapacity-inputs.ActionOrdinaryCapacity {
		activation.gas = inputs.ActivationGas
		activation.total = inputs.ActionTotalCapacity
		activation.ordinary = inputs.ActionOrdinaryCapacity
		activation.protected = inputs.ActionProtectedCapacity
	}
	pcf.drwaActivationInputs = activation
}
