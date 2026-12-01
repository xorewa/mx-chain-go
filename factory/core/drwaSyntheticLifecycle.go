package core

// DRWASyntheticLifecycleInputs is an optional section of the independently
// pinned DRWA overlay. It is limited to initial synthetic qualification:
// production certificate limits, prices, admission policies and submitter
// rules require separate approval. No numeric default or authority derives
// from this file format. Zero denotes an unset input.
type DRWASyntheticLifecycleInputs struct {
	ClassifiedSyntheticQualification   bool
	MaxCertificateValidityMilliseconds uint64

	IntentGas, AuthorityInstallationGas           uint64
	AdmissionWithdrawalGas, IntentCancellationGas uint64
	ProgrammeEnrolmentGas, IssuerAdmissionGas     uint64

	ActivationGas, PhaseAcknowledgementGas                               uint64
	ActionTotalCapacity, ActionOrdinaryCapacity, ActionProtectedCapacity uint64
}

// SyntheticLifecycleInputs returns value-only startup inputs, and only from
// the pinned overlay reader. An unpinned candidate cannot classify itself
// as a synthetic deployment or supply lifecycle inputs.
func (c *DRWAConfigurationCandidate) SyntheticLifecycleInputs() (DRWASyntheticLifecycleInputs, bool) {
	if c == nil || c.overlayPin == ([32]byte{}) || !c.syntheticLifecycle.ClassifiedSyntheticQualification {
		return DRWASyntheticLifecycleInputs{}, false
	}
	return c.syntheticLifecycle, true
}
