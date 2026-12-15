package core

// DRWASyntheticLifecycleInputs is an optional section of the independently
// pinned DRWA overlay. It is limited to initial synthetic qualification:
// production certificate limits, prices, admission policies and submitter
// rules require separate approval. No numeric default or authority derives
// from this file format. Zero denotes an unset input.
type DRWASyntheticLifecycleInputs struct {
	ClassifiedSyntheticQualification bool
	// RequireC7Inception selects the F09 item 18 prerequisite in this pinned profile.
	RequireC7Inception                 bool
	MaxCertificateValidityMilliseconds uint64
	// Q7 / 49-Q4: explicit positive amount width for this synthetic profile.
	// Zero is unset; it is never the zero-initialization record width. A
	// positive route must independently qualify the bound for its family.
	PositiveAmountBytes uint64
	// Q50.2: fixed public same-shard plain FT gate charge, only after a
	// measured and reviewed current profile binds it. Zero remains unset.
	DirectHolderTransferGas uint64
	// BA-021: the sealed localnet profile selects one R04 lineage and carries
	// all three independently admitted synthetic history-key bytes as hex.
	// Zero and empty strings leave native root history unselected.
	RootHistorySelectedLineage uint8
	RootHistoryKeyAdminHex     string
	RootHistoryKeyRecoveryHex  string
	RootHistoryKeyNetworkHex   string

	// Q4 A1 sizing measurements; not a live allocation/admission switch.
	RetentionCanonicalPositions, RetentionCanonicalRecords uint64
	RetentionMeasuredBytes                                 uint64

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
