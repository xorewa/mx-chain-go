package drwa

// RootSuccessionMode identifies the root-specific ceremony requested of the
// authority owner. It is not a certificate purpose or a protocol discriminator.
type RootSuccessionMode uint8

const (
	RootNormalRotation RootSuccessionMode = iota + 1
	RootRecoveryRotation
	RootConstitutionalSuccession
)

// RootTimelockClass identifies the root-specific GAS schedule in Part A.
// It chooses no duration, threshold, roster, wire value or recovery permission.
type RootTimelockClass uint8

const (
	RootRotationTimelock RootTimelockClass = iota + 1
	RootColdRotationTimelock
	RootRecoveryTimelock
	RootReleaseActivation
)

// RootSuccessionRequirements is descriptive, not an authorization. Each
// listed root must be verified at its actual independent current threshold;
// successor proof grants no current authority. The other GAS, finality, plane,
// domain, replay, funding and effectivity requirements remain mandatory.
type RootSuccessionRequirements struct {
	CurrentAuthorities            []RootLineage
	Schedule                      RootTimelockClass
	SuccessorControlProof         bool
	PublicProposalCommitment      bool
	ConstitutionalReleaseEvidence bool
}

// DescribeRootSuccession returns the root-specific ceremony from Part A
// 1764-1783, 1888-1909 and ledger L38 option B. It does not verify any proof
// or perform any write. The actual ceremonies require the separately adopted
// technical inputs in SP2-56; no default consent or NG self-appointment exists.
func DescribeRootSuccession(lineage RootLineage, mode RootSuccessionMode) (RootSuccessionRequirements, error) {
	switch {
	case lineage == RootDrwaAuthAdmin && mode == RootNormalRotation:
		return RootSuccessionRequirements{
			CurrentAuthorities: []RootLineage{RootDrwaAuthAdmin, RootNetworkGovernance},
			Schedule:           RootRotationTimelock, SuccessorControlProof: true,
		}, nil
	case lineage == RootDrwaAuthAdmin && mode == RootRecoveryRotation:
		return RootSuccessionRequirements{
			CurrentAuthorities: []RootLineage{RootRecoveryAuthority, RootNetworkGovernance},
			Schedule:           RootRecoveryTimelock, SuccessorControlProof: true, PublicProposalCommitment: true,
		}, nil
	case lineage == RootRecoveryAuthority && mode == RootNormalRotation:
		return RootSuccessionRequirements{
			CurrentAuthorities: []RootLineage{RootRecoveryAuthority, RootNetworkGovernance},
			Schedule:           RootColdRotationTimelock, SuccessorControlProof: true,
		}, nil
	case lineage == RootNetworkGovernance && mode == RootConstitutionalSuccession:
		// The release's current-NG consent rule and competent constitutional
		// adopter remain explicit owner inputs, not an empty approval set.
		return RootSuccessionRequirements{
			Schedule: RootReleaseActivation, SuccessorControlProof: true, ConstitutionalReleaseEvidence: true,
		}, nil
	default:
		// No hidden Recovery Authority recovery key, and no NG self-ceremony.
		return RootSuccessionRequirements{}, ErrRootEffectivity
	}
}
