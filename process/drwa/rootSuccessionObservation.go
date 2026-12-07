package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core/check"
)

// RootSuccessionSubject is the fixed transition identity used to resolve
// ceremony evidence. It is an internal observation, not a certificate body.
type RootSuccessionSubject struct {
	TransitionID []byte
	Lineage      RootLineage
	Mode         RootSuccessionMode
	Old, Target  RootAuthorityVersion
}

// RootSuccessionEvidenceReader resolves independently verified ceremony facts
// for the exact subject in the owning evaluated state. Each operation must
// reject missing, nonfinal or inapplicable evidence. It selects no roster,
// threshold or duration. Constitutional evidence includes the competent
// adopter, release and activation, and the explicitly selected NG-consent
// rule; a current NG signature alone is not such evidence.
type RootSuccessionEvidenceReader interface {
	ReadCurrentRootApproval(RootSuccessionSubject, RootLineage) error
	ReadRootSchedule(RootSuccessionSubject, RootTimelockClass) error
	ReadSuccessorControlProof(RootSuccessionSubject) error
	ReadPublicProposalCommitment(RootSuccessionSubject) error
	ReadConstitutionalRelease(RootSuccessionSubject) error
	IsInterfaceNil() bool
}

// ObserveRootSuccessionCeremony reads each of the independently required
// facts in the ceremony inventory. The supplier must bind all reads to one
// evaluated state and verify the actual native proofs. This read-only
// composition is not GAS admission, a fence writer or authority installation.
func ObserveRootSuccessionCeremony(reader RootSuccessionEvidenceReader, subject RootSuccessionSubject) error {
	if check.IfNil(reader) || len(subject.TransitionID) == 0 || !subject.Old.valid() || !subject.Target.valid() ||
		subject.Old.Version == subject.Target.Version || bytes.Equal(subject.Old.Hash, subject.Target.Hash) {
		return ErrRootEffectivity
	}
	requirements, err := DescribeRootSuccession(subject.Lineage, subject.Mode)
	if err != nil {
		return err
	}
	for _, lineage := range requirements.CurrentAuthorities {
		if err = reader.ReadCurrentRootApproval(subject, lineage); err != nil {
			return err
		}
	}
	if requirements.ConstitutionalReleaseEvidence {
		if err = reader.ReadConstitutionalRelease(subject); err != nil {
			return err
		}
	}
	if err = reader.ReadRootSchedule(subject, requirements.Schedule); err != nil {
		return err
	}
	if requirements.SuccessorControlProof {
		if err = reader.ReadSuccessorControlProof(subject); err != nil {
			return err
		}
	}
	if requirements.PublicProposalCommitment {
		if err = reader.ReadPublicProposalCommitment(subject); err != nil {
			return err
		}
	}
	return nil
}
