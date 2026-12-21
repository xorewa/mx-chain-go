package drwa

import (
	"bytes"
	"encoding/hex"

	"github.com/multiversx/mx-chain-core-go/core/check"
)

// syntheticHolderNativePolicy owns the O255 selection read for the existing
// F07 classes. Its current source is the original local CEB dependency
// store, not the documentary qualification input list. Positive execution,
// actual appointment and confidential case evidence remain separately held.
type syntheticHolderNativePolicy struct {
	admission  *HolderDecisionAdmission
	enrollment *NativeD01EnrollmentProducer
}

var _ holderNativePolicyFacts = (*syntheticHolderNativePolicy)(nil)
var _ holderNativeWriterAuthorityPolicy = (*syntheticHolderNativePolicy)(nil)
var _ holderNativeCurrentEnrollmentPolicy = (*syntheticHolderNativePolicy)(nil)
var _ holderCurrentC01ScopePolicy = (*syntheticHolderNativePolicy)(nil)

// NativeD01EnrollmentProducer is the concrete D01 component supplied by
// the original native enrollment owner. Its construction and retention
// remain in the D01 owner; callers cannot substitute an evidence callback
// for the producer in the holder policy.
type NativeD01EnrollmentProducer = d01EnrollmentProducer

// BindSelectedSyntheticNativeRecordOwners is called only by the classified
// synthetic factory before publishing the existing native finality classes.
// An optional D01 producer must be the concrete native component on the
// original admission gate. No resource, evidence, activation or execution
// permission follows from constructing the policy without that producer.
func (w *HolderNativeWriter) BindSelectedSyntheticNativeRecordOwners(inventory NativeHolderHistorySource, enrollment ...*NativeD01EnrollmentProducer) error {
	if w == nil || w.admission == nil || len(enrollment) > 1 {
		return ErrHolderDecisionAdmission
	}
	p := &syntheticHolderNativePolicy{admission: w.admission}
	if len(enrollment) == 1 {
		if enrollment[0] == nil || enrollment[0].gate != w.admission.args.Dependencies {
			return ErrHolderDecisionAdmission
		}
		p.enrollment = enrollment[0]
	}
	return w.BindNativeRecordOwners(inventory, nil, p)
}

func (p *syntheticHolderNativePolicy) IsInterfaceNil() bool { return p == nil }

// O205/F205 manifest-profile reference and M199 initial public roster
// identities are exact approved conditional material, not new selections.
// A match does not prove appointment or key possession.
const (
	syntheticC01ManifestID   = "programme2-synthetic-manifest"
	syntheticC01ManifestHash = "80a23be235395d5f67adc0acb242e915d90b021b0c06079f38a9773be5c36cae"
	syntheticC01Programme    = "synthetic-sp2-03-programme-2"
	syntheticC01Owner        = "12eff44d4da30629b00b85d8cc5f3617412ba3cdfd520402dd25d8ed4e400575"
	syntheticC01CDAID        = "dc84a4c056783b3e6c55250ac35425d303af351527f0023a494b7906d293de6f"
	syntheticC01CDAHash      = "c7f44b2fb324230b6bcc12417d8eef0e71f497f4f90c6b9e2ebe574027052eef"
	syntheticC01FCAID        = "e4c1961c1a2c2bb91aede182dac7d1b26400ba33efdda07a77f84b088537c1be"
	syntheticC01FCAHash      = "1a252bc0ef8d6aa2d99e8c39bd8288064453a4893fb465a63d5d738b1a9ae131"
)

// selectedC01ScopeData matches the selected first FT material only. It
// is intentionally not the enrollment or current applied plane predicate.
func selectedC01ScopeData(scope holderCurrentEnrollmentBinding) bool {
	ref := scope.manifestProfile.reference
	return scope.control.CEBEpoch == 1 &&
		string(scope.programme) == syntheticC01Programme && hex.EncodeToString(scope.owner) == syntheticC01Owner &&
		string(ref.Kind) == cebManifestKind && string(ref.ID) == syntheticC01ManifestID &&
		bytes.Equal(ref.Version, []byte{1}) && hex.EncodeToString(ref.Hash) == syntheticC01ManifestHash &&
		scope.cda.version == 0 && string(scope.cda.purpose) == scopedCDA &&
		hex.EncodeToString(scope.cda.setID) == syntheticC01CDAID && hex.EncodeToString(scope.cda.hash) == syntheticC01CDAHash &&
		scope.fca.version == 0 && string(scope.fca.purpose) == scopedFCA &&
		hex.EncodeToString(scope.fca.setID) == syntheticC01FCAID && hex.EncodeToString(scope.fca.hash) == syntheticC01FCAHash
}

// readSelectedC01Scope reads the retained actual local CEB, its complete
// dependencies and the exact selected profile. The original caller still
// owns authentication of this read against its evaluated execution parent.
func (p *syntheticHolderNativePolicy) readSelectedC01Scope(control HolderAppliedPlaneBinding) (holderCurrentEnrollmentBinding, *c01PolicyData, error) {
	var none holderCurrentEnrollmentBinding
	if p == nil || p.admission == nil {
		return none, nil, ErrHolderDecisionAdmission
	}
	a := p.admission
	current, dependency, err := a.args.Dependencies.verifiedCurrentEpoch(control.Token, control.CEBEpoch)
	if err != nil || !bytes.Equal(current.hash, control.CEBHash) || !bytes.Equal(dependency, control.DependencyHash) {
		return none, nil, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	body, err := decodeCEB(a.codec, current.body)
	if err != nil {
		return none, nil, err
	}
	scope, err := a.currentEnrollmentBinding(control, current, body)
	if err != nil {
		return none, nil, err
	}
	scope.manifestProfile, err = readCurrentManifestProfileData(current, body)
	if err != nil || !selectedC01ScopeData(scope) {
		return none, nil, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	data, err := a.boundC01PolicyData(control, current)
	if err != nil {
		return none, nil, err
	}
	return scope, data, nil
}

// VerifyCurrentC01HolderProfile implements the selected-profile participant
// of F07. Only the original caller's separately verified enrollment and
// applied plane may make use of the matching data. The caller supplies an
// already-read binding; independently reread the actual source.
func (p *syntheticHolderNativePolicy) VerifyCurrentC01HolderProfile(_ *HeaderTimeContext, binding holderCurrentEnrollmentBinding) error {
	scope, _, err := p.readSelectedC01Scope(binding.control)
	if err != nil {
		return err
	}
	if !selectedC01ScopeData(binding) || !bytes.Equal(scope.scope, binding.scope) ||
		!bytes.Equal(scope.manifestProfile.material, binding.manifestProfile.material) ||
		!bytes.Equal(scope.policy.factorProfile, binding.policy.factorProfile) ||
		!bytes.Equal(scope.policy.eligibilityPolicy, binding.policy.eligibilityPolicy) ||
		!bytes.Equal(scope.policy.financialCrimePolicy, binding.policy.financialCrimePolicy) ||
		!bytes.Equal(scope.policy.travelRule, binding.policy.travelRule) {
		return ErrHolderDecisionAdmission
	}
	return nil
}

// VerifyCurrentHolderEnrollment joins the selected C01 scope to the actual
// D01 retained enrollment and currentization owner on the original local
// gate. Neither the scope read nor enrollment data alone establishes current
// authority: D01 independently reauthenticates the evaluated native parent.
func (p *syntheticHolderNativePolicy) VerifyCurrentHolderEnrollment(header *HeaderTimeContext, binding holderCurrentEnrollmentBinding) error {
	scope, _, err := p.readSelectedC01Scope(binding.control)
	if err != nil {
		return err
	}
	if p.enrollment == nil || !bytes.Equal(scope.scope, binding.scope) {
		return ErrHolderDecisionAdmission
	}
	return p.admission.args.Dependencies.verifyD01HolderEnrollment(p.enrollment, header, binding)
}

// SourceMustRemainEligible is the C01 data interpretation of the actual
// selected current CEB. The original F07 final reader independently verifies
// the native applied plane, enrolled scope and canonical decision BEFORE
// calling this participant; this read never supplies those proofs.
func (p *syntheticHolderNativePolicy) SourceMustRemainEligible(header *HeaderTimeContext, token []byte, epoch uint64, hash []byte) (bool, error) {
	if p == nil || p.admission == nil || header == nil {
		return true, ErrHolderDecisionAdmission
	}
	a := p.admission
	in := a.inputs()
	if check.IfNil(in.source) {
		return true, ErrHolderDecisionAdmission
	}
	now, err := in.source.EvaluatedHeaderTimeContext()
	if err != nil || now != header {
		return true, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	domain, err := in.nativeCurrent.verifiedNetworkDomain(a.codec.hasher.Size())
	if err != nil {
		return true, err
	}
	cebHash, dependency, err := a.args.Dependencies.VerifyCurrentEpoch(token, epoch)
	if err != nil || !bytes.Equal(cebHash, hash) {
		return true, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	_, data, err := p.readSelectedC01Scope(HolderAppliedPlaneBinding{
		Token: token, CEBEpoch: epoch, CEBHash: cebHash, DependencyHash: dependency, NetworkDomain: domain,
	})
	if err != nil {
		return true, err
	}
	return data.sourceMustRemainEligible, nil
}

func (p *syntheticHolderNativePolicy) WriterAuthorityPolicy(_ *HeaderTimeContext, _ HolderDecisionView, binding HolderAppliedPlaneBinding,
	_ []byte, _, _ *authorityBody) (holderWriterAuthorityPolicy, error) {
	// P2 resource admission and independently authenticated writer authority
	// are outside the reviewed entry-275 C4 component. Preserve the refusal.
	return holderWriterAuthorityPolicy{}, ErrHolderDecisionAdmission
}

func (p *syntheticHolderNativePolicy) VerifyHolderDecisionEvidence(_ *HeaderTimeContext, _ HolderDecisionView, _ holderDecisionRecord) error {
	return ErrHolderDecisionAdmission
}
