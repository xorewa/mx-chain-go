package drwa

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/vm"
)

// holderCurrentC01ScopePolicy is the selected-profile capability of the
// SAME installed competent current holder policy. The general classified
// synthetic startup flag and matching policy bytes do not select C01.
// No new appointment, scope registration, or state owner is created here.
type holderCurrentC01ScopePolicy interface {
	VerifyCurrentC01HolderProfile(*HeaderTimeContext, holderCurrentEnrollmentBinding) error
}

// boundC01PolicyData resolves only the detached representation of the
// already selected local CEB. It is not a profile selection, a plane
// observation or a holder factor. The caller must independently verify the
// native current binding and the competent selected profile before use.
func (a *HolderDecisionAdmission) boundC01PolicyData(binding HolderAppliedPlaneBinding, current *currentLocalView) (*c01PolicyData, error) {
	if a == nil || a.codec == nil || a.args.Dependencies == nil || current == nil || current.owner != a.args.Dependencies.current ||
		binding.CEBEpoch != current.epoch || !bytes.Equal(binding.Token, current.token) ||
		!bytes.Equal(binding.CEBHash, current.hash) {
		return nil, ErrHolderDecisionAdmission
	}
	if err := current.owner.verifyDependencyCommitment(current, binding.DependencyHash); err != nil {
		return nil, err
	}
	body, err := decodeCEB(a.codec, current.body)
	if err != nil || body.epoch != current.epoch || !bytes.Equal(body.token, current.token) {
		return nil, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	return holderC01PolicyData(a.codec, body)
}

// holderC01PolicyData decides the class of the selected CEB's C01 policy
// match at its source (error class rules r1 §1.2). The CEB is committed,
// hash-bound current state: a CEB whose policy sections differ from the
// selected grammar (errCEBBody) is the same on every node, the decision's
// ordinary refusal with its cause kept. Any other failure (the encoding
// service computing the expected sections) keeps its own class.
func holderC01PolicyData(codec *registrationRecords, body *cebBody) (*c01PolicyData, error) {
	data, err := decodeC01PolicyData(codec, body)
	if err != nil && errors.Is(err, errCEBBody) && vm.ClassOfDRWAError(err) == vm.DRWADeterministic {
		return nil, fmt.Errorf("%w: C01 policy: %w", ErrHolderDecisionAdmission, err)
	}
	return data, err
}

// readCurrentC01HolderPolicy consumes the sole Owner216 codec only after
// the existing holder enrollment owner has independently selected C01 for
// the exact scope. The caller already verified current competent enrollment
// and the native applied plane; neither is replaced by this read.
func (a *HolderDecisionAdmission) readCurrentC01HolderPolicy(header *HeaderTimeContext, registered *registeredHolderDecisionClass,
	binding HolderAppliedPlaneBinding, current *currentLocalView, body *cebBody) (*c01PolicyData, error) {
	if a == nil || header == nil || registered == nil || registered.writer == nil || registered.writer.admission != a {
		return nil, ErrHolderDecisionAdmission
	}
	class, ok := registered.owner().(*holderNativeClassOwner)
	if !ok || class == nil || class.writer != registered.writer || class.profile || check.IfNil(class.policy) {
		return nil, ErrHolderDecisionAdmission
	}
	if _, ok = class.policy.(holderNativeCurrentEnrollmentPolicy); !ok {
		return nil, ErrHolderDecisionAdmission
	}
	selection, ok := class.policy.(holderCurrentC01ScopePolicy)
	if !ok {
		return nil, ErrHolderDecisionAdmission
	}
	scope, err := a.currentEnrollmentBinding(binding, current, body)
	if err != nil {
		return nil, err
	}
	// Supply the exact retained manifest/profile dependency to the same
	// independently competent scope selector. Neither these bytes nor the
	// policy DATA below substitute for that owner's selected-profile proof.
	scope.manifestProfile, err = readCurrentManifestProfileData(current, body)
	if err != nil {
		return nil, err
	}
	if err = selection.VerifyCurrentC01HolderProfile(header, scope); err != nil {
		return nil, err
	}
	if err = a.recheckNativeHolderBinding(a.inputs(), header, binding, current); err != nil {
		return nil, err
	}
	return a.boundC01PolicyData(binding, current)
}

// verifyCurrentC01DirectProfile is the P1 data projection on the existing
// original route profile boundary. Actual route policy, resources, source
// attribution, D4 and position accounting remain their separate owners.
func (p *NativeHolderPolicy) verifyCurrentC01DirectProfile(header *HeaderTimeContext, route positionTransferBinding) error {
	if p == nil || p.admission == nil {
		return errDirectHolderRoute
	}
	a := p.admission
	in := a.inputs()
	if in.finality == nil {
		return errDirectHolderRoute
	}
	current, dependency, err := a.args.Dependencies.verifiedCurrentEpoch(route.token, route.epoch)
	if err != nil || current == nil || !bytes.Equal(current.hash, route.cebHash) {
		return keepNodeLocalFault(err, errDirectHolderRoute)
	}
	binding, err := a.verifyNativeHolderPlane(in, header, route.token, route.epoch, route.cebHash, dependency, current)
	if err != nil {
		return keepNodeLocalFault(err, errDirectHolderRoute)
	}
	if binding.ActivationState != "Active" {
		return errDirectHolderRoute
	}
	body, err := decodeCEB(a.codec, current.body)
	if err != nil || body.supplyOriginShard != binding.Shard ||
		a.args.Coordinator.ComputeId(body.supplyOrigin) != binding.Shard {
		return keepNodeLocalFault(err, errDirectHolderRoute)
	}
	registered, ok := in.finality.args.Classes[HolderDecisionKeyPrefix].(*registeredHolderDecisionClass)
	if !ok {
		return errDirectHolderRoute
	}
	if err = a.verifyCurrentHolderEnrollment(header, registered, binding, current, body); err != nil {
		return err
	}
	// The owner216 codec establishes the exact P1/P3 rows and the D4
	// applicability DATA. It admits neither P2 nor a first-distribution
	// effect: the existing original route owner still owns those checks.
	data, err := a.readCurrentC01HolderPolicy(header, registered, binding, current, body)
	if err != nil {
		return err
	}
	// The existing withDirectCurrentOn boundary independently selects the
	// actual Active/OPEN FT lifecycle. Consume the corresponding P1 row,
	// not the SETUP issuance row or a capability inferred from holder data.
	row := data.newValue[0]
	if data.transferMode != c01TransferMode || row.phase != "OPEN" || row.family != core.FungibleESDT ||
		row.operation != "DIRECT_TRANSFER" || row.locus != "SAME_ORIGIN_SHARD" {
		return errDirectHolderRoute
	}
	return nil
}
