package drwa

import (
	"bytes"
	"errors"
	"reflect"
)

// repairCEBBusinessObservation describes equality of the exact represented
// business content in two already-decoded experimental CEB observations.
// It is not semantic equivalence of opaque fields or an authorization result.
type repairCEBBusinessObservation struct {
	identity, holder, authorities, cap, transfer, closure, capabilities, administration, supply bool
}

var errRepairCEBBusinessUnavailable = errors.New("DRWA CEB business observation unavailable")

// observeRepairCEBBusiness does not authenticate, select or interpret a CEB,
// establish a repair target, evaluate readiness or make an admission decision.
// The still-opaque compatibility/dependency data requires independent proof
// from its owning interpretation, and is not certified by this observation.
func observeRepairCEBBusiness(a, b *cebBody) (repairCEBBusinessObservation, error) {
	if a == nil || b == nil {
		return repairCEBBusinessObservation{}, errRepairCEBBusinessUnavailable
	}
	return repairCEBBusinessObservation{
		identity: bytes.Equal(a.programID, b.programID) && bytes.Equal(a.token, b.token) && a.tokenType == b.tokenType,
		holder: bytes.Equal(a.holderFactorProfile, b.holderFactorProfile) && bytes.Equal(a.eligibilityPolicy, b.eligibilityPolicy) &&
			bytes.Equal(a.financialCrimePolicy, b.financialCrimePolicy) && bytes.Equal(a.travelRule, b.travelRule),
		authorities: reflect.DeepEqual(a.authorities, b.authorities) && bytes.Equal(a.authorityBundleHash, b.authorityBundleHash) &&
			bytes.Equal(a.supplyAuthoritySetID, b.supplyAuthoritySetID),
		cap:      bytes.Equal(a.maxCumulativeIssued, b.maxCumulativeIssued) && bytes.Equal(a.perNonceCapPolicy, b.perNonceCapPolicy),
		transfer: bytes.Equal(a.transferMode, b.transferMode) && bytes.Equal(a.administrativeTransferTable, b.administrativeTransferTable),
		closure: bytes.Equal(a.closurePlan, b.closurePlan) && bytes.Equal(a.windDownMatrix, b.windDownMatrix) &&
			bytes.Equal(a.terminalSemanticsHash, b.terminalSemanticsHash) && a.terminalBurnWithoutOriginSignature == b.terminalBurnWithoutOriginSignature,
		capabilities: bytes.Equal(a.capabilityMatrix, b.capabilityMatrix),
		administration: bytes.Equal(a.tokenAdminRoleBindings, b.tokenAdminRoleBindings) &&
			bytes.Equal(a.expectedTokenAdminStateHash, b.expectedTokenAdminStateHash),
		supply: bytes.Equal(a.supplyOrigin, b.supplyOrigin) && a.supplyOriginShard == b.supplyOriginShard,
	}, nil
}
