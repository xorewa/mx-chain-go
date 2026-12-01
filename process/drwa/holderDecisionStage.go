package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core/check"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// stageOwnedHolderDecision is the conditional SP2-42 composition point. The
// ORIGINAL native destination owner supplies the authenticated route, origin
// and class-specific host (including first-write profile/nonce CAS, resource
// admission and canonical promotion). This private join supplies no ingress
// or new certificate semantics. It owns the logical key, exact scoped
// admission and pending/final staging inside that owner's journal.
func stageOwnedHolderDecision(operation *rollbackOperation, admission *HolderDecisionAdmission,
	host pendingFinalHost, request HolderDecisionRequest, origin []byte) (output *vmcommon.VMOutput, err error) {
	if operation == nil || operation.owner == nil || admission == nil || check.IfNil(host) {
		return nil, ErrHolderDecisionAdmission
	}
	accounts := admission.args.Accounts
	err = operation.withWrite(operation.owner, accounts, func() error {
		request.Token, request.Holder = bytes.Clone(request.Token), bytes.Clone(request.Holder)
		request.Predecessor, request.Body, request.Certificate = bytes.Clone(request.Predecessor), bytes.Clone(request.Body), bytes.Clone(request.Certificate)
		key, e := HolderDecisionKey(request.Class, request.Token, request.Holder)
		if e != nil {
			return e
		}
		// Both the admission reader and pending writer share the one store,
		// codec and resource bound. No caller-selected record locus.
		records := &pendingFinalRecords{codec: admission.codec, boundary: operation.owner,
			host: &holderDecisionStageHost{pendingFinalHost: host, admission: admission, request: request, boundary: operation.owner}}
		stage, e := records.prepareStage(pendingFinalCandidate{key: key, predecessor: request.Predecessor,
			version: request.Version, body: request.Body, origin: bytes.Clone(origin)})
		if e != nil {
			return e
		}
		output, e = stage()
		return e
	})
	if err != nil {
		return nil, err
	}
	return output, nil
}

type holderDecisionStageHost struct {
	pendingFinalHost
	admission *HolderDecisionAdmission
	request   HolderDecisionRequest
	boundary  *RollbackContainment
}

// The reader and native route/class admission are read-only. Initialization
// is separately owned by the class-specific host, and stages inside the same
// original rollback step through pendingFinalRecords.
func (h *holderDecisionStageHost) Admit(candidate []byte) error {
	return verifyReadOnlyNativeState(h.boundary.stores, func() error {
		if _, err := h.admission.Admit(h.request); err != nil {
			return err
		}
		return h.pendingFinalHost.Admit(candidate)
	}, ErrHolderDecisionAdmission)
}
