package drwa

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/multiversx/mx-chain-core-go/core/check"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// holderProfileProofOwner is the installed decision class's write-side proof,
// authority and resource contract. It receives the independently installed
// profile owner; neither participant is supplied by the operation caller.
// The proof contract remains closed until the actual native canonical and
// resource owners are available.
type holderProfileProofOwner interface {
	holderFinalReadOwner
	VerifyHolderProfileComposition(profileOwner holderFinalProfileOwner, view HolderDecisionView, origin, profileFinal, decisionFinal, body, certificate []byte) error
}

type nativeHolderProfileHost struct {
	*finalityHost
	profile holderFinalProfileOwner
	proof   holderProfileProofOwner
	// The sole native writer's operation-local permit is not retained in
	// the class registry. This host exists only while the original importer
	// is locked, and is discarded on every operation return.
	writer            *HolderNativeWriter
	items             []pendingFinalCandidate
	next              int
	costs             []uint64
	charged           int
	verifiedAuthority *nativeHolderVerifiedAuthority
	originalCharge    func(uint64) error
	executionGas      uint64
	precharged        bool
}

// Admit uses the private holder class path only within this combined native
// writer. Generic FinalityImport.Stage remains unable to stage these classes.
func (h *nativeHolderProfileHost) Admit(candidate []byte) error {
	class, fields, err := h.decode(candidate)
	if err != nil {
		return err
	}
	if len(h.executing) == 0 || !bytes.Equal(fields[4], h.executing) {
		return ErrFinalityImport
	}
	if owner, ok := class.(interface {
		admitOwnedHolder([]byte, uint64, []byte, []byte) error
	}); ok {
		if h.writer == nil || h.next >= len(h.items) {
			return ErrHolderDecisionAdmission
		}
		item := h.items[h.next]
		version := binary.BigEndian.Uint64(fields[1])
		if !bytes.Equal(item.key, fields[0]) || item.version != version ||
			!bytes.Equal(item.predecessor, fields[2]) || !bytes.Equal(item.body, fields[3]) || !bytes.Equal(item.origin, fields[4]) {
			return ErrHolderDecisionAdmission
		}
		if err := owner.admitOwnedHolder(bytes.Clone(fields[0]), version, bytes.Clone(fields[2]), bytes.Clone(fields[3])); err != nil {
			return err
		}
		h.next++
		return nil
	}
	return h.finalityHost.Admit(candidate)
}

func (h *nativeHolderProfileHost) VerifyHolderProfileComposition(view HolderDecisionView, origin, profileFinal, decisionFinal, body, certificate []byte) error {
	// Reserve space for the complete operation-local ordered set before
	// either item can register or call the original charge function. The
	// native importer's existing bounded block workset owns this limit;
	// a first profile needs two slots and a retained profile needs one.
	items, err := h.records.originItems(origin)
	if err != nil {
		return err
	}
	required := 1
	if len(profileFinal) == 0 {
		required++
	}
	if required > h.maxItems-len(items) {
		// Every node counts the same items of the same executing block
		// against the same startup bound: the decision's own deterministic
		// refusal, an ordinary failed transaction (error class rules r1
		// §1.1), never the block-failing class.
		return fmt.Errorf("%w: %w: origin block workset full", ErrHolderDecisionAdmission, ErrFinalityImport)
	}
	if actual, ok := h.proof.(*registeredHolderDecisionClass); ok {
		if h.writer == nil || actual != h.writer.decision || h.profile != h.writer.profile {
			return ErrHolderDecisionAdmission
		}
		if err := actual.verifyHolderProfileComposition(h.profile, view, origin, profileFinal, decisionFinal, body, certificate, &h.costs, &h.executionGas); err != nil {
			return err
		}
		if _, native := actual.owner().(*holderNativeClassOwner); native && len(h.costs) != required {
			return ErrHolderDecisionAdmission
		}
	} else {
		if err := h.proof.VerifyHolderProfileComposition(h.profile, view, origin, profileFinal, decisionFinal, body, certificate); err != nil {
			return err
		}
	}
	if h.writer == nil { // component fixtures use their own class owner
		return nil
	}
	if len(h.items) != 0 || h.next != 0 || h.profile != h.writer.profile || h.proof != h.writer.decision {
		return ErrHolderDecisionAdmission
	}
	codec, err := newHolderRecordCodec(h.writer.admission.codec, holderSyntheticFieldBytes)
	if err != nil {
		return err
	}
	permit := make([]pendingFinalCandidate, 0, required)
	if len(profileFinal) == 0 {
		key, e := codec.profileKey(view.Holder)
		if e != nil {
			return e
		}
		profileBody, e := codec.profileBody(0)
		if e != nil {
			return e
		}
		permit = append(permit, pendingFinalCandidate{key: key, version: 1, body: profileBody, origin: bytes.Clone(origin)})
	}
	h.items = append(permit, pendingFinalCandidate{key: bytes.Clone(view.Key), version: view.Version,
		predecessor: bytes.Clone(view.Predecessor), body: bytes.Clone(body), origin: bytes.Clone(origin)})
	h.verifiedAuthority = view.verifiedAuthority.clone()
	if h.originalCharge != nil {
		// Reserve the entire actual native original and separate
		// finalization vector before the first protected store write.
		if h.precharged || h.executionGas == 0 || len(h.costs) != required {
			return ErrHolderDecisionAdmission
		}
		total := h.executionGas
		for _, gas := range h.costs {
			if gas == 0 || gas > ^uint64(0)-total {
				return ErrHolderDecisionAdmission
			}
			total += gas
		}
		if err := h.originalCharge(total); err != nil {
			return err
		}
		h.precharged = true
	}
	return nil
}

// stageNativeHolderProfileDecision joins the original destination writer's
// journal to the existing block import owner. The authenticated executing
// block supplies the origin, and finalityHost.Initialize uses the registered
// class gas and the original transaction's charge function for each item.
// There is no separate RollbackContainment.Execute, profile transaction or
// finalization callback. Neither missing class nor absent proof is a default.
//
// The route owner must provide the original operation and its native charge
// callback; this function does not install an ingress or a proof/price owner.
func stageNativeHolderProfileDecision(op *rollbackOperation, admission *HolderDecisionAdmission,
	importer *FinalityImport, request HolderDecisionRequest,
	charge func(uint64) error, writer *HolderNativeWriter) ([]*vmcommon.VMOutput, error) {
	if op == nil || op.owner == nil || admission == nil {
		return nil, ErrHolderDecisionAdmission
	}
	if importer == nil {
		return nil, op.withWrite(op.owner, admission.args.Accounts, func() error {
			return ErrHolderDecisionAdmission
		})
	}
	// Preserve the original request across the read-only native admission.
	request.Token, request.Holder = bytes.Clone(request.Token), bytes.Clone(request.Holder)
	request.Body, request.Certificate, request.Predecessor = bytes.Clone(request.Body), bytes.Clone(request.Certificate), bytes.Clone(request.Predecessor)
	importer.mut.Lock()
	defer importer.mut.Unlock()

	var origin []byte
	var original holderNativeOriginalIdentity
	var requiresSuccess bool
	var profile holderFinalProfileOwner
	var proof holderProfileProofOwner
	err := op.withWrite(op.owner, admission.args.Accounts, func() error {
		if charge == nil || importer.charge != nil || importer.records == nil ||
			importer != admission.inputs().finality ||
			importer.args.Activation == nil || importer.args.Accounts != admission.args.Accounts ||
			importer.args.SelfShardID != admission.args.Coordinator.SelfId() ||
			importer.records.codec.maxBytes != holderSyntheticRecordBytes ||
			admission.codec == nil || admission.codec.maxBytes != holderSyntheticRecordBytes ||
			importer.args.Hasher != admission.args.Hasher || importer.args.Marshaller != admission.args.Marshaller {
			return ErrHolderDecisionAdmission
		}
		// Profile and decision must have their actual owning, promotion-aware
		// classes registered in the single native importer. The generic
		// finality class alone cannot admit profile/decision semantics.
		codec, err := newHolderRecordCodec(admission.codec, holderSyntheticFieldBytes)
		if err != nil {
			return err
		}
		profileKey, err := codec.profileKey(request.Holder)
		if err != nil {
			return err
		}
		decisionKey, err := HolderDecisionKey(request.Class, request.Token, request.Holder)
		if err != nil {
			return err
		}
		profileOwner, ok := nativeHolderClass(importer, profileKey, holderProfileKeyPrefix).(holderFinalProfileOwner)
		if !ok || check.IfNil(profileOwner) {
			return ErrHolderDecisionAdmission
		}
		proofOwner, ok := nativeHolderClass(importer, decisionKey, HolderDecisionKeyPrefix).(holderProfileProofOwner)
		if !ok || check.IfNil(proofOwner) {
			return ErrHolderDecisionAdmission
		}
		profile, proof = profileOwner, proofOwner
		if actual, ok := proofOwner.(*registeredHolderDecisionClass); ok {
			if writer == nil || actual != writer.decision || profileOwner != writer.profile || writer.admission != admission {
				return ErrHolderDecisionAdmission
			}
		}
		if authority, actual := admission.inputs().authority.(*HolderNativeWriter); actual {
			if writer == nil || authority != writer || check.IfNil(op.holderSuccessOriginal) || op.holderSuccessDraft != nil || op.holderSuccessWritten {
				return ErrHolderDecisionAdmission
			}
			requiresSuccess = true
			err := verifyReadOnlyNativeState(op.owner.stores, func() error {
				var e error
				ownedRequest := request
				ownedRequest.Token, ownedRequest.Holder = bytes.Clone(request.Token), bytes.Clone(request.Holder)
				ownedRequest.Body, ownedRequest.Certificate, ownedRequest.Predecessor = bytes.Clone(request.Body), bytes.Clone(request.Certificate), bytes.Clone(request.Predecessor)
				original, e = op.holderSuccessOriginal.verifyHolderOriginal(op, writer, ownedRequest)
				return e
			}, ErrHolderDecisionAdmission)
			if err != nil || len(original.hash) != 32 || original.sourceShard >= admission.args.Coordinator.NumberOfShards() || original.destinationShard != importer.args.SelfShardID {
				return keepNodeLocalFault(err, ErrHolderDecisionAdmission)
			}
			original.hash = bytes.Clone(original.hash)
		}
		origin, _, _, err = importer.executingBlock()
		if err != nil {
			return err
		}
		source := admission.inputs().source
		if check.IfNil(source) {
			return ErrHolderDecisionAdmission
		}
		context, err := source.EvaluatedHeaderTimeContext()
		if err != nil {
			return err
		}
		if context == nil {
			return ErrHolderDecisionAdmission
		}
		identity, shard := context.HeaderIdentity()
		if shard != importer.args.SelfShardID || !bytes.Equal(identity, origin) {
			return ErrHolderDecisionAdmission
		}
		_, blockEpoch, _, round, err := context.ExecutionCoordinates()
		if err != nil {
			return err
		}
		return verifyReadOnlyNativeState(op.owner.stores, func() error {
			if err := importer.args.Activation(blockEpoch, round); err != nil {
				return err
			}
			return admission.VerifyLocalHolderEOA(request.Holder)
		}, ErrHolderDecisionAdmission)
	})
	if err != nil {
		return nil, err
	}
	host := &nativeHolderProfileHost{finalityHost: (*finalityHost)(importer), profile: profile, proof: proof, writer: writer}
	if requiresSuccess {
		host.originalCharge = charge
	}
	importer.charge = func(gas uint64) error {
		if len(host.costs) == 0 {
			return charge(gas)
		}
		if host.charged >= len(host.costs) || host.costs[host.charged] != gas {
			return ErrHolderDecisionAdmission
		}
		if !host.precharged {
			if err := charge(gas); err != nil {
				return err
			}
		}
		host.charged++
		return nil
	}
	defer func() { importer.charge = nil }()
	outputs, err := stageOwnedHolderProfileDecision(op, admission, host, request, origin)
	if err == nil && writer != nil && (len(host.items) == 0 || host.next != len(host.items) || host.charged != len(host.costs)) {
		return nil, op.withWrite(op.owner, admission.args.Accounts, func() error { return ErrHolderDecisionAdmission })
	}
	if err == nil && requiresSuccess {
		if !host.precharged {
			return nil, op.withWrite(op.owner, admission.args.Accounts, func() error { return ErrHolderDecisionAdmission })
		}
		err = op.withWrite(op.owner, admission.args.Accounts, func() error {
			if op.holderSuccessDraft != nil || check.IfNil(op.holderSuccessOriginal) {
				return ErrHolderDecisionAdmission
			}
			draft, e := host.prepareSuccessAssociation(original)
			if e != nil {
				return e
			}
			draft.originalOwner = op.holderSuccessOriginal
			op.holderSuccessDraft = draft
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return outputs, err
}

// Reconcile with the bound F07 reader: the owning registry prefix must match
// its exact reviewed logical class, not merely a prefix that would stage a
// record. The typed profile/decision interfaces include the promotion gate.
func nativeHolderClass(importer *FinalityImport, key []byte, expectedPrefix string) FinalityRecordClass {
	for _, prefix := range importer.prefixes {
		if bytes.HasPrefix(key, []byte(prefix)) {
			if prefix != expectedPrefix {
				return nil
			}
			return importer.args.Classes[prefix]
		}
	}
	return nil
}
