package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// HolderAppliedPlaneBinding is the native F07 consumer's read-only context.
// It is not a receipt, authority appointment, root selector or permission.
// The root and predecessor come from the original importer's selected
// execution parent; the CEB and dependency commitments come from its shard's
// existing local dependency owner. NetworkDomain is the original factory
// retained deployment identity, rechecked around the read.
type HolderAppliedPlaneBinding struct {
	Token, CEBHash, DependencyHash []byte
	NetworkDomain                  []byte
	// The exact retained F5 activation parent; these are DATA, not an
	// independent competent appointment or an applied-plane receipt.
	ActivationIntent, ActivationCommitment []byte
	ActivationState                        string
	Predecessor, PredecessorRoot           []byte
	CEBEpoch                               uint64
	Shard                                  uint32
}

func (b HolderAppliedPlaneBinding) clone() HolderAppliedPlaneBinding {
	b.Token, b.CEBHash, b.DependencyHash = bytes.Clone(b.Token), bytes.Clone(b.CEBHash), bytes.Clone(b.DependencyHash)
	b.NetworkDomain, b.Predecessor, b.PredecessorRoot = bytes.Clone(b.NetworkDomain), bytes.Clone(b.Predecessor), bytes.Clone(b.PredecessorRoot)
	b.ActivationIntent, b.ActivationCommitment = bytes.Clone(b.ActivationIntent), bytes.Clone(b.ActivationCommitment)
	return b
}

// NativeHolderAppliedPlaneOwner is the missing P12/SP2-58 producer contract.
// The actual installed local control owner must independently establish the
// shard's currently applied plane under this evaluated native block and CEB,
// using its canonical control/retention source. A pending transition, raw
// genesis data, supplied root or a plane on another shard cannot satisfy it.
// Implementations retain their existing HolderDecisionPlane predicate.
type NativeHolderAppliedPlaneOwner interface {
	HolderDecisionPlane
	VerifyNativeHolderAppliedPlane(*HeaderTimeContext, HolderAppliedPlaneBinding) error
}

type holderNativeCurrentControl struct {
	setup        *SetupShard
	domainSource func() []byte
	domain       []byte
}

func (c *holderNativeCurrentControl) verifiedNetworkDomain(width int) ([]byte, error) {
	if c == nil || c.domainSource == nil || len(c.domain) != width {
		return nil, vm.DRWAConfigFault("native current network domain", ErrHolderDecisionAdmission)
	}
	if !bytes.Equal(c.domain, c.domainSource()) {
		return nil, vm.DRWALocalRecordFault("native current network domain changed", ErrHolderDecisionAdmission)
	}
	return bytes.Clone(c.domain), nil
}

// BindNativeCurrentControl joins the existing, actual F05 setup/readiness
// owner to F07. Only the classified factory invokes this after binding the
// original importer. No alternative setup, dependency or execution owner is
// accepted. P12 remains separately required; installing this admits nothing.
func (a *HolderDecisionAdmission) BindNativeCurrentControl(setup *SetupShard) error {
	if a == nil || setup == nil || a.args.Setup != setup ||
		setup.args.Accounts != a.args.Accounts || setup.args.Marshaller != a.codec.marshaller ||
		setup.args.Hasher != a.codec.hasher || setup.args.Coordinator != a.args.Coordinator ||
		setup.args.Dependencies != a.args.Dependencies || setup.args.RecordBytes != a.codec.maxBytes {
		return ErrHolderDecisionAdmission
	}
	return a.install(setup, func() bool {
		if a.nativeCurrent != nil || a.finality == nil || a.nativePolicy == nil {
			return false
		}
		current := &holderNativeCurrentControl{setup: setup, domainSource: a.finality.args.HolderPriorDomain}
		if current.domainSource != nil {
			current.domain = bytes.Clone(current.domainSource())
		}
		a.nativeCurrent = current
		return true
	})
}

// retainedCEB observes the exact complete view selected by the existing gate
// in the authenticated execution parent, authenticating every traversed
// native trie node under the committed hash. It never considers raw authority
// presence an appointment. A newly applied/changed local view is unavailable
// to this retained reader until the owning control path supplies independent
// evidence of that application; no genesis or pending fallback is used.
func (r *holderPriorReader) retainedCEB(header *HeaderTimeContext, current *currentLocalView, readinessKey, readiness, activationKey, activationRaw []byte) (holderPriorObservation, error) {
	if r == nil || current == nil || current.owner == nil || current.owner.codec == nil || current.owner.codec.state == nil ||
		current.owner.codec.state.accounts != r.codec.state.accounts ||
		len(current.keys) != len(current.materials) || len(current.keys) != len(current.references)+2 ||
		len(current.references) == 0 || len(current.references) > current.owner.maxReferences ||
		len(activationKey) == 0 || len(activationRaw) == 0 {
		return holderPriorObservation{}, ErrHolderDecisionAdmission
	}
	return r.withPriorSystemTrieMode(header, true, func(tracker state.DataTrieTracker) error {
		for i, key := range current.keys {
			value, _, err := tracker.RetrieveValue(bytes.Clone(key))
			if err != nil {
				return err
			}
			if len(value) == 0 || !bytes.Equal(value, current.materials[i]) {
				return ErrHolderDecisionAdmission
			}
		}
		value, _, err := tracker.RetrieveValue(bytes.Clone(activationKey))
		if err != nil {
			return err
		}
		if !bytes.Equal(value, activationRaw) {
			return ErrHolderDecisionAdmission
		}
		if len(readinessKey) != 0 {
			value, _, err := tracker.RetrieveValue(bytes.Clone(readinessKey))
			if err != nil {
				return err
			}
			if len(value) == 0 || !bytes.Equal(value, readiness) {
				return ErrHolderDecisionAdmission
			}
		}
		return nil
	})
}

// nativeActivationParent observes the actual F5 activation record in the
// same native store. The original F5 parser fixes its intent and completed
// bootstrap commitment; only Active/WindDownDeny carry the admitted shape.
// Neither the decoded fields nor matching retained bytes prove appointment.
func (c *holderNativeCurrentControl) nativeActivationParent(token []byte) ([]byte, []byte, [][]byte, error) {
	key := append([]byte(registrationActivationPrefix), token...)
	_, raw, err := c.setup.item(key)
	if err != nil {
		return nil, nil, nil, err
	}
	fields, err := c.setup.codec.decodeActivationParent(raw, token)
	if err != nil || len(fields) != 4 {
		return nil, nil, nil, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	return key, bytes.Clone(raw), fields, nil
}

func (c *holderNativeCurrentControl) activationUnchanged(binding HolderAppliedPlaneBinding) error {
	_, _, fields, err := c.nativeActivationParent(binding.Token)
	if err != nil {
		return err
	}
	if !bytes.Equal(fields[1], binding.ActivationIntent) || string(fields[2]) != binding.ActivationState ||
		!bytes.Equal(fields[3], binding.ActivationCommitment) {
		return ErrHolderDecisionAdmission
	}
	return nil
}

// nativeCurrentBinding uses the actual locally initialized setup owner for
// the first CEB and the original native execution-parent trie for all
// material reads. It proves local retained continuity, not competent scope
// enrollment, canonical history or the current plane. Later CEBs still
// require the respective independent currentization and authority owners.
func (a *HolderDecisionAdmission) nativeCurrentBinding(in holderDecisionInputs, header *HeaderTimeContext,
	current *currentLocalView, dependencyHash []byte) (HolderAppliedPlaneBinding, error) {
	var none HolderAppliedPlaneBinding
	if in.nativeCurrent == nil || in.finality == nil || header == nil ||
		current == nil || current.owner != a.args.Dependencies.current ||
		in.nativeCurrent.setup.source != in.source || check.IfNil(in.source) {
		return none, ErrHolderDecisionAdmission
	}
	domain, err := in.nativeCurrent.verifiedNetworkDomain(a.codec.hasher.Size())
	if err != nil {
		return none, err
	}
	now, err := in.source.EvaluatedHeaderTimeContext()
	_, shard := header.HeaderIdentity()
	if err != nil || now != header || shard != a.args.Coordinator.SelfId() {
		return none, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	if err = current.owner.verifyDependencyCommitment(current, dependencyHash); err != nil {
		return none, err
	}
	var readinessKey, readiness []byte
	if current.epoch == registrationGenesisEpoch {
		setup := in.nativeCurrent.setup
		if err = setup.VerifySetupReadiness(current.token, current.epoch); err != nil {
			return none, err
		}
		identity, e := setup.codec.frame(current.token)
		if e != nil {
			return none, e
		}
		readinessKey = append([]byte(setupInitializedPrefix), identity...)
		_, readiness, err = setup.item(readinessKey)
		if err != nil {
			return none, err
		}
		if len(readiness) == 0 {
			return none, ErrHolderDecisionAdmission
		}
	}
	activationKey, activationRaw, activation, err := in.nativeCurrent.nativeActivationParent(current.token)
	if err != nil {
		return none, err
	}
	prior, err := in.finality.holderPrior.retainedCEB(header, current, readinessKey, readiness, activationKey, activationRaw)
	if err != nil {
		return none, err
	}
	if err = current.owner.unchanged(current); err != nil {
		return none, err
	}
	if _, err = in.nativeCurrent.verifiedNetworkDomain(a.codec.hasher.Size()); err != nil {
		return none, err
	}
	binding := HolderAppliedPlaneBinding{Token: bytes.Clone(current.token), NetworkDomain: domain, CEBEpoch: current.epoch,
		CEBHash: bytes.Clone(current.hash), DependencyHash: bytes.Clone(dependencyHash), Shard: shard,
		Predecessor: prior.predecessor, PredecessorRoot: prior.root, ActivationIntent: bytes.Clone(activation[1]),
		ActivationState: string(activation[2]), ActivationCommitment: bytes.Clone(activation[3])}
	if err = in.nativeCurrent.activationUnchanged(binding); err != nil {
		return none, err
	}
	if err = in.finality.holderPrior.recheckNativePrior(header, prior); err != nil {
		return none, err
	}
	return binding, nil
}

// verifyHolderPlane is shared by the native writer admission and current
// recorded factor reader. The previous component seam remains a component
// only; the installed classified native owner must use the stronger P12
// binding. The INITIAL-only consumer still refuses absent independent P12 history.
func (a *HolderDecisionAdmission) verifyHolderPlane(in holderDecisionInputs, header *HeaderTimeContext,
	token []byte, epoch uint64, cebHash, dependencyHash []byte, current *currentLocalView) error {
	if in.nativeCurrent == nil {
		if check.IfNil(in.plane) {
			return ErrHolderDecisionAdmission
		}
		return in.plane.VerifyHolderDecisionPlane(bytes.Clone(token), epoch)
	}
	_, err := a.verifyNativeHolderPlane(in, header, token, epoch, cebHash, dependencyHash, current)
	return err
}

// verifyNativeHolderPlane returns the checked native binding only to internal
// consumers, so the current authority reader uses the same evaluated parent.
func (a *HolderDecisionAdmission) verifyNativeHolderPlane(in holderDecisionInputs, header *HeaderTimeContext,
	token []byte, epoch uint64, cebHash, dependencyHash []byte, current *currentLocalView) (HolderAppliedPlaneBinding, error) {
	var none HolderAppliedPlaneBinding
	if in.nativeCurrent == nil {
		return none, ErrHolderDecisionAdmission
	}
	if current == nil {
		var err error
		current, err = a.args.Dependencies.current.resolve(token, epoch, cebHash)
		if err != nil {
			return none, err
		}
	}
	if !bytes.Equal(current.token, token) || current.epoch != epoch || !bytes.Equal(current.hash, cebHash) {
		return none, ErrHolderDecisionAdmission
	}
	binding, err := a.nativeCurrentBinding(in, header, current, dependencyHash)
	if err != nil {
		return none, err
	}
	plane, ok := in.plane.(NativeHolderAppliedPlaneOwner)
	if !ok || check.IfNil(plane) {
		return none, ErrHolderDecisionAdmission
	}
	if err = plane.VerifyNativeHolderAppliedPlane(header, binding.clone()); err != nil {
		return none, err
	}
	if err = a.recheckNativeHolderBinding(in, header, binding, current); err != nil {
		return none, err
	}
	return binding, nil
}

// recheckNativeHolderBinding uses the same original native selected execution
// parent after an independent policy/authority/class callback. The domain,
// local CEB, activation and actual header lease must still be the ones bound
// by nativeCurrentBinding; a current live account root is not a replacement
// for the selected prior execution result.
func (a *HolderDecisionAdmission) recheckNativeHolderBinding(in holderDecisionInputs, header *HeaderTimeContext,
	binding HolderAppliedPlaneBinding, current *currentLocalView) error {
	if a == nil || a.codec == nil || in.nativeCurrent == nil || in.finality == nil || in.finality.holderPrior == nil ||
		check.IfNil(in.source) || header == nil || current == nil || current.owner != a.args.Dependencies.current ||
		binding.Shard != a.args.Coordinator.SelfId() || !bytes.Equal(binding.Token, current.token) ||
		binding.CEBEpoch != current.epoch || !bytes.Equal(binding.CEBHash, current.hash) {
		return ErrHolderDecisionAdmission
	}
	now, err := in.source.EvaluatedHeaderTimeContext()
	if err != nil || now != header {
		return keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	domain, err := in.nativeCurrent.verifiedNetworkDomain(a.codec.hasher.Size())
	if err != nil || !bytes.Equal(domain, binding.NetworkDomain) {
		return keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	if err = in.nativeCurrent.activationUnchanged(binding); err != nil {
		return err
	}
	if err = current.owner.verifyDependencyCommitment(current, binding.DependencyHash); err != nil {
		return err
	}
	return in.finality.holderPrior.recheckNativePrior(header, holderPriorObservation{predecessor: binding.Predecessor, root: binding.PredecessorRoot})
}
