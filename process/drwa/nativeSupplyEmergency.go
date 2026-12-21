package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/state"
)

// Owner186 selects these semantic bits for the first synthetic localnet
// profile, not a class, physical encoding, appointment or price. In
// particular the 0x04 supply-increase meaning cannot be derived from an
// arbitrary aggregate of six token bits.
const (
	localnetSupplyIncreaseMask  uint64 = 0x04
	localnetEmergencyTokenBits  uint64 = 0x3f
	localnetEmergencyHolderBits uint64 = 0x1c0
)

func localnetEmergencyProfileMatches(profile EmergencyHeadProfile) bool {
	return profile.FirstVersion == 1 && profile.TokenBits == localnetEmergencyTokenBits &&
		profile.HolderBits == localnetEmergencyHolderBits
}

// BindNativeShardEmergency binds the existing locally registered replica
// class, if an admitted producer has installed it, to the original shard
// importer. Missing class installs nothing and native supply remains held.
func (f *FinalityImport) BindNativeShardEmergency(setup *SetupShard) error {
	if f == nil || setup == nil || f.args.Accounts != setup.args.Accounts ||
		f.args.SelfShardID != setup.args.Coordinator.SelfId() ||
		f.args.SelfShardID >= setup.args.Coordinator.NumberOfShards() {
		return ErrEmergencyHead
	}
	class := f.args.Classes[EmergencyHeadKeyPrefix]
	if class == nil {
		return nil
	}
	o, ok := class.(*EmergencyHeadOwner)
	if !ok || o == nil || o.args.Accounts != f.args.Accounts || o.codec.maxBytes != setup.codec.maxBytes ||
		o.args.Coordinator != setup.args.Coordinator || check.IfNil(o.args.ReplicaAuthority) || o.history != nil {
		return ErrEmergencyHead
	}
	if o.importer == f {
		return nil
	}
	return o.BindFinalityImport(f)
}

// verifyNativeTokenSupplyIncreaseClearance is the local C-N3 factor of the
// first genesis SETUP supply action. It borrows F07's already verified CEB
// and selected native parent, but independently requires the actual local
// FINAL token emergency replica and its canonical authority. It neither
// establishes all-shard convergence nor replaces the other supply factors.
// No new emergency class, carrier, crossing or authority is registered here.
func (a *HolderDecisionAdmission) verifyNativeTokenSupplyIncreaseClearance(header *HeaderTimeContext,
	view lifecycleReadView, current *currentLocalView, binding HolderAppliedPlaneBinding) error {
	if a == nil || header == nil || a.args.Setup == nil || a.args.Dependencies == nil || current == nil ||
		current.owner != a.args.Dependencies.current || view.cebEpoch != registrationGenesisEpoch ||
		view.activation != "Active" || view.lifecycle != "SETUP" || view.supplyOriginShard != a.args.Coordinator.SelfId() ||
		binding.Shard != view.supplyOriginShard || binding.ActivationState != view.activation ||
		binding.CEBEpoch != view.cebEpoch || current.epoch != view.cebEpoch ||
		!bytes.Equal(binding.Token, view.token) || !bytes.Equal(current.token, view.token) ||
		!bytes.Equal(binding.CEBHash, view.cebHash) || !bytes.Equal(current.hash, view.cebHash) {
		return ErrEmergencyHead
	}
	in := a.inputs()
	if in.finality == nil || in.finality.holderPrior == nil || in.nativeCurrent == nil ||
		in.nativeCurrent.setup != a.args.Setup || in.finality.args.Accounts != a.args.Accounts {
		return ErrEmergencyHead
	}
	o, ok := in.finality.args.Classes[EmergencyHeadKeyPrefix].(*EmergencyHeadOwner)
	if !ok || o == nil || o.importer != in.finality || o.args.Accounts != a.args.Accounts ||
		o.args.Coordinator != a.args.Coordinator || check.IfNil(o.args.ReplicaAuthority) {
		return ErrEmergencyHead
	}
	return o.verifyRetainedSupplyEmergency(header, view, binding)
}

func (o *EmergencyHeadOwner) verifyRetainedSupplyEmergency(header *HeaderTimeContext, view lifecycleReadView, binding HolderAppliedPlaneBinding) error {
	subject := EmergencyHeadSubject{Token: view.token, Subject: view.token, Scope: EmergencyTokenScope}
	key, err := o.key(subject)
	if err != nil {
		return err
	}
	finalKey, err := o.heads.key("final", key)
	if err != nil {
		return err
	}
	pendingKey, err := o.heads.key("pending", key)
	if err != nil {
		return err
	}
	// Only the independently authenticated selected parent may supply the
	// already-applied replica. A same-block change or pending head is not the
	// retained prior; crossing is outside this owner186 first-use component.
	var raw []byte
	priorReader := o.importer.holderPrior
	prior, err := priorReader.withPriorSystemTrieMode(header, true, func(tracker state.DataTrieTracker) error {
		final, e := readRetainedEmergencyItem(tracker, finalKey, o.codec.maxBytes)
		if e != nil || len(final) == 0 {
			return keepNodeLocalFault(e, ErrEmergencyHead)
		}
		pending, e := readRetainedEmergencyItem(tracker, pendingKey, o.codec.maxBytes)
		if e != nil || len(pending) != 0 {
			return keepNodeLocalFault(e, ErrEmergencyHead)
		}
		raw = final
		return nil
	})
	if err != nil || !bytes.Equal(prior.predecessor, binding.Predecessor) || !bytes.Equal(prior.root, binding.PredecessorRoot) {
		return keepNodeLocalFault(err, ErrEmergencyHead)
	}
	if err = o.verifySupplyEmergencyCurrent(subject, key, pendingKey, raw, view); err != nil {
		return err
	}
	return priorReader.recheckNativePrior(header, prior)
}

func readRetainedEmergencyItem(tracker state.DataTrieTracker, key []byte, maxBytes int) ([]byte, error) {
	raw, _, err := tracker.RetrieveValue(key)
	if err != nil || len(raw) > maxBytes {
		return nil, keepNodeLocalFault(err, ErrEmergencyHead)
	}
	return bytes.Clone(raw), nil
}

func (o *EmergencyHeadOwner) verifySupplyEmergencyCurrent(subject EmergencyHeadSubject, key, pendingKey, retained []byte, view lifecycleReadView) error {
	return verifyRegistrationState(o.heads.boundary.stores, func() error {
		live, _, err := o.heads.final(key)
		if err != nil || !bytes.Equal(live, retained) {
			return keepNodeLocalFault(err, ErrEmergencyHead)
		}
		pending, err := o.heads.read(pendingKey)
		if err != nil || len(pending) != 0 {
			return keepNodeLocalFault(err, ErrEmergencyHead)
		}
		candidate, err := o.decodeFinalCandidate(key, live)
		if err != nil {
			return err
		}
		ctx, err := o.args.Policy.CurrentEmergencyContext(subject)
		if err != nil || ctx.CEBEpoch != view.cebEpoch || !bytes.Equal(ctx.CEBHash, view.cebHash) ||
			ctx.Lifecycle != view.lifecycle || ctx.Plane != "NORMAL" ||
			!sameEmergencyContext(candidate.context, ctx) || !bytes.Equal(candidate.head.Profile, ctx.Profile) {
			return keepNodeLocalFault(err, ErrEmergencyHead)
		}
		profile, err := o.profile(ctx.Profile)
		if err != nil || !localnetEmergencyProfileMatches(profile) ||
			candidate.head.Mask&localnetSupplyIncreaseMask != 0 {
			return keepNodeLocalFault(err, ErrEmergencyHead)
		}
		// Reuse the original replica authority with its retained canonical
		// evidence. No caller supplies an authorization or proof.
		return o.args.ReplicaAuthority.VerifyEmergencyReplica(candidate.head, candidate.operation,
			candidate.previousVersion, candidate.previousID, candidate.authorization)
	})
}

// verifyNativeRecipientTokenForward checks only the destination-local
// applied token head. No metachain-only finality or source holder restriction
// can veto this effect. The retained-only component does not qualify an
// independently unavailable same-block replica promotion.
func (a *HolderDecisionAdmission) verifyNativeRecipientTokenForward(header *HeaderTimeContext, in holderDecisionInputs,
	binding HolderAppliedPlaneBinding) error {
	if a == nil || header == nil || in.finality == nil || in.finality.holderPrior == nil ||
		in.finality.args.Accounts != a.args.Accounts || binding.Shard != a.args.Coordinator.SelfId() {
		return ErrEmergencyHead
	}
	o, ok := in.finality.args.Classes[EmergencyHeadKeyPrefix].(*EmergencyHeadOwner)
	if !ok || o == nil || o.importer != in.finality || o.args.Accounts != a.args.Accounts ||
		o.args.Coordinator != a.args.Coordinator || !bytes.Equal(o.args.Domain, binding.NetworkDomain) ||
		check.IfNil(o.args.ReplicaAuthority) || check.IfNil(o.args.Policy) {
		return ErrEmergencyHead
	}
	return o.verifyRetainedRecipientTokenForward(header, binding)
}

const localnetTokenForwardMask uint64 = 0x01

func (o *EmergencyHeadOwner) verifyRetainedRecipientTokenForward(header *HeaderTimeContext, binding HolderAppliedPlaneBinding) error {
	subject := EmergencyHeadSubject{Token: binding.Token, Subject: binding.Token, Scope: EmergencyTokenScope}
	key, err := o.key(subject)
	if err != nil {
		return err
	}
	finalKey, err := o.heads.key("final", key)
	if err != nil {
		return err
	}
	var retained []byte
	reader := o.importer.holderPrior
	prior, err := reader.withPriorSystemTrieMode(header, true, func(tracker state.DataTrieTracker) error {
		var e error
		retained, e = readRetainedEmergencyItem(tracker, finalKey, o.codec.maxBytes)
		if e != nil || len(retained) == 0 {
			return keepNodeLocalFault(e, ErrEmergencyHead)
		}
		return nil
	})
	if err != nil || !bytes.Equal(prior.predecessor, binding.Predecessor) || !bytes.Equal(prior.root, binding.PredecessorRoot) {
		return keepNodeLocalFault(err, ErrEmergencyHead)
	}
	err = verifyRegistrationState(o.heads.boundary.stores, func() error {
		live, _, e := o.heads.final(key)
		if e != nil || !bytes.Equal(live, retained) {
			return keepNodeLocalFault(e, ErrEmergencyHead)
		}
		candidate, e := o.decodeFinalCandidate(key, live)
		if e != nil {
			return e
		}
		ctx, e := o.args.Policy.CurrentEmergencyContext(subject)
		if e != nil || ctx.CEBEpoch != binding.CEBEpoch || !bytes.Equal(ctx.CEBHash, binding.CEBHash) ||
			ctx.Lifecycle != "OPEN" || ctx.Plane != "NORMAL" {
			return keepNodeLocalFault(e, ErrEmergencyHead)
		}
		// A canonical head keeps its own persisted meaning through a
		// lifecycle or CEB change. A pending successor has no effect here.
		profile, e := o.profile(candidate.head.Profile)
		if e != nil || !localnetEmergencyProfileMatches(profile) || candidate.head.Mask&localnetTokenForwardMask != 0 {
			return keepNodeLocalFault(e, ErrEmergencyHead)
		}
		return o.args.ReplicaAuthority.VerifyEmergencyReplica(candidate.head, candidate.operation,
			candidate.previousVersion, candidate.previousID, candidate.authorization)
	})
	if err != nil {
		return err
	}
	return reader.recheckNativePrior(header, prior)
}
