package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state"
)

// NativeD01SelectedState is an internal observation from the original native
// history owner, not a wire proof or an application receipt.
type NativeD01SelectedState struct {
	Header, Root        []byte
	Nonce               uint64
	Genesis, Active, V3 bool
}

// NativeD01SelectedStateSource supplies the entire selected committed history,
// newest execution first, through accepted genesis. The original factory
// owns the exact native header/index and persisted result reads. The returned
// remaining byte budget belongs to that same bounded history traversal.
type NativeD01SelectedStateSource interface {
	NativeD01SelectedHistorySource
	ReadNativeD01SelectedStates(*HeaderTimeContext, HolderAppliedPlaneBinding) ([]NativeD01SelectedState, int, error)
}

// d01CanonicalOriginalTransition is produced only after authenticating the
// actual initial activation and CEB installation in the local native root
// and its original S/H/M/B relation. It is not a replica or ACK.
type d01CanonicalOriginalTransition struct {
	Origin, Root, Carrying, Meta, Consumer []byte
}

// d01CanonicalReplicaSource is the distinct S04 join. The exact canonical
// replica/ACK producer must prove the same request and local transition.
// This interface allocates no replica format, family, phase or appointment.
// A missing source always refuses; no local history can replace it.
type d01CanonicalReplicaSource interface {
	VerifyD01CanonicalReplica(*HeaderTimeContext, d01CurrentizationRequest, d01CanonicalOriginalTransition) error
	IsInterfaceNil() bool
}

func (s *nativeD01CurrentizationSource) verifyNativeOriginalCurrentization(header *HeaderTimeContext,
	request d01CurrentizationRequest, history NativeD01SelectedStateSource) error {
	err := verifyReadOnlyNativeState([]state.AccountsAdapter{s.finality.args.Accounts}, func() error {
		transition, err := s.readNativeOriginalCurrentization(header, request, history)
		if err != nil || check.IfNil(s.replicas) {
			return d01CurrentizationError(err, errD01Enrollment)
		}
		// The supplier receives an owned copy; its return cannot rewrite the
		// request used for the final native parent recheck.
		replicaRequest := d01CurrentizationRequest{Binding: request.Binding.clone(), Scope: bytes.Clone(request.Scope),
			EnrollmentHash: bytes.Clone(request.EnrollmentHash), Statement: bytes.Clone(request.Statement),
			Evidence: bytes.Clone(request.Evidence)}
		return s.replicas.VerifyD01CanonicalReplica(header, replicaRequest, transition)
	}, errD01Enrollment)
	if err != nil {
		return d01CurrentizationError(err, errD01Enrollment)
	}
	return s.checkRetainedCurrentization(header, request)
}

// readNativeOriginalCurrentization implements the selected initial
// currentization mapping. The existing activation writer atomically installs the local
// pointer and activation. An authenticated historical root must contain
// that exact activation, CEB and every dependency; the preceding selected
// states must have neither current pointer nor activation. A later mixed
// or superseded body cannot be treated as initial currentization.
func (s *nativeD01CurrentizationSource) readNativeOriginalCurrentization(header *HeaderTimeContext,
	request d01CurrentizationRequest, history NativeD01SelectedStateSource) (d01CanonicalOriginalTransition, error) {
	var none d01CanonicalOriginalTransition
	b := request.Binding
	if b.CEBEpoch != registrationGenesisEpoch || b.ActivationState != "Active" ||
		b.Shard == core.MetachainShardId || s.finality.args.Activation == nil {
		return none, errD01Enrollment
	}
	current, dependencies, err := s.reader.gate.verifiedCurrentEpoch(b.Token, b.CEBEpoch)
	if err != nil || !bytes.Equal(current.hash, b.CEBHash) || !bytes.Equal(dependencies, b.DependencyHash) {
		return none, d01CurrentizationError(err, errD01Enrollment)
	}
	activationKey, activation, _, err := s.admission.inputs().nativeCurrent.nativeActivationParent(b.Token)
	if err != nil {
		return none, d01CurrentizationError(err, errD01Enrollment)
	}
	states, remaining, err := history.ReadNativeD01SelectedStates(header, b.clone())
	if err != nil || remaining <= 0 || remaining > s.finality.args.RecipientEvidenceBytes || len(states) < 2 ||
		len(states) > s.finality.args.RecipientEvidenceBytes/(2*s.reader.gate.codec.hasher.Size()) ||
		!bytes.Equal(states[0].Header, b.Predecessor) ||
		!bytes.Equal(states[0].Root, b.PredecessorRoot) || !states[len(states)-1].Genesis {
		return none, d01CurrentizationError(err, errD01Enrollment)
	}
	origin, err := s.finality.holderPrior.selectD01OriginalState(states, current, activationKey, activation)
	if err != nil {
		return none, d01CurrentizationError(err, errD01Enrollment)
	}
	transition, err := s.finality.readD01CanonicalOriginal(states, origin, remaining)
	if err != nil {
		return none, d01CurrentizationError(err, errD01Enrollment)
	}
	if err = s.checkRetainedCurrentization(header, request); err != nil {
		return none, err
	}
	return transition, nil
}

// selectD01OriginalState observes complete authenticated native trie state
// at each selected root, not the live journal. The first exact installation
// must be a contiguous suffix above an authenticated absent predecessor.
func (r *holderPriorReader) selectD01OriginalState(states []NativeD01SelectedState,
	current *currentLocalView, activationKey, activation []byte) (int, error) {
	if r == nil || current == nil || len(current.keys) < 2 || len(current.keys) != len(current.materials) ||
		len(activationKey) == 0 || len(activation) == 0 {
		return -1, errD01Enrollment
	}
	origin := -1
	absent := false
	for i, selected := range states {
		if len(selected.Header) != r.codec.hasher.Size() || len(selected.Root) != r.codec.hasher.Size() ||
			(i > 0 && (states[i-1].Nonce == 0 || selected.Nonce != states[i-1].Nonce-1)) ||
			(selected.Genesis != (i == len(states)-1)) {
			return -1, errD01Enrollment
		}
		match, err := r.d01OriginalStateAt(selected.Root, current, activationKey, activation)
		if err != nil {
			return -1, d01CurrentizationError(err, errD01Enrollment)
		}
		if !match {
			absent = true
			continue
		}
		if absent || selected.Genesis || !selected.Active || !selected.V3 {
			return -1, errD01Enrollment
		}
		origin = i
	}
	if origin <= 0 || !absent {
		// The original must already have a distinct later committed
		// consumer; the evaluated parent's own uncarried result cannot qualify.
		return -1, errD01Enrollment
	}
	return origin, nil
}

func (r *holderPriorReader) d01OriginalStateAt(root []byte, current *currentLocalView, activationKey, activation []byte) (bool, error) {
	match := false
	err := r.withNativeSystemTrieMode(root, true, true, func(tracker state.DataTrieTracker) error {
		pointer, _, err := tracker.RetrieveValue(current.keys[0])
		if err != nil {
			return err
		}
		act, _, err := tracker.RetrieveValue(activationKey)
		if err != nil {
			return err
		}
		if len(pointer) == 0 && len(act) == 0 {
			if err = r.requireNativeHolderItemNonmembership(tracker, current.keys[0]); err != nil {
				return err
			}
			return r.requireNativeHolderItemNonmembership(tracker, activationKey)
		}
		if !bytes.Equal(act, activation) || !bytes.Equal(pointer, current.materials[0]) {
			return errD01Enrollment
		}
		for i, key := range current.keys[1:] {
			value, _, err := tracker.RetrieveValue(key)
			if err != nil || !bytes.Equal(value, current.materials[i+1]) {
				return d01CurrentizationError(err, errD01Enrollment)
			}
		}
		match = true
		return nil
	})
	return match, err
}

// readD01CanonicalOriginal uses the existing shard-local import route. The
// historical B candidates come only from the selected native execution path,
// in original execution order. No caller can supply B, S or a result root.
// The earliest eligible committed B must authenticate S/H/M exactly as
// FinalityImport.importShard/promote does; no new confirmation depth is used.
func (f *FinalityImport) readD01CanonicalOriginal(states []NativeD01SelectedState, origin, remaining int) (d01CanonicalOriginalTransition, error) {
	var none d01CanonicalOriginalTransition
	if f == nil || f.reader == nil || f.reader.activation == nil || f.args.SelfShardID == core.MetachainShardId || origin <= 0 || origin >= len(states)-1 ||
		remaining <= 0 || remaining > f.args.RecipientEvidenceBytes {
		return none, ErrFinalityImport
	}
	source := states[origin]
	charge := func(h *finalityHeader) error {
		for _, raw := range [][]byte{h.raw, h.proof} {
			if len(raw) > remaining {
				return ErrFinalityImport
			}
			remaining -= len(raw)
		}
		return nil
	}
	for i := origin - 1; i >= 0; i-- {
		b := states[i]
		if !b.Active || !b.V3 {
			return none, ErrFinalityImport
		}
		consumer, err := f.fetch(f.args.SelfShardID, b.Header)
		if err != nil || consumer.header.GetNonce() != b.Nonce || charge(consumer) != nil {
			return none, d01CurrentizationError(err, ErrFinalityImport)
		}
		shardHeader, ok := consumer.header.(*block.HeaderV3)
		if !ok {
			return none, ErrFinalityImport
		}
		refs := shardHeader.GetMetaBlockHashes()
		if len(refs) == 0 {
			continue
		}
		if len(refs) > process.MaxMetaHeadersAllowedInOneShardBlock {
			return none, ErrFinalityImport
		}
		chain, err := f.walk(refs[len(refs)-1], len(refs)+2)
		if err != nil {
			return none, d01CurrentizationError(err, ErrFinalityImport)
		}
		for n, link := range chain {
			if charge(link) != nil || (n < len(refs) && !bytes.Equal(link.hash, refs[len(refs)-1-n])) {
				return none, ErrFinalityImport
			}
		}
		for depth := len(chain) - 1; depth >= 2; depth-- {
			meta := chain[depth].header.(*block.MetaBlockV3)
			for _, executed := range meta.ShardInfo {
				if executed.ShardID != f.args.SelfShardID || !bytes.Equal(executed.HeaderHash, source.Header) {
					continue
				}
				h, err := f.carrierWithReader(meta, source.Header, func(shard uint32, hash []byte) (*finalityHeader, error) {
					out, err := f.fetchProofed(shard, hash)
					if err != nil || charge(out) != nil {
						return nil, d01CurrentizationError(err, ErrFinalityImport)
					}
					return out, nil
				})
				if err != nil {
					return none, d01CurrentizationError(err, ErrFinalityImport)
				}
				// H must itself be the selected local carrying header
				// between S and B, not a proofed sibling of that history.
				found := false
				for _, selected := range states[i+1 : origin] {
					if bytes.Equal(selected.Header, h.hash) && selected.Nonce == h.header.GetNonce() {
						found = true
					}
				}
				if !found {
					return none, ErrFinalityImport
				}
				s, err := f.fetch(f.args.SelfShardID, source.Header)
				if err != nil || s.header.GetNonce() != source.Nonce || charge(s) != nil {
					return none, d01CurrentizationError(err, ErrFinalityImport)
				}
				w := canonicalResultWitness{Consumer: consumer.raw, HeaderProof: h.proof,
					Account: AccountItemWitness{Header: h.raw, ExecutedHeader: s.raw}}
				for _, link := range chain[:depth+1] {
					w.MetaHeaders = append(w.MetaHeaders, link.raw)
					w.MetaProofs = append(w.MetaProofs, link.proof)
				}
				projection, err := f.reader.readBoundedContext(b.Header, f.args.SelfShardID, f.args.SelfShardID,
					source.Header, cloneCanonicalResultWitness(w))
				if err != nil || len(projection.metaHeaderHashes) != depth+1 {
					return none, d01CurrentizationError(err, ErrFinalityImport)
				}
				root, err := f.reader.accounts.executionRootOf(f.args.SelfShardID, projection.carryingHeader,
					projection.executedHeader, source.Header)
				if err != nil || !bytes.Equal(root, source.Root) {
					return none, d01CurrentizationError(err, ErrFinalityImport)
				}
				if err = f.verifyNativeResultRecord(source.Header, projection); err != nil {
					return none, d01CurrentizationError(err, ErrFinalityImport)
				}
				return d01CanonicalOriginalTransition{Origin: bytes.Clone(source.Header), Root: bytes.Clone(root),
					Carrying: bytes.Clone(h.hash), Meta: bytes.Clone(chain[depth].hash), Consumer: bytes.Clone(b.Header)}, nil
			}
		}
	}
	return none, ErrFinalityImport
}
