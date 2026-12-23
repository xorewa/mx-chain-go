package drwa

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// NativeD01SelectedHistorySource is the selected local execution-history
// capability of the original FinalityEvidenceSource. The request cannot
// select a storage root. The native owner establishes the original result
// under the evaluated parent using its actual carried and persisted bytes.
// This is a DATA prerequisite, not the independent transition proof;
// the original transition's exact identity and replica/ACK meaning remain
// with their native owners. Nil origin requests ancestry only.
type NativeD01SelectedHistorySource interface {
	ReadNativeD01SelectedHistory(*HeaderTimeContext, HolderAppliedPlaneBinding, []byte) ([]byte, error)
}

// nativeD01CurrentizationSource binds the existing D01 request to the native
// selected execution parent. The independent canonical transition source is
// deliberately separate: retained local DATA is not evidence of currentization.
// No source or new wire representation is selected by this component.
type nativeD01CurrentizationSource struct {
	finality  *FinalityImport
	admission *HolderDecisionAdmission
	reader    *d01EnrollmentProducer
	canonical d01CanonicalCurrentizationSource // detached component contract only
	replicas  d01CanonicalReplicaSource
}

var _ d01CanonicalCurrentizationSource = (*nativeD01CurrentizationSource)(nil)

func (s *nativeD01CurrentizationSource) IsInterfaceNil() bool { return s == nil }

func sameD01NativeBinding(a, b HolderAppliedPlaneBinding) bool {
	return a.Shard == b.Shard && a.CEBEpoch == b.CEBEpoch && a.ActivationState == b.ActivationState &&
		bytes.Equal(a.Token, b.Token) && bytes.Equal(a.CEBHash, b.CEBHash) &&
		bytes.Equal(a.DependencyHash, b.DependencyHash) && bytes.Equal(a.NetworkDomain, b.NetworkDomain) &&
		bytes.Equal(a.ActivationIntent, b.ActivationIntent) && bytes.Equal(a.ActivationCommitment, b.ActivationCommitment) &&
		bytes.Equal(a.Predecessor, b.Predecessor) && bytes.Equal(a.PredecessorRoot, b.PredecessorRoot)
}

// Keep the native execution channel separate from ordinary D01 refusals.
// O172/173 K2: an admitted missing validator set is never a policy denial.
// No untyped supplier error (including a matching message) acquires that class.
func d01CurrentizationError(err, refusal error) error {
	if errors.Is(err, vm.ErrDRWAValidatorSetUnavailable) || errors.Is(err, vm.ErrDRWAExecution) {
		return err
	}
	if vm.ClassOfDRWAError(err) == vm.DRWANodeLocal {
		return errors.Join(refusal, vm.DRWAMarkNodeLocal(err))
	}
	return vm.DRWAKeepClass(err, refusal)
}

// checkRetainedCurrentization reads the selected native parent, never a root
// selected by the evidence being verified. The existing native CEB, authority
// and D01 decoders fix the complete statement without a parallel codec.
func (s *nativeD01CurrentizationSource) checkRetainedCurrentization(header *HeaderTimeContext, request d01CurrentizationRequest) error {
	if s == nil || s.finality == nil || s.finality.holderPrior == nil || s.admission == nil ||
		s.reader == nil || s.reader.gate == nil || s.reader.gate.codec == nil ||
		check.IfNil(s.reader.time) || s.admission.args.Dependencies != s.reader.gate ||
		s.reader.gate.codec.state.accounts != s.finality.args.Accounts {
		return errD01Enrollment
	}
	in := s.admission.inputs()
	if in.finality != s.finality || in.source != s.reader.time {
		return errD01Enrollment
	}
	if _, err := s.reader.context(header); err != nil {
		return d01CurrentizationError(err, errD01Enrollment)
	}
	c := s.reader.gate.codec
	if len(request.Evidence) == 0 || len(request.Evidence) > c.maxBytes || len(request.EnrollmentHash) != c.hasher.Size() {
		return errD01Enrollment
	}
	current, dependencies, err := s.reader.gate.verifiedCurrentEpoch(request.Binding.Token, request.Binding.CEBEpoch)
	if err != nil {
		return d01CurrentizationError(err, errD01Enrollment)
	}
	binding, err := s.admission.nativeCurrentBinding(in, header, current, dependencies)
	if err != nil || !sameD01NativeBinding(binding, request.Binding) {
		return d01CurrentizationError(err, errD01Enrollment)
	}
	ceb, err := decodeCEB(c, current.body)
	if err != nil {
		return errD01Enrollment
	}
	scope, err := s.admission.currentEnrollmentBinding(binding, current, ceb)
	if err != nil || !bytes.Equal(scope.scope, request.Scope) || !d01SyntheticProgramme(scope.programme) {
		return d01CurrentizationError(err, errD01Enrollment)
	}
	_, statement, err := s.reader.currentStatement(scope)
	if err != nil || !bytes.Equal(statement, request.Statement) {
		return d01CurrentizationError(err, errD01Enrollment)
	}
	fields, err := c.unframeBatch(true, statement, 8)
	if err != nil || !bytes.Equal(fields[7], request.EnrollmentHash) {
		return errD01Enrollment
	}
	digest := fields[7]

	// The current enrollment must also exist as the identical record in
	// the authenticated parent, not merely in the live execution journal.
	prior, err := s.finality.holderPrior.withPriorSystemTrieMode(header, true, func(tracker state.DataTrieTracker) error {
		key := s.reader.enrollmentKey(scope.scope)
		physical := key
		if d01NativeFinalityConfigured {
			r := &pendingFinalRecords{codec: c}
			var keyErr error
			physical, keyErr = r.key("final", key)
			if keyErr != nil {
				return keyErr
			}
		}
		raw, _, err := tracker.RetrieveValue(physical)
		if d01NativeFinalityConfigured && err == nil {
			raw, err = s.reader.d01FinalBody(key, raw)
		}
		if err != nil || len(raw) == 0 || len(raw) > c.maxBytes || !bytes.Equal(c.hasher.Compute(string(raw)), digest) {
			return d01CurrentizationError(err, errD01Enrollment)
		}
		return nil
	})
	if err != nil || !bytes.Equal(prior.predecessor, binding.Predecessor) || !bytes.Equal(prior.root, binding.PredecessorRoot) {
		return d01CurrentizationError(err, errD01Enrollment)
	}
	if err = s.admission.recheckNativeHolderBinding(in, header, binding, current); err != nil {
		return d01CurrentizationError(err, errD01Enrollment)
	}
	return nil
}

func (s *nativeD01CurrentizationSource) VerifyCanonicalD01Currentization(header *HeaderTimeContext, request d01CurrentizationRequest) error {
	if err := s.checkRetainedCurrentization(header, request); err != nil {
		return err
	}
	// The installed native owner must derive the local original transition
	// from chain state, then join the distinct S04 replica/ACK owner. A
	// detached verifier is never a native fallback.
	if _, installed := s.finality.args.Source.(FinalityEvidenceRetentionSource); installed {
		history, ok := s.finality.args.Source.(NativeD01SelectedStateSource)
		if !ok {
			return errD01Enrollment
		}
		forward := d01CurrentizationRequest{Binding: request.Binding.clone(), Scope: bytes.Clone(request.Scope),
			EnrollmentHash: bytes.Clone(request.EnrollmentHash), Statement: bytes.Clone(request.Statement),
			Evidence: bytes.Clone(request.Evidence)}
		return s.verifyNativeOriginalCurrentization(header, forward, history)
	}
	// The installed factory's original retention source also authenticates
	// the selected native ancestry and exact persisted execution result.
	// Detached component fixtures retain their existing verifier contract;
	// they do not install a native history owner or publish D01.
	if history, ok := s.finality.args.Source.(NativeD01SelectedHistorySource); ok {
		err := verifyReadOnlyNativeState([]state.AccountsAdapter{s.finality.args.Accounts}, func() error {
			_, err := history.ReadNativeD01SelectedHistory(header, request.Binding.clone(), nil)
			return err
		}, errD01Enrollment)
		if err != nil {
			return d01CurrentizationError(err, errD01Enrollment)
		}
	}
	// Outstanding SP2-23 source: the canonical original transition must be
	// independently authenticated. Nil is an ordinary refusal, not a default.
	if check.IfNil(s.canonical) {
		return errD01Enrollment
	}
	forward := d01CurrentizationRequest{Binding: request.Binding.clone(), Scope: bytes.Clone(request.Scope),
		EnrollmentHash: bytes.Clone(request.EnrollmentHash), Statement: bytes.Clone(request.Statement),
		Evidence: bytes.Clone(request.Evidence)}
	err := verifyReadOnlyNativeState([]state.AccountsAdapter{s.finality.args.Accounts}, func() error {
		return s.canonical.VerifyCanonicalD01Currentization(header, forward)
	}, errD01Enrollment)
	if err != nil {
		return d01CurrentizationError(err, errD01Enrollment)
	}
	return s.checkRetainedCurrentization(header, request)
}
