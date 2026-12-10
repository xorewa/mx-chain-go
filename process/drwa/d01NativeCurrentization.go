package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/state"
)

// nativeD01CurrentizationSource binds the existing D01 request to the native
// selected execution parent. The independent canonical transition source is
// deliberately separate: retained local DATA is not evidence of currentization.
// No source or new wire representation is selected by this component.
type nativeD01CurrentizationSource struct {
	finality  *FinalityImport
	admission *HolderDecisionAdmission
	reader    *d01EnrollmentProducer
	canonical d01CanonicalCurrentizationSource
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
		return errD01Enrollment
	}
	c := s.reader.gate.codec
	if len(request.Evidence) == 0 || len(request.Evidence) > c.maxBytes || len(request.EnrollmentHash) != c.hasher.Size() {
		return errD01Enrollment
	}
	current, dependencies, err := s.reader.gate.verifiedCurrentEpoch(request.Binding.Token, request.Binding.CEBEpoch)
	if err != nil {
		return errD01Enrollment
	}
	binding, err := s.admission.nativeCurrentBinding(in, header, current, dependencies)
	if err != nil || !sameD01NativeBinding(binding, request.Binding) {
		return errD01Enrollment
	}
	ceb, err := decodeCEB(c, current.body)
	if err != nil {
		return errD01Enrollment
	}
	scope, err := s.admission.currentEnrollmentBinding(binding, current, ceb)
	if err != nil || !bytes.Equal(scope.scope, request.Scope) || !d01SyntheticProgramme(scope.programme) {
		return errD01Enrollment
	}
	_, statement, err := s.reader.currentStatement(scope)
	if err != nil || !bytes.Equal(statement, request.Statement) {
		return errD01Enrollment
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
			return errD01Enrollment
		}
		return nil
	})
	if err != nil || !bytes.Equal(prior.predecessor, binding.Predecessor) || !bytes.Equal(prior.root, binding.PredecessorRoot) {
		return errD01Enrollment
	}
	if err = s.admission.recheckNativeHolderBinding(in, header, binding, current); err != nil {
		return errD01Enrollment
	}
	return nil
}

func (s *nativeD01CurrentizationSource) VerifyCanonicalD01Currentization(header *HeaderTimeContext, request d01CurrentizationRequest) error {
	if err := s.checkRetainedCurrentization(header, request); err != nil {
		return errD01Enrollment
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
		return errD01Enrollment
	}
	return s.checkRetainedCurrentization(header, request)
}
