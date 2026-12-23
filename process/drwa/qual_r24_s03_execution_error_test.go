package drwa

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// These are fault-only component suppliers, not native assessment, signing-set,
// replica, or transition observations.
type qualR24S03HaltHistory struct {
	FinalityEvidenceSource
	failure error
	calls   int
}

func (s *qualR24S03HaltHistory) ReadNativeD01SelectedHistory(*HeaderTimeContext, HolderAppliedPlaneBinding, []byte) ([]byte, error) {
	s.calls++
	return nil, s.failure
}

type qualR24S03HaltCanonical struct {
	failure error
	calls   int
}

func (s *qualR24S03HaltCanonical) IsInterfaceNil() bool { return s == nil }
func (s *qualR24S03HaltCanonical) VerifyCanonicalD01Currentization(*HeaderTimeContext, d01CurrentizationRequest) error {
	s.calls++
	return s.failure
}

type qualR24S03HaltSelectedStates struct {
	*qualR24S03SelectedStateFixture
	failure error
	calls   int
}

func (s *qualR24S03HaltSelectedStates) ReadNativeD01SelectedStates(ctx *HeaderTimeContext, b HolderAppliedPlaneBinding) ([]NativeD01SelectedState, int, error) {
	s.calls++
	if s.failure != nil {
		return nil, 0, s.failure
	}
	return s.qualR24S03SelectedStateFixture.ReadNativeD01SelectedStates(ctx, b)
}

type qualR24S03HaltReplica struct {
	failure error
	calls   int
	during  func()
}

func (s *qualR24S03HaltReplica) IsInterfaceNil() bool { return s == nil }
func (s *qualR24S03HaltReplica) VerifyD01CanonicalReplica(*HeaderTimeContext, d01CurrentizationRequest, d01CanonicalOriginalTransition) error {
	s.calls++
	if s.during != nil {
		s.during()
	}
	return s.failure
}

func qualR24S03ExecutionClasses(t *testing.T, test func(*testing.T, error, error)) {
	t.Helper()
	for _, tc := range []struct {
		name   string
		marker error
	}{
		{"missing native signing set", vm.ErrDRWAValidatorSetUnavailable},
		{"native execution failure", vm.ErrDRWAExecution},
		{"ordinary refusal", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.marker == nil {
				// Message equality cannot confer an execution-error class.
				test(t, errors.New(vm.ErrDRWAExecution.Error()), errD01Enrollment)
				return
			}
			injected := fmt.Errorf("synthetic native owner unavailable: %w", tc.marker)
			test(t, injected, injected)
		})
	}
}

func TestQualR24S03ExecutionErrorLocalAndDetachedSYNTHETIC(t *testing.T) {
	s, w, request := qualFresh19D01Native(t, false)
	root, journal := qualSP224State(t, w.store)
	root = bytes.Clone(root)
	unchanged := func(t *testing.T) {
		t.Helper()
		now, j := qualSP224State(t, w.store)
		require.Equal(t, root, now)
		require.Equal(t, journal, j)
	}
	control := func(t *testing.T) {
		t.Helper()
		require.NoError(t, s.checkRetainedCurrentization(w.ctx, request))
		require.NoError(t, s.VerifyCanonicalD01Currentization(w.ctx, request))
		unchanged(t)
	}
	refuse := func(t *testing.T, expected error) {
		t.Helper()
		err := s.VerifyCanonicalD01Currentization(w.ctx, request)
		require.ErrorIs(t, err, expected)
		if expected != errD01Enrollment {
			require.True(t, err == expected, "preserve the exact error including its cause")
			require.NotErrorIs(t, err, errD01Enrollment)
		}
		unchanged(t)
	}
	nativeReadFault := func(t *testing.T, cause error) {
		t.Helper()
		err := s.VerifyCanonicalD01Currentization(w.ctx, request)
		require.ErrorIs(t, err, cause)
		require.ErrorIs(t, err, vm.ErrDRWAExecution)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		require.NotErrorIs(t, err, errD01Enrollment)
		unchanged(t)
	}
	s.canonical = w.current
	control(t)
	t.Run("retained native read", func(t *testing.T) {
		qualR24S03ExecutionClasses(t, func(t *testing.T, failure, _ error) {
			adapter := w.store.AccountsAdapter
			fault := &sp238FaultStore{AccountsAdapter: adapter, failure: failure, failRead: 1}
			w.store.AccountsAdapter = &sp238SWritableFaultStore{fault}
			defer func() { w.store.AccountsAdapter = adapter }()
			nativeReadFault(t, failure)
			require.Equal(t, 1, fault.reads)
			w.store.AccountsAdapter = adapter
			control(t)
		})
	})
	t.Run("selected ancestry read", func(t *testing.T) {
		qualR24S03ExecutionClasses(t, func(t *testing.T, failure, expected error) {
			source := s.finality.args.Source
			h := &qualR24S03HaltHistory{FinalityEvidenceSource: source, failure: failure}
			s.finality.args.Source = h
			defer func() { s.finality.args.Source = source }()
			calls := w.current.calls
			refuse(t, expected)
			require.Equal(t, 1, h.calls)
			require.Equal(t, calls, w.current.calls)
			s.finality.args.Source = source
			control(t)
		})
	})
	t.Run("detached canonical owner", func(t *testing.T) {
		qualR24S03ExecutionClasses(t, func(t *testing.T, failure, expected error) {
			fault := &qualR24S03HaltCanonical{failure: failure}
			s.canonical = fault
			defer func() { s.canonical = w.current }()
			refuse(t, expected)
			require.Equal(t, 1, fault.calls)
			s.canonical = w.current
			control(t)
		})
	})
}

func TestQualR24S03ExecutionErrorNativeOriginalSYNTHETIC(t *testing.T) {
	history := &qualR24S03HistoryFixture{}
	s, w, request := qualFresh19D01NativeWithHistory(t, "synthetic-sp2-03-programme-1", 0, false, false, history)
	source, ok := s.finality.args.Source.(*sp222Source)
	require.True(t, ok)
	s.finality.args.RecipientEvidenceBytes = qualEvidenceLimitsForS03Test()
	native := &qualR24S03HaltSelectedStates{qualR24S03SelectedStateFixture: &qualR24S03SelectedStateFixture{sp222Source: source, states: history.states, budget: qualEvidenceLimitsForS03Test() / 2}}
	s.finality.args.Source = native
	probe := &qualR24S03HaltReplica{}
	s.replicas = probe
	root, journal := qualSP224State(t, w.store)
	root = bytes.Clone(root)
	unchanged := func(t *testing.T) {
		t.Helper()
		now, j := qualSP224State(t, w.store)
		require.Equal(t, root, now)
		require.Equal(t, journal, j)
	}
	control := func(t *testing.T) {
		t.Helper()
		transition, err := s.readNativeOriginalCurrentization(w.ctx, request, native)
		require.NoError(t, err)
		require.Equal(t, history.want, transition)
		require.NoError(t, s.VerifyCanonicalD01Currentization(w.ctx, request))
		unchanged(t)
	}
	refuse := func(t *testing.T, expected error) {
		t.Helper()
		err := s.VerifyCanonicalD01Currentization(w.ctx, request)
		require.ErrorIs(t, err, expected)
		if expected != errD01Enrollment {
			require.True(t, err == expected)
			require.NotErrorIs(t, err, errD01Enrollment)
		}
		unchanged(t)
	}
	nativeReadFault := func(t *testing.T, cause error) {
		t.Helper()
		err := s.VerifyCanonicalD01Currentization(w.ctx, request)
		require.ErrorIs(t, err, cause)
		require.ErrorIs(t, err, vm.ErrDRWAExecution)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		require.NotErrorIs(t, err, errD01Enrollment)
		unchanged(t)
	}
	control(t)
	t.Run("selected native state history", func(t *testing.T) {
		qualR24S03ExecutionClasses(t, func(t *testing.T, failure, expected error) {
			native.failure = failure
			defer func() { native.failure = nil }()
			calls, replicas := native.calls, probe.calls
			refuse(t, expected)
			require.Equal(t, calls+1, native.calls)
			require.Equal(t, replicas, probe.calls)
			native.failure = nil
			control(t)
		})
	})
	t.Run("native canonical proof reader", func(t *testing.T) {
		qualR24S03ExecutionClasses(t, func(t *testing.T, failure, expected error) {
			verifier, ok := s.finality.reader.proofs.(*canonicalTestProofVerifier)
			require.True(t, ok)
			verifier.failure = failure
			defer func() { verifier.failure = nil }()
			calls, replicas := verifier.calls, probe.calls
			refuse(t, expected)
			require.Equal(t, calls+1, verifier.calls)
			require.Equal(t, replicas, probe.calls)
			verifier.failure = nil
			control(t)
		})
	})
	t.Run("independent replica owner", func(t *testing.T) {
		qualR24S03ExecutionClasses(t, func(t *testing.T, failure, expected error) {
			probe.failure = failure
			defer func() { probe.failure = nil }()
			calls := probe.calls
			refuse(t, expected)
			require.Equal(t, calls+1, probe.calls)
			probe.failure = nil
			control(t)
		})
	})
	t.Run("native parent recheck after replica owner", func(t *testing.T) {
		qualR24S03ExecutionClasses(t, func(t *testing.T, failure, _ error) {
			adapter := w.store.AccountsAdapter
			fault := &sp238FaultStore{AccountsAdapter: adapter, failure: failure}
			w.store.AccountsAdapter = &sp238SWritableFaultStore{fault}
			defer func() { w.store.AccountsAdapter = adapter; probe.during = nil }()
			probe.during = func() { fault.reads = 0; fault.failRead = 1 }
			calls := probe.calls
			nativeReadFault(t, failure)
			require.Equal(t, calls+1, probe.calls)
			require.Equal(t, 1, fault.reads)
			probe.during = nil
			w.store.AccountsAdapter = adapter
			control(t)
		})
	})
}
