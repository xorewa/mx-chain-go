package vm

import (
	"errors"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

func TestDRWAErrorClassClassifier(t *testing.T) {
	missing := core.NewGetNodeFromDBErrWithKey([]byte("k"), errors.New("missing"), "labelled synthetic store")
	content := errors.New("labelled synthetic content refusal")
	for name, tc := range map[string]struct {
		err  error
		want DRWAErrorClass
	}{
		"nil":                      {nil, DRWADeterministic},
		"content":                  {content, DRWADeterministic},
		"public content":           {NewDRWAPublicError("refused", content), DRWADeterministic},
		"execution marker":         {ErrDRWAExecution, DRWANodeLocal},
		"wrapped marker":           {fmt.Errorf("x: %w", ErrDRWAExecution), DRWANodeLocal},
		"validator set":            {ErrDRWAValidatorSetUnavailable, DRWANodeLocal},
		"bare store miss":          {missing, DRWANodeLocal},
		"public store miss":        {NewDRWAPublicError("refused", missing), DRWANodeLocal},
		"closing store":            {fmt.Errorf("read: %w", core.ErrDBIsClosed), DRWANodeLocal},
		"closing context":          {core.ErrContextClosing, DRWANodeLocal},
		"pending":                  {ErrDRWANativeWorkPending, DRWAPending},
		"pending wins over marker": {errors.Join(ErrDRWAExecution, DRWAWorkPending(content)), DRWAPending},
		"failed rollback is local": {errors.Join(DRWAWorkPending(content), state.ErrRollbackFailed), DRWANodeLocal},
	} {
		require.Equal(t, tc.want, ClassOfDRWAError(tc.err), name)
	}
}

func TestDRWAErrorClassCreators(t *testing.T) {
	missing := core.NewGetNodeFromDBErrWithKey([]byte("k"), errors.New("missing"), "labelled synthetic store")
	content := errors.New("labelled synthetic content refusal")
	// S1 marks only positive store evidence.
	s1 := DRWAStoreFault(missing)
	require.ErrorIs(t, s1, ErrDRWAExecution)
	require.True(t, core.IsGetNodeFromDBError(errors.Unwrap(s1)) || errors.Is(s1, missing))
	require.Same(t, content, DRWAStoreFault(content))
	require.Nil(t, DRWAStoreFault(nil))
	require.Same(t, ErrDRWAExecution, DRWAStoreFault(ErrDRWAExecution))
	for name, err := range map[string]error{
		"S2":     DRWALocalRecordFault("cursor"),
		"S3":     DRWAContextChanged(content),
		"S3 nil": DRWAContextChanged(nil),
		"S4":     DRWAConfigFault("bound"),
	} {
		require.ErrorIs(t, err, ErrDRWAExecution, name)
		require.Equal(t, DRWANodeLocal, ClassOfDRWAError(err), name)
	}
	require.ErrorIs(t, DRWAContextChanged(content), content)
	pending := DRWAWorkPending(content)
	require.ErrorIs(t, pending, content)
	require.Equal(t, DRWAPending, ClassOfDRWAError(pending))
	require.Same(t, pending, DRWAWorkPending(pending))
	require.Same(t, ErrDRWANativeWorkPending, DRWAWorkPending(nil))
}

// Rule P: a closing store is positive store evidence, so S1 marks it; the
// propagator marks every node-local class and never creates one.
func TestDRWAErrorClassClosingStoreAndPropagator(t *testing.T) {
	closing := fmt.Errorf("labelled synthetic read: %w", core.ErrDBIsClosed)
	s1 := DRWAStoreFault(closing)
	require.ErrorIs(t, s1, ErrDRWAExecution)
	require.ErrorIs(t, s1, core.ErrDBIsClosed)

	missing := core.NewGetNodeFromDBErrWithKey([]byte("k"), errors.New("missing"), "labelled synthetic store")
	content := errors.New("labelled synthetic content refusal")
	require.Nil(t, DRWAMarkNodeLocal(nil))
	require.Same(t, content, DRWAMarkNodeLocal(content), "a deterministic error is never made node-local")
	pending := DRWAWorkPending(content)
	require.Same(t, pending, DRWAMarkNodeLocal(pending))
	require.Same(t, ErrDRWAExecution, DRWAMarkNodeLocal(ErrDRWAExecution))
	for name, cause := range map[string]error{"validator set": ErrDRWAValidatorSetUnavailable, "store miss": missing, "closing": closing} {
		marked := DRWAMarkNodeLocal(cause)
		require.ErrorIs(t, marked, ErrDRWAExecution, name)
		require.ErrorIs(t, marked, cause, name)
		require.Equal(t, DRWANodeLocal, ClassOfDRWAError(marked), name)
	}
}

func TestDRWAErrorClassHookFailurePredicate(t *testing.T) {
	missing := core.NewGetNodeFromDBErrWithKey([]byte("k"), errors.New("missing"), "labelled synthetic store")
	for name, tc := range map[string]struct {
		err  error
		want bool
	}{
		"nil":                     {nil, false},
		"content":                 {errors.New("labelled synthetic content refusal"), false},
		"bare missing trie node":  {missing, false},
		"closing store":           {core.ErrDBIsClosed, false},
		"execution marker":        {ErrDRWAExecution, true},
		"public execution marker": {NewDRWAPublicError("refused", fmt.Errorf("x: %w", ErrDRWAExecution)), true},
		"validator set":           {ErrDRWAValidatorSetUnavailable, true},
		"pending":                 {DRWAWorkPending(nil), true},
		"marked store miss":       {DRWAStoreFault(missing), true},
	} {
		require.Equal(t, tc.want, IsDRWAHookFailure(tc.err), name)
	}
}

func TestDRWAErrorClassPropagationKeepsCauseAndClass(t *testing.T) {
	content := errors.New("committed refusal")
	refusal := errors.New("caller refusal")
	pending := DRWAWorkPending(content)
	missing := core.NewGetNodeFromDBErrWithKey([]byte("k"), errors.New("missing"), "store")

	// The flattening caller must not turn pending work or a local store
	// failure into its public refusal. A plain cause has no such authority.
	require.Same(t, pending, DRWAKeepClass(pending, refusal))
	marked := DRWAKeepClass(missing, refusal)
	require.ErrorIs(t, marked, missing)
	require.ErrorIs(t, marked, ErrDRWAExecution)
	require.Equal(t, DRWANodeLocal, ClassOfDRWAError(marked))
	require.NotErrorIs(t, marked, refusal)
	require.Same(t, refusal, DRWAKeepClass(content, refusal))
	require.Same(t, refusal, DRWAKeepClass(nil, refusal))

	// Optional nil causes do not alter the local class or introduce a cause.
	bare := DRWALocalRecordFault("cursor", nil, nil)
	require.ErrorIs(t, bare, ErrDRWAExecution)
	require.NotErrorIs(t, bare, content)
	joined := DRWAConfigFault("bound", nil, content)
	require.ErrorIs(t, joined, ErrDRWAExecution)
	require.ErrorIs(t, joined, content)
	require.Equal(t, DRWANodeLocal, ClassOfDRWAError(joined))

	// An already marked context failure is propagated as the same object.
	require.Same(t, marked, DRWAContextChanged(marked))
}
