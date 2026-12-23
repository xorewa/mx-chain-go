package drwa

import (
	"errors"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// C17 R58: a mixed action-class source whose local half is this node's
// missing trie node keeps that node's typed diagnostic (key and store) and
// its text through the local stop, while the pending retry marker is hidden.
func TestC17R58ActionClassMixedSourceKeepsTypedStoreCause(t *testing.T) {
	missingKey := []byte("selected missing action class node")
	storeCause := errors.New("selected action class store read")
	missing := core.NewGetNodeFromDBErrWithKey(missingKey, storeCause, "selected action class trie")
	pendingCause := errors.New("selected action class pending source")
	source := errors.Join(vm.DRWAStoreFault(missing), vm.DRWAWorkPending(pendingCause))
	require.Equal(t, vm.DRWAPending, vm.ClassOfDRWAError(source), "the unjoined source must be the mixed pending case")

	got := actionClassCause(source)
	require.ErrorIs(t, got, ErrActionClasses)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(got))
	require.ErrorIs(t, got, vm.ErrDRWAExecution)
	require.NotErrorIs(t, got, vm.ErrDRWANativeWorkPending)
	// The upstream missing-node error keeps its store cause as text only
	// (it has no Unwrap); its key and store identity are reached through As.
	require.ErrorIs(t, got, pendingCause)

	var handler core.GetNodeFromDbErrHandler
	require.True(t, errors.As(got, &handler), "the missing trie node must stay reachable through the mixed diagnostic")
	require.Equal(t, missingKey, handler.GetKey())
	require.Equal(t, "selected action class trie", handler.GetIdentifier())
	var unrelated *drwaC17UnrelatedError
	require.False(t, errors.As(got, &unrelated), "the diagnostic must not invent a cause the source never carried")

	message := got.Error()
	require.True(t, strings.Contains(message, ErrActionClasses.Error()), message)
	require.True(t, strings.Contains(message, "mixed action class source"), message)
	require.True(t, strings.Contains(message, missing.Error()), message)
	require.True(t, strings.Contains(message, storeCause.Error()), message)
	require.True(t, strings.Contains(message, pendingCause.Error()), message)
	require.True(t, core.IsGetNodeFromDBError(got), "the upstream missing-node text must survive the local stop")
}

// C17 R58: the incoming native source join hides only the pending retry
// marker. Its diagnostic still prints the pending source exactly, on either
// side of the join, next to the dominating local fault.
func TestC17R58IncomingSourceJoinKeepsPendingDiagnosticText(t *testing.T) {
	localCause := errors.New("selected incoming local source failed")
	pendingCause := errors.New("selected incoming source pending")
	local := vm.DRWALocalRecordFault("selected incoming local source", localCause)
	pending := vm.DRWAWorkPending(pendingCause)
	for _, sources := range [][2]error{{local, pending}, {pending, local}} {
		got := joinIncomingNativeSources(sources[0], sources[1])
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(got))
		require.NotErrorIs(t, got, vm.ErrDRWANativeWorkPending)
		message := got.Error()
		require.True(t, strings.Contains(message, pending.Error()), message)
		require.True(t, strings.Contains(message, local.Error()), message)
		lines := strings.Split(message, "\n")
		require.Contains(t, lines, pending.Error(), "the pending diagnostic must print the source text unchanged")
	}
}

type drwaC17UnrelatedError struct{}

func (*drwaC17UnrelatedError) Error() string { return "unrelated" }
