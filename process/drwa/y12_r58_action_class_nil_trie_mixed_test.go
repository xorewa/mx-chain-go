package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/state"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func TestY12R58ActionClassNilTrieUsesAuthenticatedRoot(t *testing.T) {
	for _, tc := range []struct {
		name  string
		root  []byte
		class vm.DRWAErrorClass
	}{
		{"no data root is deterministic absence", nil, vm.DRWADeterministic},
		{"nonempty data root requires local trie", []byte("selected authenticated root"), vm.DRWANodeLocal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			account := &stateMock.StateUserAccountHandlerStub{
				GetRootHashCalled: func() []byte { return tc.root },
				RetrieveValueCalled: func([]byte) ([]byte, uint32, error) {
					return nil, 0, state.ErrNilTrie
				},
			}
			accounts := &stateMock.AccountsStub{GetExistingAccountCalled: func([]byte) (vmcommon.AccountHandler, error) {
				return account, nil
			}}
			_, err := CommittedActionClasses(accounts, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
			require.ErrorIs(t, err, ErrActionClasses)
			require.ErrorIs(t, err, state.ErrNilTrie)
			require.Equal(t, tc.class, vm.ClassOfDRWAError(err))
			if tc.class == vm.DRWANodeLocal {
				require.ErrorIs(t, err, vm.ErrDRWAExecution)
				require.True(t, vm.IsDRWAHookFailure(err))
			} else {
				require.NotErrorIs(t, err, vm.ErrDRWAExecution)
			}
		})
	}
}

func TestY12R58ActionClassMixedLocalDominatesPending(t *testing.T) {
	localCause := errors.New("selected local decoder cause")
	pendingCause := errors.New("selected pending decoder cause")
	local := vm.DRWALocalRecordFault("selected local decoder", localCause)
	pending := vm.DRWAWorkPending(pendingCause)
	err := actionClassCause(errors.Join(local, pending))
	require.ErrorIs(t, err, ErrActionClasses)
	require.ErrorIs(t, err, localCause)
	require.ErrorIs(t, err, pendingCause)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.NotErrorIs(t, err, vm.ErrDRWANativeWorkPending)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
}
