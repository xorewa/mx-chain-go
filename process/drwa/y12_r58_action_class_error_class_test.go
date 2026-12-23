package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func TestY12R58ActionClassDecoderKeepsErrorClass(t *testing.T) {
	codec := sp238CEBCodec(t)
	valid, err := encodeActionClasses(codec, sp238TestClasses())
	require.NoError(t, err)
	_, err = decodeActionClasses(codec, valid)
	require.NoError(t, err)

	_, err = decodeActionClasses(codec, []byte("malformed parameter"))
	require.ErrorIs(t, err, ErrActionClasses)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))

	beforeRoot, err := codec.state.accounts.RootHash()
	require.NoError(t, err)
	beforeJournal := codec.state.accounts.JournalLen()
	real := &marshal.GogoProtoMarshalizer{}
	cause := errors.New("selected local decoder fault")
	local := vm.DRWALocalRecordFault("selected action class decoder", cause)
	decodeCalls := 0
	codec.marshaller = &mock.MarshalizerStub{
		MarshalCalled: real.Marshal,
		UnmarshalCalled: func(obj interface{}, data []byte) error {
			decodeCalls++
			if decodeCalls == 2 {
				return local
			}
			return real.Unmarshal(obj, data)
		},
	}
	_, err = decodeActionClasses(codec, valid)
	require.Equal(t, 2, decodeCalls, "the inner native decoder must be reached")
	require.ErrorIs(t, err, ErrActionClasses)
	root, rootErr := codec.state.accounts.RootHash()
	require.NoError(t, rootErr)
	require.Equal(t, beforeRoot, root)
	require.Equal(t, beforeJournal, codec.state.accounts.JournalLen())
	require.ErrorIs(t, err, cause)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.True(t, vm.IsDRWAHookFailure(err))
}

func TestY12R58CommittedActionClassStoreReadIsNodeLocal(t *testing.T) {
	for _, tc := range []struct {
		name     string
		accounts *state.AccountsStub
	}{
		{"account read", &state.AccountsStub{GetExistingAccountCalled: func([]byte) (vmcommon.AccountHandler, error) {
			return nil, core.ErrDBIsClosed
		}}},
		{"value read", &state.AccountsStub{GetExistingAccountCalled: func([]byte) (vmcommon.AccountHandler, error) {
			return &state.StateUserAccountHandlerStub{RetrieveValueCalled: func([]byte) ([]byte, uint32, error) {
				return nil, 0, core.ErrDBIsClosed
			}}, nil
		}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := CommittedActionClasses(tc.accounts, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
			require.ErrorIs(t, err, ErrActionClasses)
			require.ErrorIs(t, err, core.ErrDBIsClosed)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
			require.True(t, vm.IsDRWAHookFailure(err), "a closing local store must fail the block")
		})
	}
}
