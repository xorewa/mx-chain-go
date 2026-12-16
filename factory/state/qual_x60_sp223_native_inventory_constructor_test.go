package state

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	factoryErrors "github.com/multiversx/mx-chain-go/errors"
	"github.com/multiversx/mx-chain-go/state"
	epochMock "github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	factoryMock "github.com/multiversx/mx-chain-go/testscommon/factory"
	trieMock "github.com/multiversx/mx-chain-go/testscommon/trie"
	"github.com/stretchr/testify/require"
)

func TestQualX60SP223NativeInventoryConstructorErrorChain(t *testing.T) {
	opened := false
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	handler := epochMock.NewEnableEpochsHandlerStub()
	handler.IsFlagDefinedCalled = func(core.EnableEpochFlag) bool { return false }
	scf := &stateComponentsFactory{
		core: &factoryMock.CoreComponentsHolderStub{
			InternalMarshalizerCalled: func() marshal.Marshalizer { return mar },
			HasherCalled:              func() hashing.Hasher { return hasher },
			EnableEpochsHandlerCalled: func() common.EnableEpochsHandler { return handler },
		},
		protectedChildStartup: &ProtectedChildStartup{
			RecordBytes: 4096, AmountBytes: 32, MaxLocators: 3, MaxCheckpoints: 2,
			MaxBytes: 2048, NativeInventory: true,
			OpenCheckpoints: func(_ dataRetriever.StorageService, _ common.Trie) (*state.ProtectedChildCheckpoints, error) {
				opened = true
				return &state.ProtectedChildCheckpoints{
					Retained:    func() ([]common.RootHashHolder, error) { return nil, errors.New("unavailable") },
					MaxLocators: 3, MaxCheckpoints: 2, MaxBytes: 2048,
				}, nil
			},
		},
	}
	root, checkpoints, err := scf.composeProtectedChildStartup(&trieMock.TrieStub{})
	require.True(t, opened, "the native checkpoint owner must be opened before this refusal")
	require.ErrorIs(t, err, factoryErrors.ErrAccountsAdapterCreation)
	require.ErrorIs(t, err, core.ErrInvalidEnableEpochsHandler)
	require.Nil(t, root)
	require.Nil(t, checkpoints)
}
