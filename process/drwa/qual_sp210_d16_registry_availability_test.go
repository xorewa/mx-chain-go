package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func TestQualD16OrdinaryCanonicalRegistryAvailability(t *testing.T) {
	// This detached account fixture is a read-only aggregate source. It
	// does not initialize genesis, create a token or open a native store.
	root := bytes.Repeat([]byte{3}, 32)
	require.Nil(t, D16CanonicalRegistryInventory(nil, root))
	backend := &stateMock.AccountsStub{
		RootHashCalled: func() ([]byte, error) { return root, nil },
	}
	require.Nil(t, D16CanonicalRegistryInventory(backend, common.EmptyTrieHash))
	backend.RootHashCalled = func() ([]byte, error) { return nil, errors.New("root not yet available") }
	require.Nil(t, D16CanonicalRegistryInventory(backend, root))
	backend.RootHashCalled = func() ([]byte, error) { return root, nil }
	backend.GetExistingAccountCalled = func([]byte) (vmcommon.AccountHandler, error) {
		return nil, state.ErrAccNotFound
	}
	require.Nil(t, D16CanonicalRegistryInventory(backend, root))

	var number *uint64
	user := &stateMock.UserAccountStub{Address: core.SystemAccountAddress, RetrieveValueCalled: func(key []byte) ([]byte, uint32, error) {
		require.Equal(t, []byte(registryCountKey), key)
		if number == nil {
			return nil, 0, errors.New("owner count not yet available")
		}
		return binary.BigEndian.AppendUint64(nil, *number), 0, nil
	}}
	backend.GetExistingAccountCalled = func(address []byte) (vmcommon.AccountHandler, error) {
		require.Equal(t, core.SystemAccountAddress, address)
		return user, nil
	}
	require.Nil(t, D16CanonicalRegistryInventory(backend, root))
	one := uint64(1)
	number = &one
	require.Nil(t, D16CanonicalRegistryInventory(backend, root), "a populated owner count is not the complete creation-property inventory")

	zero := uint64(0)
	number = &zero
	scope := D16CanonicalRegistryInventory(backend, root)
	require.Len(t, scope, 1)
	require.Equal(t, "native_registered_regulated_token_property_subjects", scope[0].Scope)
	require.Equal(t, core.MetachainShardId, scope[0].ShardID)
	require.Equal(t, "canonical_meta_root", scope[0].RootField)
	require.Equal(t, uint64(0), *scope[0].Count.Count)
	require.True(t, scope[0].Complete)

	// The report requires two successful reads from the same available
	// root source. An ordinary I/O failure on the second read is unknown.
	reads := 0
	backend.RootHashCalled = func() ([]byte, error) {
		reads++
		if reads == 2 {
			return nil, errors.New("root unavailable during report")
		}
		return root, nil
	}
	require.Nil(t, D16CanonicalRegistryInventory(backend, root))
	require.Equal(t, 2, reads)
}
