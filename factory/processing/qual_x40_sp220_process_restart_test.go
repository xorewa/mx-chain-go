package processing_test

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/factory"
	"github.com/multiversx/mx-chain-go/factory/mock"
	processComp "github.com/multiversx/mx-chain-go/factory/processing"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/multiversx/mx-chain-go/testscommon/components"
	"github.com/stretchr/testify/require"
)

// This is the installed process lifecycle, rather than a direct VM factory
// recreation. A new ProcessComponentsFactory and ManagedProcessComponents
// create the processing VM; Close retires its hook and compiled store. The
// second process factory has a fresh data pool and the same authenticated
// account state, as on a process-component restart within one node.
func TestQualX40SP220ProcessFactoryCompiledCacheRestart(t *testing.T) {
	coordinator := mock.NewMultiShardsCoordinatorMock(2)
	args := components.GetProcessComponentsFactoryArgs(coordinator)
	for _, part := range []any{args.BootstrapComponents, args.StatusComponents, args.StatusCoreComponents,
		args.State, args.Data, args.Network, args.Crypto, args.CoreData} {
		part := part
		t.Cleanup(func() {
			if closer, ok := part.(interface{ Close() error }); ok {
				require.NoError(t, closer.Close())
			}
		})
	}
	args.FlagsConfig.WorkingDir = t.TempDir()
	args.Config.SmartContractsStorage = config.StorageConfig{
		Cache: config.CacheConfig{Capacity: 10, Type: string(storageunit.LRUCache)},
		DB: config.DBConfig{FilePath: "compiled", Type: string(storageunit.LvlDBSerial), BatchDelaySeconds: 1,
			MaxBatchSize: 1, MaxOpenFiles: 10},
	}

	accounts := args.State.AccountsAdapter()
	addresses := [][]byte{bytes.Repeat([]byte{0x41}, 32), bytes.Repeat([]byte{0x42}, 32)}
	codes := [][]byte{[]byte("ordinary account A code"), []byte("ordinary account B code")}
	hashes := make([][]byte, len(addresses))
	for i, address := range addresses {
		loaded, err := accounts.LoadAccount(address)
		require.NoError(t, err)
		user := loaded.(state.UserAccountHandler)
		user.SetCode(codes[i])
		require.NoError(t, accounts.SaveAccount(user))
		hashes[i] = bytes.Clone(user.GetCodeHash())
		require.NotEmpty(t, hashes[i])
	}
	_, err := accounts.Commit()
	require.NoError(t, err)
	require.NotEqual(t, hashes[0], hashes[1])

	open := func() (factory.ProcessComponentsHandler, *hooks.BlockChainHookImpl) {
		t.Helper()
		factory, createErr := processComp.NewProcessComponentsFactory(args)
		require.NoError(t, createErr)
		managed, createErr := processComp.NewManagedProcessComponents(factory)
		require.NoError(t, createErr)
		require.NoError(t, managed.Create())
		hook, ok := managed.BlockchainHook().(*hooks.BlockChainHookImpl)
		require.True(t, ok)
		require.Same(t, accounts, hook.GetAccountsAdapter())
		require.DirExists(t, filepath.Join(args.FlagsConfig.WorkingDir, "compiledSCStorage", "compiled"))
		return managed, hook
	}
	read := func(hook *hooks.BlockChainHookImpl, hash, want []byte) {
		t.Helper()
		found, got := hook.GetCompiledCode(hash)
		require.Equal(t, want != nil, found)
		require.Equal(t, want, got)
	}

	first, firstHook := open()
	firstPool := args.Data.Datapool().SmartContracts()
	for i, hash := range hashes {
		read(firstHook, hash, nil)
		firstHook.SaveCompiledCode(hash, []byte{byte(i + 1)})
	}
	firstPool.Clear()
	for i, hash := range hashes {
		read(firstHook, hash, []byte{byte(i + 1)})
	}
	require.NoError(t, first.Close())
	require.Nil(t, first.BlockchainHook())
	require.NoError(t, args.Network.(interface{ Close() error }).Close())
	require.NoError(t, args.Data.(interface{ Close() error }).Close())

	// Reconstruct the node support components so no request topic, compiled
	// pool or hook from the first process instance can be reused. Keep the
	// committed account state, which is the process restart input.
	nextCoordinator := mock.NewMultiShardsCoordinatorMock(2)
	nextCore := components.GetCoreComponents()
	nextCrypto := components.GetCryptoComponents(nextCore)
	nextNetwork := components.GetNetworkComponents(nextCrypto)
	nextData := components.GetDataComponents(nextCore, nextCoordinator)
	next := components.GetProcessArgs(nextCoordinator, nextCore, nextData, nextCrypto, args.State, nextNetwork)
	for _, part := range []any{next.BootstrapComponents, next.StatusComponents, next.StatusCoreComponents,
		next.Data, next.Network, next.Crypto, next.CoreData} {
		part := part
		t.Cleanup(func() {
			if closer, ok := part.(interface{ Close() error }); ok {
				require.NoError(t, closer.Close())
			}
		})
	}
	next.FlagsConfig.WorkingDir = args.FlagsConfig.WorkingDir
	next.Config.SmartContractsStorage = args.Config.SmartContractsStorage
	args = next
	secondPool := args.Data.Datapool().SmartContracts()
	require.NotSame(t, firstPool, secondPool)
	require.Zero(t, secondPool.Len())
	second, secondHook := open()
	t.Cleanup(func() { require.NoError(t, second.Close()) })
	for _, hash := range hashes {
		read(secondHook, hash, nil)
	}
	secondHook.SaveCompiledCode(hashes[0], []byte("new generation A"))
	secondHook.SaveCompiledCode(hashes[1], []byte("new generation B"))
	secondPool.Clear()
	read(secondHook, hashes[0], []byte("new generation A"))
	read(secondHook, hashes[1], []byte("new generation B"))
	secondHook.DeleteCompiledCode(hashes[0])
	secondPool.Clear()
	read(secondHook, hashes[0], nil)
	read(secondHook, hashes[1], []byte("new generation B"))
	secondHook.ClearCompiledCodes()
	for _, hash := range hashes {
		read(secondHook, hash, nil)
	}
	secondPool.Clear()
	for _, hash := range hashes {
		read(secondHook, hash, nil)
	}
	for i, address := range addresses {
		loaded, getErr := accounts.GetExistingAccount(address)
		require.NoError(t, getErr)
		require.Equal(t, hashes[i], loaded.(state.UserAccountHandler).GetCodeHash())
		require.Equal(t, codes[i], accounts.GetCode(hashes[i]))
	}
	require.Zero(t, accounts.JournalLen())
}
