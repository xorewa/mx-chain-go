package processing

import (
	"bytes"
	"fmt"
	"path/filepath"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/config"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/multiversx/mx-chain-go/testscommon"
	dataMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
)

// G02.03/G32.04/G34.04: instantiate the production shard and metachain VM
// factories with their established component fixture, real persistent cache
// configuration, new pools and two actual ordinary account code identities.
// Stored compiler-output bytes are labelled inert test data; no VM code or
// regulated effect is executed and no native network restart is claimed.
func TestQualR38SP220FactoryCompiledCacheGenerations(t *testing.T) {
	for _, shard := range []uint32{0, core.MetachainShardId} {
		for _, configured := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d/configured=%t", shard, configured), func(t *testing.T) {
				user := integrationtests.CreateInMemoryShardAccountsDB()
				t.Cleanup(func() { require.NoError(t, user.Close()) })
				peer := integrationtests.CreateInMemoryShardAccountsDB()
				t.Cleanup(func() { require.NoError(t, peer.Close()) })
				codes := [][]byte{[]byte("ordinary opaque code A"), []byte("ordinary opaque code B")}
				hashes := make([][]byte, len(codes))
				addresses := make([][]byte, len(codes))
				for i, code := range codes {
					addr := bytes.Repeat([]byte{byte(i + 1)}, 32)
					clear(addr[:8])
					addresses[i] = addr
					account, err := user.LoadAccount(addr)
					require.NoError(t, err)
					u := account.(state.UserAccountHandler)
					u.SetCode(code)
					require.NoError(t, user.SaveAccount(u))
					hashes[i] = bytes.Clone(u.GetCodeHash())
					require.NotEmpty(t, hashes[i])
				}
				require.NotEqual(t, hashes[0], hashes[1])
				root, err := user.Commit()
				require.NoError(t, err)
				peerRoot, err := peer.RootHash()
				require.NoError(t, err)
				dir := t.TempDir()
				open := func() (*hooks.BlockChainHookImpl, storage.Cacher) {
					pcf := qualSP225Factory(t, shard, configured, user, peer)
					pcf.flagsConfig.WorkingDir = dir
					pcf.config.SmartContractsStorage = config.StorageConfig{
						Cache: config.CacheConfig{Capacity: 10, Type: string(storageunit.LRUCache)},
						DB: config.DBConfig{FilePath: "compiled", Type: string(storageunit.LvlDBSerial), BatchDelaySeconds: 1,
							MaxBatchSize: 1, MaxOpenFiles: 10},
					}
					pool, err := storageunit.NewCache(storageunit.CacheConfig{Type: storageunit.LRUCache, Capacity: 10, Shards: 1})
					require.NoError(t, err)
					pcf.data.(*factoryMock.DataComponentsMock).DataPool = &dataMock.PoolsHolderStub{SmartContractsCalled: func() storage.Cacher { return pool }}
					builtins := vmBuiltins.NewBuiltInFunctionContainer()
					nft, global := &testscommon.SimpleNFTStorageHandlerStub{}, &testscommon.ESDTGlobalSettingsHandlerStub{}
					var fac process.VirtualMachinesContainerFactory
					if shard == core.MetachainShardId {
						enabledAt, err := pcf.drwaHeaderTimeEnabledAt()
						require.NoError(t, err)
						fac, err = pcf.createVMFactoryMeta(user, peer, builtins, pcf.config.SmartContractsStorage, nft, global, &testscommon.EpochStartTriggerStub{}, enabledAt)
						require.NoError(t, err)
					} else {
						fac, err = pcf.createVMFactoryShard(user, &testscommon.MissingTrieNodesNotifierStub{}, builtins, &testscommon.ESDTTransferParserStub{}, &sync.RWMutex{},
							pcf.config.SmartContractsStorage, nft, global, &testscommon.EpochStartTriggerStub{})
						require.NoError(t, err)
					}
					hook := fac.BlockChainHookImpl().(*hooks.BlockChainHookImpl)
					require.Same(t, user, hook.GetAccountsAdapter())
					require.DirExists(t, filepath.Join(dir, "compiledSCStorage", "compiled"))
					require.Zero(t, pool.Len())
					return hook, pool
				}
				read := func(hook *hooks.BlockChainHookImpl, hash, want []byte) {
					t.Helper()
					found, value := hook.GetCompiledCode(hash)
					require.Equal(t, want != nil, found)
					require.Equal(t, want, value)
				}
				first, pool := open()
				generation := [][]byte{[]byte("synthetic cache generation A"), []byte("synthetic cache generation B")}
				for i, hash := range hashes {
					read(first, hash, nil)
					first.SaveCompiledCode(hash, generation[i])
				}
				require.Equal(t, 2, pool.Len())
				pool.Clear()
				for i, hash := range hashes {
					read(first, hash, generation[i])
				}
				require.NoError(t, first.Close())
				second, secondPool := open()
				defer func() { require.NoError(t, second.Close()) }()
				for _, hash := range hashes {
					read(second, hash, nil)
				}
				next := []byte("synthetic next generation A")
				second.SaveCompiledCode(hashes[0], next)
				secondPool.Clear()
				read(second, hashes[0], next)
				read(second, hashes[1], nil)
				// Deleting one account's compiled generation must not evict or
				// resurrect another account's persisted generation. Check on a
				// pool miss so the persistent owner, not only the LRU, is read.
				second.SaveCompiledCode(hashes[1], generation[1])
				second.DeleteCompiledCode(hashes[0])
				secondPool.Clear()
				read(second, hashes[0], nil)
				read(second, hashes[1], generation[1])
				second.ClearCompiledCodes()
				for _, hash := range hashes {
					read(second, hash, nil)
				}
				secondPool.Clear()
				for _, hash := range hashes {
					read(second, hash, nil)
				}
				for i, addr := range addresses {
					account, err := user.GetExistingAccount(addr)
					require.NoError(t, err)
					require.Equal(t, hashes[i], account.(state.UserAccountHandler).GetCodeHash())
					require.Equal(t, codes[i], user.GetCode(hashes[i]))
				}
				after, err := user.RootHash()
				require.NoError(t, err)
				require.Equal(t, root, after)
				peerAfter, err := peer.RootHash()
				require.NoError(t, err)
				require.Equal(t, peerRoot, peerAfter)
				require.Zero(t, user.JournalLen())
				require.Zero(t, peer.JournalLen())
			})
		}
	}
}
