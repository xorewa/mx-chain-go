//go:build drwa_op02_qualification

package processing

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/pubkeyConverter"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common/disabled"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	"github.com/multiversx/mx-chain-go/state"
	stateDisabled "github.com/multiversx/mx-chain-go/state/disabled"
	stateFactory "github.com/multiversx/mx-chain-go/state/factory"
	pruningDisabled "github.com/multiversx/mx-chain-go/state/storagePruningManager/disabled"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/trie"
	"github.com/stretchr/testify/require"
)

func TestQualOP02ColdAccountsReopensSelectedRootWithoutWrite(t *testing.T) {
	rootDir := t.TempDir()
	mar, hash := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	writer, _ := qualEvidenceNativeStorer(t, rootDir, dataRetriever.UserAccountsUnit, 0)
	writerArgs := storageMock.GetStorageManagerArgs()
	writerArgs.MainStorer, writerArgs.Marshalizer, writerArgs.Hasher = writer, mar, hash
	manager, err := trie.NewTrieStorageManager(writerArgs)
	require.NoError(t, err)
	main, err := trie.NewTrie(manager, mar, hash, flags, 5)
	require.NoError(t, err)
	collector := stateDisabled.NewDisabledStateAccessesCollector()
	creator, err := stateFactory.NewAccountCreator(stateFactory.ArgsAccountCreator{
		Hasher: hash, Marshaller: mar, EnableEpochsHandler: flags, StateAccessesCollector: collector})
	require.NoError(t, err)
	converter, err := pubkeyConverter.NewBech32PubkeyConverter(32, "erd")
	require.NoError(t, err)
	db, err := state.NewAccountsDB(state.ArgsAccountsDB{
		Trie: main, Hasher: hash, Marshaller: mar, AccountFactory: creator,
		StoragePruningManager: pruningDisabled.NewDisabledStoragePruningManager(),
		AddressConverter:      converter, SnapshotsManager: stateDisabled.NewDisabledSnapshotsManager(),
		StateAccessesCollector: collector})
	require.NoError(t, err)
	account, err := db.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue([]byte("fixture"), []byte("root")))
	require.NoError(t, db.SaveAccount(account))
	selected, err := db.Commit()
	require.NoError(t, err)
	require.NoError(t, db.Close())
	require.NoError(t, manager.Close())
	path := filepath.Join(rootDir, dataRetriever.UserAccountsUnit.String(), "0")
	before, err := os.ReadFile(filepath.Join(path, "CURRENT"))
	require.NoError(t, err)
	reader, err := openOP02ColdStorer(rootDir, map[uint32]string{0: path})
	require.NoError(t, err)
	cfg := &config.Config{StateTriesConfig: config.StateTriesConfig{MaxStateTrieLevelInMemory: 5},
		TrieStorageManagerConfig: config.TrieStorageManagerConfig{SnapshotsGoroutinesPerCore: 1, SnapshotsBufferLen: 1}}
	readDB, closeRead, err := op02ColdAccounts(reader, selected, mar, hash, flags, converter, cfg)
	require.NoError(t, err)
	require.NoError(t, readDB.VerifyDRWANetworkPlaneHeadProtection())
	actual, err := readDB.RootHash()
	require.NoError(t, err)
	require.True(t, bytes.Equal(selected, actual))
	current, err := readDB.GetExistingAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	value, _, err := current.(state.UserAccountHandler).RetrieveValue([]byte("fixture"))
	require.NoError(t, err)
	require.Equal(t, []byte("root"), value)
	tr, err := readDB.GetTrie(selected)
	require.NoError(t, err)
	accountPath, accountRaw, err := tr.GetProof(core.SystemAccountAddress)
	require.NoError(t, err)
	require.NotEmpty(t, accountPath)
	require.NotEmpty(t, accountRaw)
	valid, err := tr.VerifyProof(selected, core.SystemAccountAddress, accountPath)
	require.NoError(t, err)
	require.True(t, valid)
	proof, err := op02ColdPortableProof(readDB, mar, hash, selected, []byte("fixture"), 1<<16)
	require.NoError(t, err)
	require.Equal(t, selected, proof.Root)
	require.NotEmpty(t, proof.Account)
	require.NotEmpty(t, proof.Data)
	altered := bytes.Clone(proof.Account[0])
	altered[len(altered)-1] ^= 1
	broken := append([][]byte{altered}, proof.Account[1:]...)
	valid, err = tr.VerifyProof(selected, core.SystemAccountAddress, broken)
	require.True(t, err != nil || !valid, "mutated account path must not verify")
	flags.IsFlagEnabledInEpochCalled = func(core.EnableEpochFlag, uint32) bool { return true }
	chain, err := blockchain.NewBlockChain(disabled.NewAppStatusHandler())
	require.NoError(t, err)
	require.NoError(t, chain.SetGenesisHeader(&block.HeaderV3{ShardID: 0}))
	chain.SetGenesisHeaderHash(selected)
	hook, err := op02ColdHook(readDB, dataRetriever.NewChainStorer(), chain, converter,
		mar, hash, flags, 1, 0, func(uint32, uint64) bool { return true })
	require.NoError(t, err)
	timeSource, err := drwaHeaderTimeSource(hook, readDB)
	require.NoError(t, err)
	header := &block.HeaderV3{ShardID: 0, Epoch: 1, Nonce: 1, Round: 2, TimestampMs: 1000}
	install, end, err := hook.BeginDRWAHeaderEvaluationForHeader(header)
	require.NoError(t, err)
	require.NoError(t, install(header))
	context, err := timeSource.EvaluatedHeaderTimeContext()
	require.NoError(t, err)
	require.NotNil(t, context)
	end()
	require.NoError(t, hook.Close())
	_, err = op02ColdPortableProof(readDB, mar, hash, hash.Compute("foreign"), []byte("fixture"), 1<<16)
	require.ErrorIs(t, err, errOP02ColdCopy)
	_, err = op02ColdPortableProof(readDB, mar, hash, selected, []byte("fixture"), 1)
	require.ErrorIs(t, err, errOP02ColdCopy)
	require.NoError(t, closeRead())
	after, err := os.ReadFile(filepath.Join(path, "CURRENT"))
	require.NoError(t, err)
	require.Equal(t, before, after)
	_, _, err = op02ColdAccounts(nil, selected, mar, hash, flags, converter, cfg)
	require.ErrorIs(t, err, errOP02ColdCopy)
}
