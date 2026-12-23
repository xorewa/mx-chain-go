package processing_test

import (
	"bytes"
	"encoding/binary"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	processing "github.com/multiversx/mx-chain-go/factory/processing"
	stateComp "github.com/multiversx/mx-chain-go/factory/state"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	componentsMock "github.com/multiversx/mx-chain-go/testscommon/components"
	factoryMock "github.com/multiversx/mx-chain-go/testscommon/factory"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/stretchr/testify/require"
)

func TestQualX60RetainedProtectedCheckpointsPhysicalStartup(t *testing.T) {
	dir := t.TempDir()
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	service := dataRetriever.NewChainStorer()
	for unit, name := range map[dataRetriever.UnitType]string{
		dataRetriever.UserAccountsUnit: "users", dataRetriever.PeerAccountsUnit: "peers",
		dataRetriever.BlockHeaderUnit: "headers", dataRetriever.ExecutionResultsUnit: "results",
	} {
		service.AddStorer(unit, integrationtests.CreateStorer(filepath.Join(dir, name)))
	}
	pins, err := processing.OpenDRWAFinalityEvidenceRetention(service, dir,
		config.DBConfig{MaxBatchSize: 1, BatchDelaySeconds: 1, MaxOpenFiles: 10}, hasher.Size(),
		config.DRWAInitialProgrammeLimits{RecordBytes: 256, AggregateBytes: 4096}, true)
	require.NoError(t, err)
	const epoch = uint32(1)
	header := &block.HeaderV3{ShardID: 0, Epoch: epoch, Nonce: 1, Round: 1, LastExecutionResult: &block.ExecutionResultInfo{}}
	headerRaw, err := mar.Marshal(header)
	require.NoError(t, err)
	hash := hasher.Compute(string(headerRaw))
	resultRaw, err := mar.Marshal(&block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: hash, HeaderNonce: 1, HeaderRound: 1, HeaderEpoch: epoch, RootHash: common.EmptyTrieHash,
	}})
	require.NoError(t, err)
	consumer := hasher.Compute("physical retained checkpoint class")
	claim, err := pins.RetainProtectedCheckpoint(mar, hasher, 0, headerRaw, resultRaw, consumer)
	require.NoError(t, err)
	require.Equal(t, common.EmptyTrieHash, claim.Root)
	require.NoError(t, service.Put(dataRetriever.BlockHeaderUnit, hash, headerRaw))
	require.NoError(t, service.Put(dataRetriever.ExecutionResultsUnit, hash, resultRaw))
	nativeCore := factoryMock.NewCoreComponentsHolderStubFromRealComponent(componentsMock.GetCoreComponents())
	nativeCore.InternalMarshalizerCalled = func() marshal.Marshalizer { return mar }
	args := componentsMock.GetStateFactoryArgs(nativeCore, componentsMock.GetStatusCoreComponents())
	args.StorageService = service
	args.Config.StateTriesConfig.SnapshotsEnabled = false
	args.Config.StateTriesConfig.AccountsStatePruningEnabled = false
	args.Config.StateTriesConfig.PeerStatePruningEnabled = false
	args.ChainHandler = &testscommon.ChainHandlerStub{}
	source := func() ([]processing.ProtectedCheckpointClaim, error) {
		return pins.NativeProtectedCheckpointClaims(mar, hasher, 0)
	}
	nativeClaims, err := source()
	require.NoError(t, err)
	require.Equal(t, []processing.ProtectedCheckpointClaim{claim}, nativeClaims)
	input, err := pins.NativeProtectedChildStartup(service, source, mar, hasher, 0, 4096, 32, 3, 2, 2048)
	require.NoError(t, err)
	_, err = pins.NativeProtectedChildStartup(dataRetriever.NewChainStorer(), source,
		mar, hasher, 0, 4096, 32, 3, 2, 2048)
	require.ErrorIs(t, err, drwa.ErrFinalityImport, "a different native storage service cannot bind this owner")
	alternate := dataRetriever.NewChainStorer()
	alternate.AddStorer(dataRetriever.DRWAFinalityEvidenceRetentionUnit, testscommon.CreateMemUnit())
	t.Cleanup(func() { require.NoError(t, alternate.CloseAll()) })
	foreign, err := pins.NativeProtectedChildStartup(alternate, source, mar, hasher, 0, 4096, 32, 3, 2, 2048)
	require.Nil(t, foreign)
	require.ErrorIs(t, err, drwa.ErrFinalityImport,
		"a present but different durable store cannot bind this retained owner")
	_, err = pins.NativeProtectedChildStartup(service, nil, mar, hasher, 0, 4096, 32, 3, 2, 2048)
	require.ErrorIs(t, err, drwa.ErrFinalityImport, "the complete authenticated source cannot be omitted")
	_, err = input.OpenCheckpoints(dataRetriever.NewChainStorer(), nil)
	require.ErrorIs(t, err, drwa.ErrFinalityImport, "the factory cannot swap storage after construction")
	args.ProtectedChildStartup = input
	factory, err := stateComp.NewStateComponentsFactory(args)
	require.NoError(t, err)
	managed, err := stateComp.NewManagedStateComponents(factory)
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, managed.Close())
		require.NoError(t, service.CloseAll())
	})
	require.NoError(t, managed.Create())
	for _, adapter := range []state.AccountsAdapter{managed.AccountsAdapter(), managed.AccountsAdapterProposal()} {
		physicalRoot, rootErr := adapter.RootHash()
		require.NoError(t, rootErr)
		require.Equal(t, common.EmptyTrieHash, physicalRoot)
		resolver := adapter.(*state.AccountsDB).ProtectedChildResolver()
		require.NotNil(t, resolver)
		refs, resolveErr := resolver(holders.NewRootHashHolder(common.EmptyTrieHash, core.OptionalUint32{Value: epoch, HasValue: true}))
		require.NoError(t, resolveErr)
		require.Empty(t, refs)
	}
	// Commit an actual protected child in the native trie, then retain the
	// successor's exact V3 header/result before resolving either adapter.
	// This exercises physical child verification, not just an empty trie.
	writer := managed.AccountsAdapter().(*state.AccountsDB)
	frame := func(fields ...[]byte) []byte {
		var out []byte
		for _, field := range fields {
			out = append(out, 0x0a)
			out = binary.AppendUvarint(out, uint64(len(field)))
			out = append(out, field...)
		}
		return out
	}
	token := []byte("POSI-abcdef")
	key := append([]byte(core.ProtectedKeyPrefix+"DRWA@positions@"), frame(token)...)
	position := func(root []byte, quantity byte) []byte {
		var amount []byte
		if quantity != 0 {
			amount = []byte{quantity}
		}
		return frame([]byte{0, 0, 0, 1}, token, binary.BigEndian.AppendUint32(nil, uint32(core.Fungible)),
			[]byte{1}, root, amount, make([]byte, 8))
	}
	before := position(common.EmptyTrieHash, 0)
	decoder, err := drwa.NewSupplyPositionRootDecoder(mar, hasher, 4096, 32)
	require.NoError(t, err)
	initialChildRoot, err := decoder(core.SystemAccountAddress, key, before)
	require.NoError(t, err)
	require.Equal(t, common.EmptyTrieHash, initialChildRoot)
	account, err := writer.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(key, before))
	require.NoError(t, writer.SaveAccount(account))
	_, err = writer.Commit()
	require.NoError(t, err)
	leaf := core.TrieData{Key: []byte("physical-child-leaf"), Value: []byte("retained"), Version: core.AutoBalanceEnabled}
	var childRoot []byte
	successor, err := writer.StageDerivedProtectedChildTrie(core.SystemAccountAddress, key, before, [][]byte{leaf.Key},
		func(current []core.TrieData) ([]core.TrieData, error) {
			require.Len(t, current, 1)
			require.Empty(t, current[0].Value)
			return []core.TrieData{leaf}, nil
		}, func(root []byte) ([]byte, error) {
			childRoot = bytes.Clone(root)
			next := position(root, 1)
			decodedRoot, decodeErr := decoder(core.SystemAccountAddress, key, next)
			require.NoError(t, decodeErr)
			require.Equal(t, root, decodedRoot)
			return next, nil
		})
	require.NoError(t, err)
	require.Equal(t, position(childRoot, 1), successor)
	mainRoot, err := writer.Commit()
	require.NoError(t, err)
	secondHeaderRaw, err := mar.Marshal(&block.HeaderV3{ShardID: 0, Epoch: epoch + 1, Nonce: 2, Round: 2,
		LastExecutionResult: &block.ExecutionResultInfo{}})
	require.NoError(t, err)
	secondHash := hasher.Compute(string(secondHeaderRaw))
	secondResultRaw, err := mar.Marshal(&block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: secondHash, HeaderNonce: 2, HeaderRound: 2, HeaderEpoch: epoch + 1, RootHash: mainRoot,
	}})
	require.NoError(t, err)
	secondConsumer := hasher.Compute("physical child live checkpoint class")
	secondClaim, err := pins.RetainProtectedCheckpoint(mar, hasher, 0, secondHeaderRaw, secondResultRaw, secondConsumer)
	require.NoError(t, err)
	nativeClaims, err = source()
	require.NoError(t, err)
	require.Len(t, nativeClaims, 2)
	require.Contains(t, nativeClaims, secondClaim)
	for _, adapter := range []state.AccountsAdapter{managed.AccountsAdapter(), managed.AccountsAdapterProposal()} {
		resolver := adapter.(*state.AccountsDB).ProtectedChildResolver()
		refs, resolveErr := resolver(holders.NewRootHashHolder(mainRoot,
			core.OptionalUint32{Value: epoch + 1, HasValue: true}))
		require.NoError(t, resolveErr)
		require.Len(t, refs, 1)
		require.Equal(t, childRoot, refs[0].RootHash())
		require.NoError(t, refs[0].Verify())
	}
	require.NoError(t, pins.ReleaseProtectedCheckpoint(0, hash, consumer))
	require.NoError(t, pins.ReleaseProtectedCheckpoint(0, secondHash, secondConsumer))
	_, err = source()
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	_, err = managed.AccountsAdapter().(*state.AccountsDB).ProtectedChildResolver()(holders.NewRootHashHolder(
		common.EmptyTrieHash, core.OptionalUint32{Value: epoch, HasValue: true}))
	require.Error(t, err, "an irreversible class release removes the locator's retained membership")
}
