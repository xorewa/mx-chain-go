package processing

import (
	"bytes"
	"context"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	nativeBlock "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Independent validator test (SP2-59 V-4, not producer work). Synthetic
// fixtures only. At the genesis epoch, D3 makes the chain genesis the real
// captured own-role header. This test records what the existing persisted
// anchor does with that header, and whether the design's D1 source
// (readOriginalGenesisVector) and the anchor's source name the same bytes.
func TestValSP259V4PersistedAnchorAtGenesisEpoch(t *testing.T) {
	const shard = uint32(1)
	accounts := nativeHistoryTestAccounts(t, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b())
	t.Cleanup(func() { require.NoError(t, accounts.Close()) })
	records, retainedBytes, newRecordsPerEpoch := qualSP225NodeBudget()
	qualSP225PopulateGenesisStore(t, accounts, records, retainedBytes, newRecordsPerEpoch)
	pcf, _, _ := qualR31C1NativeHistoryFactoryOnAccounts(t, shard, accounts)
	owner := pcf.data.(*factoryMock.DataComponentsMock)
	chain := owner.Blockchain()
	service := owner.Storage.(*dataRetriever.ChainStorer)
	startup := pcf.drwaInitialProgrammeStartup
	pcf.coreData.(*factoryMock.CoreComponentsMock).PathHdl = &testscommon.PathManagerStub{
		DatabasePathCalled: func() string { return startup.OriginalDatabasePath },
	}
	mar, hash := pcf.coreData.InternalMarshalizer(), pcf.coreData.Hasher()
	pcf.coreData.(*factoryMock.CoreComponentsMock).EnableEpochsHandlerField = qualWindowTimeFlags()
	for _, unit := range []dataRetriever.UnitType{dataRetriever.GetHeadersDataUnit(shard), dataRetriever.GetHdrNonceHashDataUnit(shard)} {
		storer, _ := qualEvidenceNativeStorer(t, t.TempDir(), unit, 0)
		service.AddStorer(unit, storer)
	}
	service.SetEpochForPutOperation(0)

	captured := chain.GetGenesisHeader()
	require.NotEmpty(t, captured.GetRootHash(), "the original genesis has a real root")
	capturedRaw, err := mar.Marshal(captured)
	require.NoError(t, err)
	capturedHash := hash.Compute(string(capturedRaw))
	require.NoError(t, pcf.prepareGenesisBlock(map[uint32]data.HeaderHandler{shard: captured}))
	// Genesis epoch: the original role is the current shard.
	x10SeedSyntheticProvenance(t, pcf, captured, shard, 0, "valid")
	startup.Persisted = true
	validator, err := nativeBlock.NewHeaderValidator(nativeBlock.ArgsHeaderValidator{
		Hasher: hash, Marshalizer: mar, EnableEpochsHandler: pcf.coreData.EnableEpochsHandler(),
	})
	require.NoError(t, err)
	source := &drwaFinalityEvidence{marshaller: mar, hasher: hash}

	expected := drwaOriginalGenerationExpectation{
		recordSHA256: pcf.drwaPersistedProvenancePin, originalConfig: startup.PredecessorConfiguration,
		originalDatabasePath: startup.OriginalDatabasePath, chainID: pcf.coreData.ChainID(),
		shardCount: pcf.bootstrapComponents.ShardCoordinator().NumberOfShards(), shardID: shard,
		originalRole: shard, originalRoleBound: true, genesisNonce: pcf.genesisNonce, genesisRound: pcf.genesisRound,
	}
	headers, self, err := pcf.drwaIdentityOwner.currentUnit().readOriginalGenesisVector(expected, mar, hash)
	require.NoError(t, err)
	ownRaw, err := mar.Marshal(headers[shard])
	require.NoError(t, err)
	require.Equal(t, capturedRaw, ownRaw, "D1's own header is the captured original")
	require.Equal(t, capturedHash, self.hash)

	setGenesis := func(header data.HeaderHandler) {
		require.NoError(t, chain.SetGenesisHeader(header))
		raw, marshalErr := mar.Marshal(header)
		require.NoError(t, marshalErr)
		chain.SetGenesisHeaderHash(hash.Compute(string(raw)))
	}

	t.Run("control: rootless placeholder anchors to the captured own header", func(t *testing.T) {
		setGenesis(&block.Header{ShardID: shard, Nonce: pcf.genesisNonce, Round: pcf.genesisRound, Epoch: 0})
		history, historyErr := pcf.newPersistedNativeAcceptedHistory(source, validator)
		require.NoError(t, historyErr)
		require.NotNil(t, history)
		require.Equal(t, capturedRaw, history.genesis)
		require.Equal(t, capturedHash, history.genesisHash)
		require.Equal(t, ownRaw, history.genesis, "anchor source and D1 source are the same pinned bytes")
	})
	t.Run("D3: later-epoch constructor refuses captured own header", func(t *testing.T) {
		setGenesis(captured)
		history, historyErr := pcf.newPersistedNativeAcceptedHistory(source, validator)
		require.Nil(t, history)
		require.ErrorIs(t, historyErr, drwa.ErrFinalityImport)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(historyErr))
	})
	t.Run("D3: later-epoch constructor refuses another shard's header", func(t *testing.T) {
		setGenesis(headers[0])
		history, historyErr := pcf.newPersistedNativeAcceptedHistory(source, validator)
		require.Nil(t, history)
		require.ErrorIs(t, historyErr, drwa.ErrFinalityImport)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(historyErr))
	})
}

// The design's fail-closed claim for a nil history: every listed reader
// refuses with ErrFinalityImport and none panics. A refusal is checked with
// otherwise well-formed arguments so the nil history is the only cause.
func TestValSP259V4NilHistoryFailsClosed(t *testing.T) {
	e := &drwaFinalityEvidence{marshaller: &marshal.GogoProtoMarshalizer{}, hasher: blake2b.NewBlake2b()}
	binding := drwa.NativeInitialPlaneBinding{Shard: 1}
	header := &drwa.HeaderTimeContext{}
	verify := func([]byte, bool) error { return nil }

	require.Nil(t, e.bindSelectedHolderSuccessData(func([]byte, []byte, drwa.NativeHolderCanonicalHead, int) (drwa.NativeHolderSuccessRead, int, error) {
		return drwa.NativeHolderSuccessRead{}, 0, nil
	}), "431: no reader is bound")
	_, err := e.ReadNativeRetainedHolderAssociationData(header, []byte("key"), drwa.NativeHolderCanonicalHead{}, []byte("p"), []byte("r"))
	require.ErrorIs(t, err, drwa.ErrFinalityImport, "478")
	require.ErrorIs(t, e.VerifyNativeInitialOwnShardApplicability(header, binding, verify), drwa.ErrFinalityImport, "554")
	remaining := 0
	_, err = e.readSelectedNativeHistoryWalk(binding, nil, verify, func(data.HeaderHandler) error { return nil }, &remaining, selectedHistoryRefusal)
	require.ErrorIs(t, err, drwa.ErrFinalityImport, "722")
	_, _, err = e.persistedRegistryWindowSnapshot(1, bytes.Repeat([]byte{1}, 32))
	require.ErrorIs(t, err, drwa.ErrFinalityImport, "persisted registry window")
	_, _, err = e.ReadFinalizedRegistrationResult(context.Background(), drwa.RegistrationAckReferenceSnapshot{})
	require.Error(t, err, "finalized registration result")
	require.Error(t, e.VerifyNativeInitialPlaneHistory(drwa.NativeInitialPlaneBinding{Shard: core.MetachainShardId}), "initial plane history")
}
