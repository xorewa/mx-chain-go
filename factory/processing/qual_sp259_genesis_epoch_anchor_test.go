package processing

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/outport"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	nativeBlock "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/genesisMocks"
	"github.com/multiversx/mx-chain-go/testscommon/mainFactoryMocks"
	outportStub "github.com/multiversx/mx-chain-go/testscommon/outport"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// D8 (V-4): the genesis-epoch anchor accepts exactly the pinned capture's
// own-role header as chain genesis, and history reads are then anchored to
// it. Fixture as in the validator's TestValSP259V4PersistedAnchorAtGenesisEpoch
// (val_sp259_v4_anchor_test.go, which keeps the existing later-epoch rule's
// results). Synthetic data only.
func TestQualSP259GenesisEpochAnchorRule(t *testing.T) {
	const shard = uint32(1)
	accountsDB := nativeHistoryTestAccounts(t, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b())
	t.Cleanup(func() { require.NoError(t, accountsDB.Close()) })
	records, retainedBytes, newRecordsPerEpoch := qualSP225NodeBudget()
	qualSP225PopulateGenesisStore(t, accountsDB, records, retainedBytes, newRecordsPerEpoch)
	pcf, _, _ := qualR31C1NativeHistoryFactoryOnAccounts(t, shard, accountsDB)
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
	capturedRaw, err := mar.Marshal(captured)
	require.NoError(t, err)
	capturedHash := hash.Compute(string(capturedRaw))
	require.NoError(t, pcf.prepareGenesisBlock(map[uint32]data.HeaderHandler{shard: captured}))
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
	headers, _, err := pcf.drwaIdentityOwner.currentUnit().readOriginalGenesisVector(expected, mar, hash)
	require.NoError(t, err)

	setGenesis := func(header data.HeaderHandler, headerHash []byte) {
		require.NoError(t, chain.SetGenesisHeader(header))
		if headerHash == nil {
			raw, marshalErr := mar.Marshal(header)
			require.NoError(t, marshalErr)
			headerHash = hash.Compute(string(raw))
		}
		chain.SetGenesisHeaderHash(headerHash)
	}

	t.Run("captured own header as chain genesis: anchored history", func(t *testing.T) {
		setGenesis(captured, nil)
		history, historyErr := pcf.newGenesisEpochPersistedNativeAcceptedHistory(source, validator)
		require.NoError(t, historyErr)
		require.NotNil(t, history)
		require.Equal(t, capturedRaw, history.genesis)
		require.Equal(t, capturedHash, history.genesisHash)
		require.True(t, history.persisted)
		require.Equal(t, shard, history.shard)
		require.NotNil(t, history.deploymentRead)

		// The same anchored history the qualified later-epoch path builds
		// from its placeholder, so reads use the identical anchor.
		setGenesis(&block.Header{ShardID: shard, Nonce: pcf.genesisNonce, Round: pcf.genesisRound, Epoch: 0}, nil)
		later, laterErr := pcf.newPersistedNativeAcceptedHistory(source, validator)
		require.NoError(t, laterErr)
		require.NotNil(t, later)
		require.Equal(t, later.genesis, history.genesis)
		require.Equal(t, later.genesisHash, history.genesisHash)
		require.Equal(t, later.genesisNonce, history.genesisNonce)
		require.Equal(t, later.chainID, history.chainID)
		require.Equal(t, later.maxBytes, history.maxBytes)
		require.Equal(t, later.persisted, history.persisted)
	})
	t.Run("identity unit read fault preserves node-local cause", func(t *testing.T) {
		setGenesis(captured, capturedHash)
		installed, installErr := pcf.newGenesisEpochPersistedNativeAcceptedHistory(source, validator)
		require.NoError(t, installErr)
		unit := pcf.drwaIdentityOwner.currentUnit()
		originalDB := unit.db
		cause := errors.New("synthetic genesis-epoch identity read failure")
		pcf.drwaIdentityOwner.mutex.Lock()
		unit.db = &laneI3IdentityReadFault{drwaIdentityDB: originalDB, failure: cause}
		pcf.drwaIdentityOwner.mutex.Unlock()
		t.Cleanup(func() {
			pcf.drwaIdentityOwner.mutex.Lock()
			unit.db = originalDB
			pcf.drwaIdentityOwner.mutex.Unlock()
		})
		history, historyErr := pcf.newGenesisEpochPersistedNativeAcceptedHistory(source, validator)
		require.Nil(t, history)
		require.ErrorIs(t, historyErr, cause)
		require.ErrorIs(t, historyErr, drwa.ErrDeploymentIdentity)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(historyErr))
		readErr := installed.deploymentFault()
		require.ErrorIs(t, readErr, cause)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(readErr))
	})
	refusals := map[string]func(){
		"another shard's captured header": func() { setGenesis(headers[0], nil) },
		"later-epoch rootless placeholder": func() {
			setGenesis(&block.Header{ShardID: shard, Nonce: pcf.genesisNonce, Round: pcf.genesisRound, Epoch: 0}, nil)
		},
		"same shard, different bytes": func() {
			other := captured.ShallowClone()
			require.NoError(t, other.SetTimeStamp(captured.GetTimeStamp()+1))
			setGenesis(other, nil)
		},
		"captured header under another hash": func() { setGenesis(captured, append([]byte{0}, capturedHash[1:]...)) },
		"header of another epoch": func() {
			other := captured.ShallowClone()
			require.NoError(t, other.SetEpoch(captured.GetEpoch()+1))
			setGenesis(other, nil)
		},
	}
	for name, arrange := range refusals {
		t.Run(name, func(t *testing.T) {
			arrange()
			history, historyErr := pcf.newGenesisEpochPersistedNativeAcceptedHistory(source, validator)
			require.ErrorIs(t, historyErr, errDRWAGenesisEpochState)
			require.Nil(t, history)
		})
	}
	t.Run("preconditions", func(t *testing.T) {
		setGenesis(captured, nil)
		_, historyErr := pcf.newGenesisEpochPersistedNativeAcceptedHistory(nil, validator)
		require.ErrorIs(t, historyErr, errDRWAProvenanceMissing)
		_, historyErr = pcf.newGenesisEpochPersistedNativeAcceptedHistory(source, nil)
		require.ErrorIs(t, historyErr, drwa.ErrFinalityImport)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(historyErr))
		role := pcf.drwaOriginalExecutingRole
		pcf.drwaOriginalExecutingRole = 0
		_, historyErr = pcf.newGenesisEpochPersistedNativeAcceptedHistory(source, validator)
		require.ErrorIs(t, historyErr, errDRWAGenesisEpochState, "the genesis epoch has no shuffle: the role is the current shard")
		pcf.drwaOriginalExecutingRole = role
		startup.Persisted = false
		_, historyErr = pcf.newGenesisEpochPersistedNativeAcceptedHistory(source, validator)
		require.ErrorIs(t, historyErr, errDRWAProvenanceMissing)
		startup.Persisted = true
		pin := pcf.drwaPersistedProvenancePin
		pcf.drwaPersistedProvenancePin[0] ^= 1
		_, historyErr = pcf.newGenesisEpochPersistedNativeAcceptedHistory(source, validator)
		require.Error(t, historyErr)
		pcf.drwaPersistedProvenancePin = pin
	})
}

type sp259AccountsRecorder struct {
	*outportStub.OutportStub
	accounts []*outport.Accounts
}

func (r *sp259AccountsRecorder) SaveAccounts(accounts *outport.Accounts) {
	r.accounts = append(r.accounts, accounts)
}

// V-3 option (c) for :682: with D5 restoring the captured genesis root before
// indexAndReturnGenesisAccounts, the unchanged upstream function sends the
// same genesis accounts the original start sent. Red counterpart: the
// validator's TestValSP259V3GenesisAccountsOutportUnderD1 (empty adapter).
func TestQualSP259GenesisEpochAccountsIndexingAfterRestore(t *testing.T) {
	send := func(accountsDB *state.AccountsDB) *outport.Accounts {
		pcf, _, _ := qualR31C1NativeHistoryFactoryOnAccounts(t, 1, accountsDB)
		pcf.state = &factoryMock.StateComponentsHolderStub{AccountsAdapterCalled: func() state.AccountsAdapter { return accountsDB }}
		core := pcf.coreData.(*factoryMock.CoreComponentsMock)
		core.AddrPubKeyConv = testscommon.NewPubkeyConverterMock(32)
		if core.NodesConfig == nil {
			core.NodesConfig = &genesisMocks.NodesSetupStub{}
		}
		recorder := &sp259AccountsRecorder{OutportStub: &outportStub.OutportStub{HasDriversCalled: func() bool { return true }}}
		pcf.statusComponents = &mainFactoryMocks.StatusComponentsStub{Outport: recorder}
		_, sendErr := pcf.indexAndReturnGenesisAccounts()
		require.NoError(t, sendErr)
		require.Len(t, recorder.accounts, 1)
		return recorder.accounts[0]
	}
	for _, pruning := range []bool{false, true} {
		retained := testscommon.CreateMemUnit()
		original := sp259RetainedAccounts(t, retained, pruning)
		genesisRoot := sp259OriginalGenesis(t, original)
		atOriginal := send(original)
		require.NotEmpty(t, atOriginal.AlteredAccounts)

		restart := sp259RetainedAccounts(t, retained, pruning)
		require.NoError(t, restoreDRWAGenesisEpochUserState(restart, genesisRoot, &marshal.GogoProtoMarshalizer{}))
		require.Equal(t, atOriginal, send(restart), "pruning=%v", pruning)
		require.NoError(t, restart.Close())
		require.NoError(t, original.Close())
	}
}
