package processing

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	nodeFactory "github.com/multiversx/mx-chain-go/cmd/node/factory"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/factory"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process"
	processMock "github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	consensusMock "github.com/multiversx/mx-chain-go/testscommon/consensus"
	dataMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/pool"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
)

// SP2-22: the finalized-result import owner is created only on a DRWA
// deployment, and its evidence source only reads what the node holds.

type qualSP222Bootstrap struct {
	factory.BootstrapComponentsHolder
	coordinator sharding.Coordinator
}

func (b *qualSP222Bootstrap) ShardCoordinator() sharding.Coordinator { return b.coordinator }
func (b *qualSP222Bootstrap) HeaderIntegrityVerifier() nodeFactory.HeaderIntegrityVerifierHandler {
	return &processMock.HeaderIntegrityVerifierStub{}
}

func qualSP222Factory(t *testing.T) (*processComponentsFactory, map[string][]byte) {
	t.Helper()
	stored := map[string][]byte{}
	return &processComponentsFactory{
		coreData: &factoryMock.CoreComponentsMock{Hash: blake2b.NewBlake2b(), IntMarsh: &marshal.GogoProtoMarshalizer{},
			// A node always has its address converter (EXT-5 retention read adapter).
			AddrPubKeyConv: testscommon.NewPubkeyConverterMock(32)},
		data: &factoryMock.DataComponentsMock{
			Storage: &storageMock.ChainStorerStub{
				GetCalled: func(unit dataRetriever.UnitType, key []byte) ([]byte, error) {
					value, ok := stored[unit.String()+string(key)]
					if !ok {
						return nil, errors.New("not stored")
					}
					return value, nil
				},
			},
			DataPool: &dataMock.PoolsHolderStub{
				HeadersCalled: func() dataRetriever.HeadersPool { return &pool.HeadersPoolStub{} },
				ProofsCalled:  func() dataRetriever.ProofsPool { return &dataMock.ProofsPoolMock{} },
			},
		},
		bootstrapComponents: &qualSP222Bootstrap{coordinator: &testscommon.ShardsCoordinatorMock{CurrentShard: 1}},
		// The native gas schedule every node has (SP2-79 reads its carrier section).
		gasSchedule: testscommon.NewGasScheduleNotifierMock(map[string]map[string]uint64{}),
	}, stored
}

func TestQualSP222ImportOwnerExistsOnlyOnADRWADeployment(t *testing.T) {
	accounts := &stateMock.AccountsStub{}
	validator := &processMocks.HeaderValidatorMock{}

	pcf, _ := qualSP222Factory(t)
	owner, err := pcf.newDRWAFinalityImport(accounts, validator)
	require.NoError(t, err)
	require.Nil(t, owner, "an ordinary node gets no owner")
	require.Nil(t, pcf.drwaFinalityImport)

	pcf.drwaConfigurationCandidate, _, _ = qualS1OverlayCandidate(t, 12)
	owner, err = pcf.newDRWAFinalityImport(accounts, validator)
	require.NoError(t, err)
	require.Nil(t, owner, "the configuration alone is not a DRWA deployment")

	pcf.drwaInitialProgrammeStartup = &config.DRWAInitialProgrammeStartup{}
	_, err = pcf.newDRWAFinalityImport(accounts, validator)
	require.Error(t, err, "no proof verifier, no record limit: refused, not defaulted")

	pcf.drwaHeaderProofVerifier = &consensusMock.HeaderSigVerifierMock{}
	_, err = pcf.newDRWAFinalityImport(accounts, validator)
	require.Error(t, err, "no record limit")

	pcf.drwaInitialProgrammeStartup.Limits.RecordBytes = 4096
	owner, err = pcf.newDRWAFinalityImport(accounts, validator)
	require.NoError(t, err)
	require.NotNil(t, owner)
	require.Same(t, pcf.drwaFinalityImport, owner)
	var handler process.DRWAFinalityImportHandler = owner
	require.False(t, handler.IsInterfaceNil())

	pcf.config.HardforkRoundExclusions = []config.HardforkRoundExclusionConfig{{StartRound: 2, EndRound: 1}}
	_, err = pcf.newDRWAFinalityImport(accounts, validator)
	require.Error(t, err, "an invalid exclusion configuration is refused")
}

func TestQualSP222EvidenceSourceReadsPoolThenStorage(t *testing.T) {
	mar := &marshal.GogoProtoMarshalizer{}
	header := &block.MetaBlockV3{Nonce: 7}
	pooledProof := &block.HeaderProof{HeaderHash: []byte("pooled"), HeaderShardId: core.MetachainShardId}
	storedProof := &block.HeaderProof{HeaderHash: []byte("stored"), HeaderShardId: core.MetachainShardId, HeaderNonce: 9}
	rawProof, err := mar.Marshal(storedProof)
	require.NoError(t, err)
	stored := map[string][]byte{dataRetriever.ProofsUnit.String() + "stored": rawProof, dataRetriever.ProofsUnit.String() + "garbage": {0xff}}
	source := &drwaFinalityEvidence{
		headers: &pool.HeadersPoolStub{GetHeaderByHashCalled: func(hash []byte) (data.HeaderHandler, error) {
			if string(hash) == "held" {
				return header, nil
			}
			return nil, errors.New("not pooled")
		}},
		proofs: &dataMock.ProofsPoolMock{GetProofCalled: func(_ uint32, hash []byte) (data.HeaderProofHandler, error) {
			if string(hash) == "pooled" {
				return pooledProof, nil
			}
			return nil, errors.New("not pooled")
		}},
		storage: &storageMock.ChainStorerStub{
			GetCalled: func(unit dataRetriever.UnitType, key []byte) ([]byte, error) {
				value, ok := stored[unit.String()+string(key)]
				if !ok {
					return nil, errors.New("not stored")
				}
				return value, nil
			},
			GetStorerCalled: func(dataRetriever.UnitType) (storage.Storer, error) {
				return &storageMock.StorerStub{GetCalled: func([]byte) ([]byte, error) { return nil, errors.New("not stored") }}, nil
			},
		},
		marshaller: mar,
	}
	require.False(t, source.IsInterfaceNil())
	require.True(t, (*drwaFinalityEvidence)(nil).IsInterfaceNil())

	got, err := source.Header(core.MetachainShardId, []byte("held"))
	require.NoError(t, err)
	require.Same(t, header, got)
	_, err = source.Header(core.MetachainShardId, []byte("absent"))
	require.Error(t, err, "a header the node does not hold is an error")

	proof, err := source.Proof(core.MetachainShardId, []byte("pooled"))
	require.NoError(t, err)
	require.Same(t, pooledProof, proof)
	proof, err = source.Proof(core.MetachainShardId, []byte("stored"))
	require.NoError(t, err)
	require.Equal(t, uint64(9), proof.GetHeaderNonce())
	_, err = source.Proof(core.MetachainShardId, []byte("absent"))
	require.Error(t, err)
	_, err = source.Proof(core.MetachainShardId, []byte("garbage"))
	require.Error(t, err)
}

func TestQualSP222EvidenceSourceUsesNativeResultWriterEpoch(t *testing.T) {
	hash := []byte("source hash")
	value := []byte("exact native writer encoding")
	failure := errors.New("native result unavailable")
	stored := &storageMock.StorerStub{GetFromEpochCalled: func(key []byte, epoch uint32) ([]byte, error) {
		require.Equal(t, hash, key)
		if epoch != 7 {
			return nil, failure
		}
		return value, nil
	}}
	var store storage.Storer = stored
	var storeErr error
	source := &drwaFinalityEvidence{storage: &storageMock.ChainStorerStub{GetStorerCalled: func(unit dataRetriever.UnitType) (storage.Storer, error) {
		require.Equal(t, dataRetriever.ExecutionResultsUnit, unit)
		return store, storeErr
	}}}
	got, err := source.ExecutionResult(hash, 7)
	require.NoError(t, err)
	require.Equal(t, value, got)
	_, err = source.ExecutionResult(hash, 8)
	require.ErrorIs(t, err, failure)
	store, storeErr = nil, failure
	_, err = source.ExecutionResult(hash, 7)
	require.ErrorIs(t, err, failure)
	storeErr = nil
	_, err = source.ExecutionResult(hash, 7)
	require.Error(t, err)
}

func TestQualSP222FactoryInstallsRetentionOnAdmittedDatabase(t *testing.T) {
	pcf, _ := qualSP222Factory(t)
	pcf.drwaConfigurationCandidate, _, _ = qualS1OverlayCandidate(t, 12)
	pcf.drwaHeaderProofVerifier = &consensusMock.HeaderSigVerifierMock{}
	limits := qualEvidenceLimits()
	limits.RecordBytes = 4096
	pcf.drwaInitialProgrammeStartup = &config.DRWAInitialProgrammeStartup{OriginalDatabasePath: t.TempDir(), Limits: limits}
	service := dataRetriever.NewChainStorer()
	pcf.data.(*factoryMock.DataComponentsMock).Storage = service
	accounts := &stateMock.AccountsStub{}
	validator := &processMocks.HeaderValidatorMock{}
	_, err := pcf.newDRWAFinalityImport(accounts, validator)
	require.Error(t, err)
	pcf.drwaDeploymentIdentity = &config.DRWADeploymentIdentityConfig{DB: qualEvidenceDBConfig()}
	bad := pcf.drwaDeploymentIdentity.DB
	pcf.drwaDeploymentIdentity.DB.MaxBatchSize = 2
	_, err = pcf.newDRWAFinalityImport(accounts, validator)
	require.Error(t, err)
	pcf.drwaDeploymentIdentity.DB = bad
	_, err = pcf.newDRWAFinalityImport(accounts, validator)
	require.NoError(t, err)
	hook := pcf.drwaFinalityImport.EvidenceRetention()
	require.NotNil(t, hook)
	hash, consumer := pcf.coreData.Hasher().Compute("native"), pcf.coreData.Hasher().Compute("consumer")
	writer, err := pcf.coreData.InternalMarshalizer().Marshal(&block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: hash, HeaderEpoch: 12,
	}})
	require.NoError(t, err)
	require.NoError(t, hook.RetainNativeRecord(dataRetriever.ExecutionResultsUnit, 1, 12, hash, writer, consumer))
	require.NoError(t, service.CloseAll())

	pcf.drwaInitialProgrammeStartup.Persisted = true
	service = dataRetriever.NewChainStorer()
	pcf.data.(*factoryMock.DataComponentsMock).Storage = service
	_, err = pcf.newDRWAFinalityImport(accounts, validator)
	require.NoError(t, err)
	hook = pcf.drwaFinalityImport.EvidenceRetention()
	got, err := hook.ExecutionResult(hash, 12)
	require.NoError(t, err)
	require.Equal(t, writer, got)
	require.NoError(t, hook.ReleaseNativeRecord(dataRetriever.ExecutionResultsUnit, hash, consumer))
	require.NoError(t, service.CloseAll())
}
