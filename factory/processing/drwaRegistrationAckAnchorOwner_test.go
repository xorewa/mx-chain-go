package processing

import (
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	processMock "github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	consensusMock "github.com/multiversx/mx-chain-go/testscommon/consensus"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/testscommon/pool"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/stretchr/testify/require"
)

// This exercises the actual native metachain selection, settlement callback,
// source adapter and durable journal with native locally stored metadata.
// There is no private operator authority, proof acquisition, ACK or network.
func TestRegistrationAckAnchorProductionOwnerRetainsNativePair(t *testing.T) {
	accounts := integrationtests.CreateInMemoryShardAccountsDB()
	t.Cleanup(func() { _ = accounts.Close() })
	system, err := accounts.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	require.NoError(t, accounts.SaveAccount(system))
	root, err := accounts.Commit()
	require.NoError(t, err)
	hasher, mar := blake2b.NewBlake2b(), &marshal.GogoProtoMarshalizer{}
	header := &block.MetaBlockV3{Nonce: 21, Round: 31, Epoch: 0, ChainID: []byte("unit-chain"), LastExecutionResult: &block.MetaExecutionResultInfo{}}
	headerRaw, err := mar.Marshal(header)
	require.NoError(t, err)
	hash := hasher.Compute(string(headerRaw))
	result := &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: hash, HeaderNonce: header.Nonce, HeaderRound: header.Round, HeaderEpoch: header.Epoch, RootHash: root}}}
	resultRaw, err := mar.Marshal(result)
	require.NoError(t, err)
	chain := dataRetriever.NewChainStorer()
	defer func() { require.NoError(t, chain.CloseAll()) }()
	dir := t.TempDir()
	pins, err := openDRWAFinalityEvidenceRetention(chain, dir, qualEvidenceDBConfig(), hasher.Size(), qualEvidenceLimits(), true)
	require.NoError(t, err)
	for _, record := range []struct {
		unit dataRetriever.UnitType
		raw  []byte
	}{{dataRetriever.MetaBlockUnit, headerRaw}, {dataRetriever.ExecutionResultsUnit, resultRaw}} {
		storer, _ := qualEvidenceNativeStorer(t, dir, record.unit, header.Epoch)
		chain.AddStorer(record.unit, storer)
		require.NoError(t, storer.PutInEpoch(hash, record.raw, header.Epoch))
	}
	source := &drwaFinalityEvidence{headers: &pool.HeadersPoolStub{GetHeaderByHashCalled: func([]byte) (data.HeaderHandler, error) { return nil, storage.ErrKeyNotFound }}, storage: chain, marshaller: mar, hasher: hasher, retention: pins}
	info := holders.NewBlockInfo(hash, header.Nonce, root)
	witness := qualR22NativeRegistrationWitness(t, source, accounts, func() common.BlockInfo { return info },
		func(epoch uint32, round uint64) error {
			if epoch != header.Epoch || round != header.Round {
				return drwa.ErrRegistrationAckUnavailable
			}
			return nil
		}, filepath.Join(t.TempDir(), "observer3", "db", "storage"))
	installed := &drwaMetaFinalityImport{ackWitness: witness}
	require.Empty(t, pins.entries)
	// The tuple is the native final metadata fixture, not a canonical proof.
	require.NoError(t, installed.ReconcileDRWARegistrationAckRetention())
	require.Len(t, pins.entries, 2)
	got, err := pins.read(dataRetriever.MetaBlockUnit, header.Epoch, hash)
	require.NoError(t, err)
	require.Equal(t, headerRaw, got)
	got, err = pins.read(dataRetriever.ExecutionResultsUnit, header.Epoch, hash)
	require.NoError(t, err)
	require.Equal(t, resultRaw, got)
	require.NoError(t, installed.ReconcileDRWARegistrationAckRetention())
	require.Len(t, pins.entries, 2)
	info = holders.NewBlockInfo(hash, header.Nonce+1, root)
	require.ErrorIs(t, installed.ReconcileDRWARegistrationAckRetention(), drwa.ErrRegistrationAckUnavailable)
	require.Len(t, pins.entries, 2)
}

// Use the real selection, convergence host and witness for the local
// settlement hook, without a network or an operator worker.
func qualR22NativeRegistrationWitness(t *testing.T, source *drwaFinalityEvidence, accounts state.AccountsAdapter,
	final func() common.BlockInfo, activation func(uint32, uint64) error, dir string,
) *drwa.RegistrationAckWitnessService {
	t.Helper()
	mar, hasher := source.marshaller, source.hasher
	validator := &processMocks.HeaderValidatorMock{}
	proofs := &consensusMock.HeaderSigVerifierMock{VerifyHeaderProofCalled: func(data.HeaderProofHandler) error { return drwa.ErrRegistrationAckUnavailable }}
	integrity := &processMock.HeaderIntegrityVerifierStub{}
	exclusions, err := common.NewRoundExclusionHandler(nil)
	require.NoError(t, err)
	owner, err := drwa.NewFinalityImport(drwa.ArgsFinalityImport{Accounts: accounts, Marshaller: mar, Hasher: hasher, SelfShardID: core.MetachainShardId, Source: source, Validator: validator, Proofs: proofs, Integrity: integrity, Exclusions: exclusions, MaxRecordBytes: 4096, MetaLinkEntries: 20, Activation: activation})
	require.NoError(t, err)
	limits := drwa.RegistrationResourceLimits{Records: 1000, RetainedBytes: 1 << 30, NewRecordsPerEpoch: 1000}
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.DynamicESDTFlag)
	funding, err := drwa.NewCarrierFunding(drwa.ArgsCarrierFunding{Accounts: accounts, Marshaller: mar, Hasher: hasher, Block: owner, Prices: &qualSP232Prices{}, Limits: limits, RecordBytes: 4096})
	require.NoError(t, err)
	domain := func() []byte { return hasher.Compute("local native owner fixture") }
	effects, err := drwa.NewAdminEffects(drwa.ArgsAdminEffects{Accounts: accounts, Marshaller: mar, Hasher: hasher, Domain: domain, Funding: funding, Block: owner, Evidence: &qualSP232Evidence{}, Limits: limits, RecordBytes: 4096, Shards: 3})
	require.NoError(t, err)
	readiness, err := drwa.NewBurnForAllReadiness(drwa.ArgsBurnForAllReadiness{Accounts: accounts, Marshaller: mar, Hasher: hasher, Domain: domain, Effects: effects, Funding: funding, Roles: &qualSP238NoBurnRole{}, Block: owner, Flags: flags, Limits: limits, RecordBytes: 4096, Shards: 3})
	require.NoError(t, err)
	host, err := drwa.NewNativeConvergenceHost(drwa.ArgsNativeConvergenceHost{Accounts: accounts, Marshaller: mar, Hasher: hasher, EnableEpochsHandler: flags, MaxTrieLevelInMemory: 5, Validator: validator, Proofs: proofs, Integrity: integrity, Exclusions: exclusions, Block: owner, Limits: limits, RecordBytes: 4096, EvidenceBytes: 8192, Activation: activation, MetaLinkShards: 3, MetaLinkSizes: &testscommon.FieldsSizeCheckerMock{}})
	require.NoError(t, err)
	provider := &testscommon.BlockInfoProviderStub{GetBlockInfoCalled: final}
	api, err := state.NewAccountsDBApi(accounts, provider)
	require.NoError(t, err)
	repo, err := state.NewAccountsRepository(state.ArgsAccountsRepository{FinalStateAccountsWrapper: api, CurrentStateAccountsWrapper: api, HistoricalStateAccountsWrapper: api})
	require.NoError(t, err)
	selection, err := drwa.NewRegistrationAckSelection(readiness, owner, repo, provider)
	require.NoError(t, err)
	witness, err := drwa.NewRegistrationAckWitnessService(selection, host, dir)
	require.NoError(t, err)
	return witness
}
