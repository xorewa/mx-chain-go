package processing

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/data/block"
	converter "github.com/multiversx/mx-chain-core-go/data/typeConverters/uint64ByteSlice"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	blockFactory "github.com/multiversx/mx-chain-go/factory/block"
	factoryCore "github.com/multiversx/mx-chain-go/factory/core"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process"
	nativeBlock "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/headerCheck"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	stateDisabled "github.com/multiversx/mx-chain-go/state/disabled"
	stateFactory "github.com/multiversx/mx-chain-go/state/factory"
	pruningDisabled "github.com/multiversx/mx-chain-go/state/storagePruningManager/disabled"
	"github.com/multiversx/mx-chain-go/statusHandler"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/bootstrapMocks"
	consensusMock "github.com/multiversx/mx-chain-go/testscommon/consensus"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/mainFactoryMocks"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/trie"
	"github.com/stretchr/testify/require"
)

// A fault-only wrapper of actual native storage; it never returns invented
// history or substitutes a successful read.
type nativeHistoryReadInterruption struct {
	dataRetriever.StorageService
	beforeGet func(dataRetriever.UnitType, []byte)
}

func (s *nativeHistoryReadInterruption) Get(unit dataRetriever.UnitType, key []byte) ([]byte, error) {
	s.beforeGet(unit, key)
	return s.StorageService.Get(unit, key)
}

// Fault-only wrapper models the unavailability of the native writer unit.
// It delegates every other read and never substitutes historical data.
type r22HistoryUnitUnavailable struct {
	dataRetriever.StorageService
	failure error
}

func (s *r22HistoryUnitUnavailable) GetStorer(unit dataRetriever.UnitType) (storage.Storer, error) {
	if unit == dataRetriever.ExecutionResultsUnit {
		return nil, s.failure
	}
	return s.StorageService.GetStorer(unit)
}

// The native decoder may be unavailable for existing execution-result
// records. The wrapper never supplies a successful alternate result.
type r22HistoryDecodeUnavailable struct {
	marshal.Marshalizer
	failure error
}

func (m *r22HistoryDecodeUnavailable) Unmarshal(obj interface{}, raw []byte) error {
	if _, ok := obj.(*block.ExecutionResult); ok {
		return m.failure
	}
	return m.Marshalizer.Unmarshal(obj, raw)
}

// Fault-only verifier and codec wrappers preserve every successful original
// check. They model interruption on repeated native reads, never alternate data.
type r22NativeHistoryIntegrityUnavailable struct {
	process.HeaderIntegrityVerifier
	nonce   uint64
	failure error
}

func (v *r22NativeHistoryIntegrityUnavailable) Verify(h data.HeaderHandler) error {
	if h.GetNonce() == v.nonce {
		return v.failure
	}
	return v.HeaderIntegrityVerifier.Verify(h)
}

type r22NativeHistoryMarshalUnavailable struct {
	marshal.Marshalizer
	nonce   uint64
	calls   int
	failure error
}

func (m *r22NativeHistoryMarshalUnavailable) Marshal(obj interface{}) ([]byte, error) {
	if header, ok := obj.(data.HeaderHandler); ok && header.GetNonce() == m.nonce {
		m.calls++
		if m.calls == 2 {
			return nil, m.failure
		}
	}
	return m.Marshalizer.Marshal(obj)
}

// Use the same actual hashing primitives for native header and native trie
// roots; the generic integration fixture uses a different default hash.
func nativeHistoryTestAccounts(t *testing.T, mar marshal.Marshalizer, hash hashing.Hasher, balanced ...bool) *state.AccountsDB {
	t.Helper()
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	if len(balanced) == 1 && balanced[0] {
		flags.AddActiveFlags(common.AutoBalanceDataTriesFlag)
	}
	args := storageMock.GetStorageManagerArgs()
	args.MainStorer, args.Marshalizer, args.Hasher = testscommon.CreateMemUnit(), mar, hash
	storage, err := trie.NewTrieStorageManager(args)
	require.NoError(t, err)
	tr, err := trie.NewTrie(storage, mar, hash, flags, 5)
	require.NoError(t, err)
	collector := stateDisabled.NewDisabledStateAccessesCollector()
	creator, err := stateFactory.NewAccountCreator(stateFactory.ArgsAccountCreator{Hasher: hash, Marshaller: mar, EnableEpochsHandler: flags, StateAccessesCollector: collector})
	require.NoError(t, err)
	accounts, err := state.NewAccountsDB(state.ArgsAccountsDB{Trie: tr, Hasher: hash, Marshaller: mar, AccountFactory: creator,
		StoragePruningManager: pruningDisabled.NewDisabledStoragePruningManager(), AddressConverter: &testscommon.PubkeyConverterMock{},
		SnapshotsManager: stateDisabled.NewDisabledSnapshotsManager(), StateAccessesCollector: collector})
	require.NoError(t, err)
	return accounts
}

// Native metadata fixture: actual AccountsDB roots, native chain owner,
// native header construction/integrity and native persisted header/nonce
// and result units. The local deployment identity is deliberately a test
// fixture, not evidence of a production accepted plane or appointment.
func TestNativeAcceptedHistorySelectedPath(t *testing.T) {
	nativeAcceptedHistorySelectedPath(t, false, false)
}

func TestQualR24S03NativeSelectedOriginSYNTHETIC(t *testing.T) {
	for _, balanced := range []bool{false, true} {
		name := "legacy"
		if balanced {
			name = "balanced"
		}
		t.Run(name, func(t *testing.T) {
			nativeAcceptedHistorySelectedPath(t, balanced, true)
		})
	}
}

func nativeAcceptedHistorySelectedPath(t *testing.T, balanced, d01Only bool) {
	t.Helper()
	shards := []uint32{core.MetachainShardId, 0}
	if d01Only {
		shards = append(shards, 1)
	}
	for _, shard := range shards {
		name := "meta"
		if shard == 0 {
			name = "shard"
		} else if shard == 1 {
			name = "shard1"
		}
		t.Run(name, func(t *testing.T) {
			mar, hash := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
			nonce := converter.NewBigEndianConverter()
			chainID := []byte("unit-chain")
			accounts := nativeHistoryTestAccounts(t, mar, hash, balanced)
			t.Cleanup(func() { require.NoError(t, accounts.Close()) })
			put := func(key string) []byte {
				system, err := accounts.LoadAccount(core.SystemAccountAddress)
				require.NoError(t, err)
				require.NoError(t, system.(state.UserAccountHandler).SaveKeyValue([]byte(key), []byte("native fixture value")))
				require.NoError(t, accounts.SaveAccount(system))
				root, err := accounts.Commit()
				require.NoError(t, err)
				return root
			}
			genesisRoot := put("genesis")
			metaGenesis := &block.MetaBlock{Epoch: 0, RootHash: genesisRoot, RandSeed: []byte{1}, ChainID: chainID}
			metaRaw, err := mar.Marshal(metaGenesis)
			require.NoError(t, err)
			metaHash := hash.Compute(string(metaRaw))
			domain, err := common.ComputeDRWANetworkDomain(chainID, metaHash, hash)
			require.NoError(t, err)
			identityRaw, err := mar.Marshal(&batch.Batch{Data: [][]byte{[]byte("DRWA/DEPLOYMENT-IDENTITY/v1"), chainID,
				binary.BigEndian.AppendUint32(nil, 0), metaRaw, metaHash, domain}})
			require.NoError(t, err)
			pin := sha256.Sum256(identityRaw)
			identity, err := drwa.DecodeDeploymentIdentity(identityRaw, pin[:], chainID, 0,
				drwa.DeploymentIdentityBounds{Bytes: 4096, ChainIDBytes: 64, HeaderBytes: 2048}, mar, hash)
			require.NoError(t, err)
			var chain nativeAcceptedHistoryChain
			var genesis data.HeaderHandler
			if shard == core.MetachainShardId {
				chain, err = blockchain.NewMetaChain(statusHandler.NewNilStatusHandler())
				genesis = metaGenesis
			} else {
				chain, err = blockchain.NewBlockChain(statusHandler.NewNilStatusHandler())
				genesis = &block.Header{ShardID: shard, Epoch: 0, RootHash: put("distinct own-shard genesis"), RandSeed: []byte{1}, ChainID: chainID}
				require.NotEqual(t, genesisRoot, genesis.GetRootHash())
			}
			require.NoError(t, err)
			require.NoError(t, chain.SetGenesisHeader(genesis))
			genesisRaw, err := mar.Marshal(genesis)
			require.NoError(t, err)
			genesisHash := hash.Compute(string(genesisRaw))
			chain.SetGenesisHeaderHash(genesisHash)

			dir := t.TempDir()
			openStorage := func() *dataRetriever.ChainStorer {
				storage := dataRetriever.NewChainStorer()
				for _, unit := range []dataRetriever.UnitType{dataRetriever.GetHeadersDataUnit(shard), dataRetriever.GetHdrNonceHashDataUnit(shard), dataRetriever.ExecutionResultsUnit} {
					storer, _ := qualEvidenceNativeStorer(t, dir, unit, 0)
					storage.AddStorer(unit, storer)
				}
				return storage
			}
			storage := openStorage()
			t.Cleanup(func() { require.NoError(t, storage.CloseAll()) })
			store := func(header data.HeaderHandler) []byte {
				raw, e := mar.Marshal(header)
				require.NoError(t, e)
				digest := hash.Compute(string(raw))
				require.NoError(t, storage.Put(dataRetriever.GetHeadersDataUnit(shard), digest, raw))
				require.NoError(t, storage.Put(dataRetriever.GetHdrNonceHashDataUnit(shard), nonce.ToByteSlice(header.GetNonce()), digest))
				return digest
			}
			require.Equal(t, genesisHash, store(genesis))
			newHeader := func(n uint64, parent data.HeaderHandler, parentHash []byte) data.HeaderHandler {
				if shard == core.MetachainShardId {
					return &block.MetaBlockV3{Nonce: n, Round: n, Epoch: 0, PrevHash: parentHash, PrevRandSeed: parent.GetRandSeed(),
						RandSeed: []byte{byte(n + 1)}, ChainID: chainID, SoftwareVersion: []byte("fixture"), LastExecutionResult: &block.MetaExecutionResultInfo{}}
				}
				return &block.HeaderV3{ShardID: shard, Nonce: n, Round: n, Epoch: 0, PrevHash: parentHash, PrevRandSeed: parent.GetRandSeed(),
					RandSeed: []byte{byte(n + 1)}, ChainID: chainID, SoftwareVersion: []byte("fixture"), LastExecutionResult: &block.ExecutionResultInfo{}}
			}
			first := newHeader(1, genesis, genesisHash)
			firstHash := store(first)
			prior := newHeader(2, first, firstHash)
			firstRoot := put("committed selected original")
			makeResult := func(header data.HeaderHandler, digest, root []byte) data.BaseExecutionResultHandler {
				base := &block.BaseExecutionResult{HeaderHash: digest, HeaderNonce: header.GetNonce(), HeaderRound: header.GetRound(), HeaderEpoch: header.GetEpoch(), RootHash: root}
				if shard == core.MetachainShardId {
					return &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{BaseExecutionResult: base}}
				}
				return &block.ExecutionResult{BaseExecutionResult: base}
			}
			firstResult := makeResult(first, firstHash, firstRoot)
			require.NoError(t, prior.SetExecutionResultsHandlers([]data.BaseExecutionResultHandler{firstResult}))
			priorHash := store(prior)
			root := put("committed selected parent")
			base := &block.BaseExecutionResult{HeaderHash: priorHash, HeaderNonce: prior.GetNonce(), HeaderRound: prior.GetRound(), HeaderEpoch: prior.GetEpoch(), RootHash: root}
			result := makeResult(prior, priorHash, root)
			chain.SetLastExecutionInfo(prior, result)
			resultRaw, err := mar.Marshal(result)
			require.NoError(t, err)
			results, err := storage.GetStorer(dataRetriever.ExecutionResultsUnit)
			require.NoError(t, err)
			require.NoError(t, results.PutInEpoch(priorHash, resultRaw, 0))
			firstResultRaw, err := mar.Marshal(firstResult)
			require.NoError(t, err)
			require.NoError(t, results.PutInEpoch(firstHash, firstResultRaw, 0))
			validator, err := nativeBlock.NewHeaderValidator(nativeBlock.ArgsHeaderValidator{Hasher: hash, Marshalizer: mar, EnableEpochsHandler: enableEpochsHandlerMock.NewEnableEpochsHandlerStub()})
			require.NoError(t, err)
			versions, err := blockFactory.NewHeaderVersionHandler([]config.VersionByEpochs{{StartEpoch: 0, Version: "*"}}, "fixture")
			require.NoError(t, err)
			integrity, err := headerCheck.NewHeaderIntegrityVerifier(chainID, versions)
			require.NoError(t, err)
			source := &drwaFinalityEvidence{storage: storage, marshaller: mar, hasher: hash}
			currentIdentity := identity
			source.history = newNativeAcceptedHistory(source, chain, validator, integrity, nonce, func() *drwa.DeploymentIdentity { return currentIdentity }, shard, chainID, qualEvidenceLimits().AggregateBytes)
			require.NotNil(t, source.history)
			if d01Only {
				genesisBinding := drwa.NativeInitialPlaneBinding{Domain: domain, GenesisHash: metaHash, GenesisRoot: genesisRoot}
				qualR24S05RawNativeHistory(t, source, accounts, genesisBinding, firstHash, firstRoot)
				qualR24S03NativeSelectedOrigin(t, source, accounts, newHeader(3, prior, priorHash),
					firstHash, firstRoot, priorHash, root, domain, balanced)
				require.NoError(t, storage.CloseAll())
				storage = openStorage()
				source.storage = storage
				// Restore the actual chain owner from the reopened native header
				// and execution-result units, rather than keeping its prior result.
				if shard == core.MetachainShardId {
					chain, err = blockchain.NewMetaChain(statusHandler.NewNilStatusHandler())
				} else {
					chain, err = blockchain.NewBlockChain(statusHandler.NewNilStatusHandler())
				}
				require.NoError(t, err)
				require.NoError(t, chain.SetGenesisHeader(genesis))
				chain.SetGenesisHeaderHash(genesisHash)
				storedHeader, e := storage.Get(dataRetriever.GetHeadersDataUnit(shard), priorHash)
				require.NoError(t, e)
				restored, e := process.UnmarshalHeader(shard, mar, storedHeader)
				require.NoError(t, e)
				reopenedResults, e := storage.GetStorer(dataRetriever.ExecutionResultsUnit)
				require.NoError(t, e)
				storedResult, e := reopenedResults.GetFromEpoch(priorHash, restored.GetEpoch())
				require.NoError(t, e)
				var restoredResult data.BaseExecutionResultHandler
				if shard == core.MetachainShardId {
					restoredResult, e = process.UnmarshallMetaExecutionResult(mar, storedResult)
				} else {
					restoredResult, e = process.UnmarshalShardExecutionResult(mar, storedResult)
				}
				require.NoError(t, e)
				chain.SetLastExecutionInfo(restored, restoredResult)
				source = &drwaFinalityEvidence{storage: storage, marshaller: mar, hasher: hash}
				source.history = newNativeAcceptedHistory(source, chain, validator, integrity, nonce,
					func() *drwa.DeploymentIdentity { return currentIdentity }, shard, chainID, qualEvidenceLimits().AggregateBytes)
				require.NotNil(t, source.history)
				t.Run("reopened-native-writers", func(t *testing.T) {
					qualR24S05RawNativeHistory(t, source, accounts, genesisBinding, firstHash, firstRoot)
					qualR24S03NativeSelectedOrigin(t, source, accounts, newHeader(3, restored, priorHash),
						firstHash, firstRoot, priorHash, root, domain, balanced)
				})
				return
			}
			if shard == core.MetachainShardId {
				// Registration shard-history is not a metachain read class.
				_, _, e := source.ReadFinalizedRegistrationResult(context.Background(), drwa.RegistrationAckReferenceSnapshot{})
				require.ErrorIs(t, e, drwa.ErrFinalityImport)
			}
			if shard != core.MetachainShardId {
				// Metadata-only local retention fixture, not an admitted
				// applied LEG or a canonical ACK. The source selects the
				// exact held header; the process consumer owns LEG/root.
				pins, openErr := openDRWAFinalityEvidenceRetention(storage, t.TempDir(), qualEvidenceDBConfig(), hash.Size(), qualEvidenceLimits(), true)
				require.NoError(t, openErr)
				source.retention = pins
				ref := drwa.RegistrationAckReferenceSnapshot{Consumer: hash.Compute("local retention fixture"), Token: []byte("fixture"),
					Effect: hash.Compute("local effect fixture"), Outcome: hash.Compute("local outcome fixture"), Leg: shard, Shard: shard}
				// The normal unpopulated register and storage unavailability
				// are observable through the real history entry point.
				_, _, readErr := source.ReadFinalizedRegistrationResult(context.Background(), ref)
				require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
				outage := errors.New("native retention unavailable")
				pins.failure = outage
				_, _, readErr = source.ReadFinalizedRegistrationResult(context.Background(), ref)
				require.ErrorIs(t, readErr, outage)
				pins.failure = nil
				firstRaw, marshalErr := mar.Marshal(first)
				require.NoError(t, marshalErr)
				require.NoError(t, pins.retainRegistrationAck(ref, []drwa.RegistrationAckRecordSnapshot{
					{Unit: dataRetriever.BlockHeaderUnit, Shard: shard, Epoch: first.GetEpoch(), Hash: firstHash, Record: firstRaw},
				}))
				// Native last-executed history alone cannot settle the hold.
				_, _, readErr = source.ReadFinalizedRegistrationResult(context.Background(), ref)
				require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
				chain.SetFinalBlockInfo(prior.GetNonce(), priorHash, root)
				anchor, observed, readErr := source.ReadFinalizedRegistrationResult(context.Background(), ref)
				require.NoError(t, readErr)
				require.Equal(t, priorHash, anchor.GetHash())
				require.Equal(t, root, anchor.GetRootHash())
				require.Equal(t, firstResult, observed)
				// Native storage unit unavailable, and then a canceled read
				// after the first genuine header lookup. No history is invented.
				source.storage = &r22HistoryUnitUnavailable{StorageService: storage, failure: outage}
				_, _, readErr = source.ReadFinalizedRegistrationResult(context.Background(), ref)
				require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
				source.storage = storage
				source.marshaller = &r22HistoryDecodeUnavailable{Marshalizer: mar, failure: outage}
				_, _, readErr = source.ReadFinalizedRegistrationResult(context.Background(), ref)
				require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
				source.marshaller = mar
				interrupted, cancelRead := context.WithCancel(context.Background())
				source.storage = &nativeHistoryReadInterruption{StorageService: storage, beforeGet: func(unit dataRetriever.UnitType, key []byte) {
					if unit == dataRetriever.GetHeadersDataUnit(shard) && bytes.Equal(key, priorHash) {
						cancelRead()
					}
				}}
				_, _, readErr = source.ReadFinalizedRegistrationResult(interrupted, ref)
				require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
				cancelRead()
				source.storage = storage
				// A live settled head is independently produced later. A
				// temporarily unavailable selector cannot return a history read.
				source.history.registrationSettledHead = func() (uint64, []byte) { return 0, nil }
				_, _, readErr = source.ReadFinalizedRegistrationResult(context.Background(), ref)
				require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
				source.history.registrationSettledHead = nil
				// A genuine subsequent native carrier can supply the exact
				// finalized writer result. Its own metadata stays ordinary
				// and never establishes a registration applied item or ACK.
				carrier := newHeader(3, prior, priorHash).(*block.HeaderV3)
				carrier.LastExecutionResult = &block.ExecutionResultInfo{NotarizedInRound: carrier.Round, ExecutionResult: result.(*block.ExecutionResult).BaseExecutionResult}
				require.NoError(t, carrier.SetExecutionResultsHandlers([]data.BaseExecutionResultHandler{result}))
				carrierHash := store(carrier)
				source.history.registrationSettledHead = func() (uint64, []byte) { return carrier.GetNonce(), carrierHash }
				a, r, e := source.ReadFinalizedRegistrationResult(context.Background(), ref)
				require.NoError(t, e)
				require.Equal(t, priorHash, a.GetHash())
				require.Equal(t, firstResult, r)
				// The actual anchor writer can disappear during ordinary
				// pruning/storage interruption; no carried value substitutes.
				require.NoError(t, results.Remove(priorHash))
				_, _, readErr = source.ReadFinalizedRegistrationResult(context.Background(), ref)
				require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
				require.NoError(t, results.PutInEpoch(priorHash, resultRaw, 0))
				source.history.integrity = &r22NativeHistoryIntegrityUnavailable{HeaderIntegrityVerifier: integrity, nonce: prior.GetNonce(), failure: outage}
				_, _, readErr = source.ReadFinalizedRegistrationResult(context.Background(), ref)
				require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
				source.history.integrity = integrity
				source.marshaller = &r22NativeHistoryMarshalUnavailable{Marshalizer: mar, nonce: first.GetNonce(), failure: outage}
				_, _, readErr = source.ReadFinalizedRegistrationResult(context.Background(), ref)
				require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
				source.marshaller = mar
				// The next actual native proposal exists before its result
				// settles. An interrupted settled-head observation of that
				// pending header must not establish a finalized history read.
				pending := newHeader(4, carrier, carrierHash)
				pendingHash := store(pending)
				source.history.registrationSettledHead = func() (uint64, []byte) { return pending.GetNonce(), pendingHash }
				_, _, readErr = source.ReadFinalizedRegistrationResult(context.Background(), ref)
				require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
				source.history.registrationSettledHead = nil
				// Actual native writer record outage, not a substitute
				// history source, must refuse the exact retained origin.
				require.NoError(t, results.Remove(firstHash))
				_, _, readErr = source.ReadFinalizedRegistrationResult(context.Background(), ref)
				require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
				require.NoError(t, results.PutInEpoch(firstHash, firstResultRaw, 0))
				// An actual current finalized root mismatch refuses,
				// even with both genuine component roots still present.
				chain.SetFinalBlockInfo(prior.GetNonce(), priorHash, firstRoot)
				_, _, readErr = source.ReadFinalizedRegistrationResult(context.Background(), ref)
				require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
				chain.SetFinalBlockInfo(prior.GetNonce(), priorHash, root)
				// An actual native finalized tuple change during the
				// storage read cannot authorize a settled-history return.
				source.storage = &nativeHistoryReadInterruption{StorageService: storage,
					beforeGet: func(unit dataRetriever.UnitType, key []byte) {
						if unit == dataRetriever.GetHeadersDataUnit(shard) && bytes.Equal(key, priorHash) {
							chain.SetFinalBlockInfo(first.GetNonce(), firstHash, firstRoot)
						}
					}}
				_, _, readErr = source.ReadFinalizedRegistrationResult(context.Background(), ref)
				require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
				source.storage = storage
				chain.SetFinalBlockInfo(prior.GetNonce(), priorHash, root)
				// The actual selected origin itself is delegated to the
				// current native result reader, not historic membership.
				chain.SetFinalBlockInfo(first.GetNonce(), firstHash, firstRoot)
				_, _, readErr = source.ReadFinalizedRegistrationResult(context.Background(), ref)
				require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
				chain.SetFinalBlockInfo(prior.GetNonce(), priorHash, root)
				canceled, cancel := context.WithCancel(context.Background())
				cancel()
				_, _, readErr = source.ReadFinalizedRegistrationResult(canceled, ref)
				require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
				currentIdentity = nil
				_, _, readErr = source.ReadFinalizedRegistrationResult(context.Background(), ref)
				require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
				currentIdentity = identity
			}
			executing := newHeader(3, prior, priorHash)
			executingRaw, err := mar.Marshal(executing)
			require.NoError(t, err)
			binding := drwa.NativeInitialPlaneBinding{Shard: shard, Executing: hash.Compute(string(executingRaw)),
				Predecessor: priorHash, Root: root, Domain: domain, GenesisHash: metaHash, GenesisRoot: genesisRoot}
			require.NoError(t, source.verifySelectedNativeHistory(binding, nil))
			// The installed production source exposes this same exact native
			// prerequisite, but no established full INITIAL/holder evidence.
			var canonical drwa.NativeInitialPlaneCanonicalSource = source
			require.NoError(t, canonical.VerifyNativeInitialCanonicalHistory(binding))
			// The valid canonical native path alone does not authenticate
			// an original executing release in this component fixture.
			require.ErrorIs(t, source.VerifyNativeInitialExecutedRelease(binding), drwa.ErrFinalityImport)
			require.ErrorIs(t, (&drwaFinalityEvidence{}).VerifyNativeInitialCanonicalHistory(binding), drwa.ErrFinalityImport)
			// Actual header reachability does NOT establish either plane
			// no-reset history or own-shard applicability.
			var plane drwa.NativeInitialPlaneHistorySource = source
			require.ErrorIs(t, plane.VerifyNativeInitialPlaneHistory(binding), drwa.ErrFinalityImport)
			_, holderAvailable := any(source).(drwa.NativeHolderHistorySource)
			require.False(t, holderAvailable)
			if shard != core.MetachainShardId {
				t.Run("native own shard joint enable history observation", func(t *testing.T) {
					flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
					flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.SupernovaFlag }
					clock, e := drwa.NewEvaluatedHeaderTime(flags, mar, hash)
					require.NoError(t, e)
					defer func() { source.history.localActivation = nil }()
					for _, test := range []struct {
						enforcement, evaluated uint32
						active                 bool
					}{{0, 0, true}, {1, 0, false}, {1, 1, true}} {
						cfg := qualS1ZeroActivationConfigs(t)
						candidate, e := factoryCore.NewDRWAConfigurationCandidate(cfg, test.enforcement,
							factoryCore.DRWAConfigurationSupport{ProcessorV1: true, RelayedV3: true})
						require.NoError(t, e)
						source.history.bindLocalActivation(candidate)
						evaluatedBlock := newHeader(3, prior, priorHash).(*block.HeaderV3)
						evaluatedBlock.Epoch, evaluatedBlock.TimestampMs = test.evaluated, 3
						ctx, e := clock.BeginBound(evaluatedBlock, func() (func(), error) { return func() {}, nil }, func() error { return nil })
						require.NoError(t, e)
						selected := binding
						selected.Executing, _ = ctx.HeaderIdentity()
						var seen [][]byte
						observe := func(root []byte, _ bool) error {
							tr, readErr := accounts.GetTrie(root)
							if readErr != nil {
								return readErr
							}
							actual, readErr := tr.RootHash()
							require.NoError(t, readErr)
							seen = append(seen, actual)
							return nil
						}
						e = source.VerifyNativeInitialOwnShardApplicability(ctx, selected, observe)
						if !test.active {
							require.ErrorIs(t, e, drwa.ErrFinalityImport)
							require.Empty(t, seen)
							continue
						}
						require.NoError(t, e)
						require.Equal(t, [][]byte{root, firstRoot, genesis.GetRootHash()}, seen)
						require.ErrorIs(t, source.VerifyNativeInitialOwnShardApplicability(ctx, selected, nil), drwa.ErrFinalityImport)
						// An unready next block with a gap from the native
						// selected predecessor cannot complete the observation.
						clock.Reset()
						gap := newHeader(4, prior, priorHash).(*block.HeaderV3)
						gap.Epoch, gap.TimestampMs = test.evaluated, 4
						gapContext, gapErr := clock.BeginBound(gap, func() (func(), error) { return func() {}, nil }, func() error { return nil })
						require.NoError(t, gapErr)
						gapBinding := selected
						gapBinding.Executing, _ = gapContext.HeaderIdentity()
						require.ErrorIs(t, source.VerifyNativeInitialOwnShardApplicability(gapContext, gapBinding, observe), drwa.ErrFinalityImport)
						clock.Reset()
						ctx, e = clock.BeginBound(evaluatedBlock, func() (func(), error) { return func() {}, nil }, func() error { return nil })
						require.NoError(t, e)
						// Closing the actual evaluated mode while its retained
						// state is read invalidates this local observation too.
						e = source.VerifyNativeInitialOwnShardApplicability(ctx, selected, func(root []byte, genesis bool) error {
							if genesis {
								clock.Reset()
							}
							return observe(root, genesis)
						})
						require.ErrorIs(t, e, drwa.ErrFinalityImport)
						// The same current observation expires at ordinary mode close.
						clock.Reset()
						require.ErrorIs(t, source.VerifyNativeInitialOwnShardApplicability(ctx, selected, observe), drwa.ErrFinalityImport)
						ctx, e = clock.BeginBound(evaluatedBlock, func() (func(), error) { return func() {}, nil }, func() error { return nil })
						require.NoError(t, e)
						// An ordinarily unavailable historical root is not a
						// completed local applicability observation.
						seen = nil
						require.NoError(t, results.Remove(firstHash))
						e = source.VerifyNativeInitialOwnShardApplicability(ctx, selected, observe)
						require.ErrorIs(t, e, drwa.ErrFinalityImport)
						require.Equal(t, [][]byte{root}, seen)
						require.NoError(t, results.PutInEpoch(firstHash, firstResultRaw, 0))
					}
					require.ErrorIs(t, plane.VerifyNativeInitialPlaneHistory(binding), drwa.ErrFinalityImport, "local activation is not original release history")
				})
				t.Run("selected native holder data owner with unavailable record", func(t *testing.T) {
					gate, e := drwa.NewLocalDependencyGate(drwa.ArgsLocalDependencyGate{Accounts: accounts, Marshaller: mar, Hasher: hash, RecordBytes: 4096})
					require.NoError(t, e)
					coord, e := sharding.NewMultiShardCoordinator(3, shard)
					require.NoError(t, e)
					admission, e := drwa.NewHolderDecisionAdmission(drwa.ArgsHolderDecisionAdmission{Accounts: accounts, Marshaller: mar, Hasher: hash,
						RecordBytes: 4096, Coordinator: coord, Dependencies: gate, Setup: &drwa.SetupShard{}})
					require.NoError(t, e)
					writer, e := drwa.NewHolderNativeWriter(admission)
					require.NoError(t, e)
					exclusions, e := common.NewRoundExclusionHandler(nil)
					require.NoError(t, e)
					flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
					importer, e := drwa.NewFinalityImport(drwa.ArgsFinalityImport{Accounts: accounts, Marshaller: mar, Hasher: hash,
						SelfShardID: shard, Source: source, Validator: validator, Integrity: integrity, Proofs: &consensusMock.HeaderSigVerifierMock{},
						Exclusions: exclusions, Activation: func(uint32, uint64) error { return nil }, Classes: writer.FinalityClasses(), MaxRecordBytes: 4096,
						HolderPriorChain: chain, HolderPriorFlags: flags, RecipientProofTrieDepth: 5, RecipientEvidenceBytes: source.history.maxBytes})
					require.NoError(t, e)
					actual := importer.NativeHolderSuccessData(source)
					require.NotNil(t, actual)
					calls := 0
					observedRemaining := 0
					source.holderSuccessData = source.bindSelectedHolderSuccessData(func(selected, key []byte, head drwa.NativeHolderCanonicalHead, remaining int) (drwa.NativeHolderSuccessRead, int, error) {
						calls++
						require.Equal(t, firstRoot, selected)
						require.Positive(t, remaining)
						require.Less(t, remaining, source.history.maxBytes)
						observedRemaining = remaining
						return actual(selected, key, head, remaining)
					})
					require.NotNil(t, source.holderSuccessData)
					defer func() { source.holderSuccessData = nil }()
					require.Nil(t, source.bindSelectedHolderSuccessData(nil))
					unavailable, noWork, readErr := source.holderSuccessData(binding, nil, drwa.NativeHolderCanonicalHead{})
					require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
					require.Empty(t, unavailable)
					require.Zero(t, noWork)
					logical, e := drwa.HolderDecisionKey(drwa.HolderEligibilityDecision, []byte("TOKEN-123abc"), bytes.Repeat([]byte{1}, 32))
					require.NoError(t, e)
					head := drwa.NativeHolderCanonicalHead{Version: binary.BigEndian.AppendUint64(nil, 1), Commitment: hash.Compute("inert fixture"), Origin: firstHash}
					selected, e := source.readSelectedNativeHistory(binding, head.Origin)
					require.NoError(t, e)
					require.Equal(t, firstRoot, selected)
					// The actual original source owns root selection and charges
					// the exact native history before attempting the workset.
					read, used, e := source.holderSuccessData(binding, logical, head)
					require.Error(t, e, "selected retained root contains no holder workset")
					require.Empty(t, read)
					require.Greater(t, used, source.history.maxBytes-observedRemaining, "actual native storage read: %v", e)
					require.LessOrEqual(t, used, source.history.maxBytes)
					require.Equal(t, 1, calls)
					chain.SetLastExecutionInfo(first, firstResult)
					_, e = source.readSelectedNativeHistory(binding, head.Origin)
					require.Error(t, e)
					read, used, e = source.holderSuccessData(binding, logical, head)
					require.Error(t, e)
					require.Empty(t, read)
					require.Zero(t, used)
					require.Equal(t, 1, calls, "unselected origin root is not read")
					chain.SetLastExecutionInfo(prior, result)
					// The production reader, rather than the fixture, now
					// selects the original root and computes its observedRemaining.
					flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.SupernovaFlag }
					clock, e := drwa.NewEvaluatedHeaderTime(flags, mar, hash)
					require.NoError(t, e)
					block := newHeader(3, prior, priorHash).(*block.HeaderV3)
					block.TimestampMs = 3
					ctx, e := clock.BeginBound(block, func() (func(), error) { return func() {}, nil }, func() error { return nil })
					require.NoError(t, e)
					var native drwa.NativeHolderRetainedAssociationDataSource = source
					out, e := native.ReadNativeRetainedHolderAssociationData(nil, logical, head, priorHash, root)
					require.ErrorIs(t, e, drwa.ErrFinalityImport)
					require.Empty(t, out)
					currentIdentity = nil
					out, e = native.ReadNativeRetainedHolderAssociationData(ctx, logical, head, priorHash, root)
					require.ErrorIs(t, e, drwa.ErrFinalityImport)
					require.Empty(t, out)
					currentIdentity = identity
					out, e = native.ReadNativeRetainedHolderAssociationData(ctx, logical, head, priorHash, root)
					require.Error(t, e, "ordinary retained original workset is unavailable")
					require.Empty(t, out)
					require.Equal(t, 2, calls)
					require.Positive(t, observedRemaining)
					require.Less(t, observedRemaining, source.history.maxBytes)
					chain.SetLastExecutionInfo(first, firstResult)
					out, e = native.ReadNativeRetainedHolderAssociationData(ctx, logical, head, priorHash, root)
					require.ErrorIs(t, e, drwa.ErrFinalityImport)
					require.Empty(t, out)
					require.Equal(t, 2, calls)
					chain.SetLastExecutionInfo(prior, result)
					clock.Reset()
					out, e = native.ReadNativeRetainedHolderAssociationData(ctx, logical, head, priorHash, root)
					require.ErrorIs(t, e, drwa.ErrFinalityImport)
					require.Empty(t, out)
					require.Equal(t, 2, calls)

					// A fault-only adapter returns no data. Even a refused
					// native workset cannot report bytes outside its allowance.
					for _, invalidCount := range []int{-1, source.history.maxBytes + 1} {
						source.holderSuccessData = source.bindSelectedHolderSuccessData(func(selected, key []byte, head drwa.NativeHolderCanonicalHead, remaining int) (drwa.NativeHolderSuccessRead, int, error) {
							read, _, actualErr := actual(selected, key, head, remaining)
							require.Error(t, actualErr)
							require.Empty(t, read)
							return read, invalidCount, actualErr
						})
						read, used, e = source.holderSuccessData(binding, logical, head)
						require.ErrorIs(t, e, drwa.ErrFinalityImport)
						require.Empty(t, read)
						require.Equal(t, source.history.maxBytes-observedRemaining, used)
					}

					// The private detached DATA-reader contract does not
					// certify holder success or authority. Exercise the
					// adapter's orchestration using explicitly opaque test
					// bytes, not an invented canonical holder workset.
					// The selected native root and byte budget are still
					// supplied by the real native history owner.
					fixture := drwa.NativeHolderSuccessRead{
						DecisionEnvelope: []byte("reader contract envelope fixture"),
						Association:      []byte("reader contract association fixture"),
					}
					for _, tc := range []string{"stable", "identity closed", "parent changed", "header closed"} {
						t.Run(tc, func(t *testing.T) {
							clock.Reset()
							ctx, e := clock.BeginBound(block, func() (func(), error) { return func() {}, nil }, func() error { return nil })
							require.NoError(t, e)
							defer clock.Reset()
							defer func() {
								currentIdentity = identity
								chain.SetLastExecutionInfo(prior, result)
							}()
							called := false
							source.holderSuccessData = source.bindSelectedHolderSuccessData(func(selected, key []byte, received drwa.NativeHolderCanonicalHead, remaining int) (drwa.NativeHolderSuccessRead, int, error) {
								called = true
								require.Equal(t, firstRoot, selected)
								require.Equal(t, logical, key)
								require.Equal(t, head, received)
								used := len(fixture.DecisionEnvelope) + len(fixture.Association)
								require.GreaterOrEqual(t, remaining, used)
								switch tc {
								case "identity closed":
									currentIdentity = nil
								case "parent changed":
									chain.SetLastExecutionInfo(first, firstResult)
								case "header closed":
									clock.Reset()
								}
								return fixture, used, nil
							})
							read, e := native.ReadNativeRetainedHolderAssociationData(ctx, logical, head, priorHash, root)
							require.True(t, called)
							if tc == "stable" {
								require.NoError(t, e)
								require.Equal(t, fixture, read, "opaque DATA passthrough only")
							} else {
								require.ErrorIs(t, e, drwa.ErrFinalityImport)
								require.Empty(t, read, "stale observation returns no data")
							}
						})
					}
				})
			}
			t.Run("complete selected committed root observation", func(t *testing.T) {
				// Real historical account roots from the ordinary native store.
				// This is only committed-state acquisition; this fixture does
				// not supply the full INITIAL or holder authority capability.
				var seen [][]byte
				var lastGenesis bool
				observe := func(selected []byte, genesis bool) error {
					tr, e := accounts.GetTrie(selected)
					if e != nil {
						return e
					}
					actual, e := tr.RootHash()
					if e != nil {
						return e
					}
					require.Equal(t, selected, actual)
					require.False(t, lastGenesis)
					seen = append(seen, bytes.Clone(actual))
					lastGenesis = genesis
					return nil
				}
				var selected drwa.NativeInitialPlaneSelectedStateSource = source
				require.NoError(t, selected.VerifyNativeInitialSelectedState(binding, observe))
				require.Equal(t, [][]byte{root, firstRoot, genesis.GetRootHash()}, seen)
				require.True(t, lastGenesis)
				actual, e := accounts.RootHash()
				require.NoError(t, e)
				require.Equal(t, root, actual)
				require.Zero(t, accounts.JournalLen())
				require.ErrorIs(t, selected.VerifyNativeInitialSelectedState(binding, nil), drwa.ErrFinalityImport)
				// Read-only dependency failures must propagate at both
				// the selected current root and the final genesis root.
				unavailable := errors.New("historical state reader unavailable")
				for _, atGenesis := range []bool{false, true} {
					seen, lastGenesis = nil, false
					err := selected.VerifyNativeInitialSelectedState(binding, func(root []byte, genesis bool) error {
						if genesis == atGenesis {
							return unavailable
						}
						return observe(root, genesis)
					})
					require.ErrorIs(t, err, unavailable)
				}

				// A missing actual historical writer result is not a complete
				// state walk, even though the current parent remains present.
				seen, lastGenesis = nil, false
				require.NoError(t, results.Remove(firstHash))
				require.ErrorIs(t, selected.VerifyNativeInitialSelectedState(binding, observe), drwa.ErrFinalityImport)
				require.Equal(t, [][]byte{root}, seen)
				require.NoError(t, results.PutInEpoch(firstHash, firstResultRaw, 0))
				seen, lastGenesis = nil, false
				// Actual selection changes during the retained state visit;
				// the native source must independently reread its chain owner.
				require.ErrorIs(t, selected.VerifyNativeInitialSelectedState(binding, func(selected []byte, genesis bool) error {
					if genesis {
						chain.SetLastExecutedBlockHeaderAndRootHash(first, firstHash, firstRoot)
					}
					return observe(selected, genesis)
				}), drwa.ErrFinalityImport)
				chain.SetLastExecutionInfo(prior, result)
				seen, lastGenesis = nil, false
				require.NoError(t, selected.VerifyNativeInitialSelectedState(binding, observe))
				require.Equal(t, [][]byte{root, firstRoot, genesis.GetRootHash()}, seen)
			})
			t.Run("actual native startup identity and selected state owner", func(t *testing.T) {
				// Connect this selected native history to the same real native
				// identity unit and startup commitment source used by the
				// production factory. This is still not a full plane proof.
				path := filepath.Join(t.TempDir(), "native")
				startup := &config.DRWAInitialProgrammeStartup{OriginalDatabasePath: path,
					RecordDigest: [32]byte{3}, SelectedConfiguration: &config.DRWAStartupConfiguration{
						RecordDigest: [32]byte{3}, MainConfigDigest: [32]byte{4}, RestartConfigDigest: [32]byte{5}}}
				factory := &processComponentsFactory{coreData: &qualD18Core{path: path, chain: string(chainID)},
					drwaDeploymentIdentity:      &config.DRWADeploymentIdentityConfig{DB: qualA77IdentityParameters()},
					drwaInitialProgrammeStartup: startup,
					bootstrapComponents:         &mainFactoryMocks.BootstrapComponentsStub{BootstrapParams: &bootstrapMocks.BootstrapParamsHandlerMock{EpochCalled: func() uint32 { return identity.GenesisEpoch() }}}}
				unit, e := factory.openFinalizedDRWAGenesis(identity, metaGenesis)
				require.NoError(t, e)
				old := source.history.deployment
				source.history.deployment = factory.drwaInitialHistoryIdentity
				var seen [][]byte
				observe := func(selected []byte, _ bool) error {
					tr, e := accounts.GetTrie(selected)
					if e != nil {
						return e
					}
					actual, e := tr.RootHash()
					if e != nil {
						return e
					}
					seen = append(seen, bytes.Clone(actual))
					return nil
				}
				require.NoError(t, source.VerifyNativeInitialSelectedState(binding, observe))
				require.Equal(t, [][]byte{root, firstRoot, genesis.GetRootHash()}, seen)
				// An open original identity and complete selected fixture
				// are still not an authenticated original executing role.
				source.executedRelease = factory.verifyOriginalExecutedRelease
				require.ErrorIs(t, source.VerifyNativeInitialExecutedRelease(binding), drwa.ErrFinalityImport)
				source.executedRelease = nil
				require.NoError(t, unit.Close())
				seen = nil
				require.ErrorIs(t, source.VerifyNativeInitialSelectedState(binding, observe), drwa.ErrFinalityImport)
				require.Empty(t, seen)
				source.history.deployment = old
			})
			t.Run("executed release checks both native stores and selected history", func(t *testing.T) {
				if runtime.GOOS != "linux" {
					t.Skip("executing image observation needs procfs")
				}
				// Component-contract test only. The node acquisition owner
				// is outside this package. Model its existing observer with
				// the exact currently executing test image, and construct
				// the native state and identity with their real owners.
				// No actual original role or execution is asserted here.
				image, readErr := os.Open("/proc/self/exe")
				require.NoError(t, readErr)
				digest := sha256.New()
				size, readErr := io.Copy(digest, image)
				require.NoError(t, readErr)
				require.NoError(t, image.Close())
				pin := config.DRWAStartupReleaseBinary{Bytes: size}
				copy(pin.Digest[:], digest.Sum(nil))
				path := filepath.Join(t.TempDir(), "native")
				startup := &config.DRWAInitialProgrammeStartup{OriginalDatabasePath: path, ReleaseBinary: pin,
					RecordDigest: sha256.Sum256([]byte("component original record")), SelectedConfiguration: &config.DRWAStartupConfiguration{
						RecordDigest: sha256.Sum256([]byte("component original record")), MainConfigDigest: sha256.Sum256([]byte("component config")),
						RestartConfigDigest: sha256.Sum256([]byte("component restart config")), ReleaseBinary: pin}}
				execution := nativeHistoryTestAccounts(t, mar, hash)
				defer execution.Close()
				proposal := nativeHistoryTestAccounts(t, mar, hash)
				defer proposal.Close()
				factory := &processComponentsFactory{
					coreData:                    &qualD18Core{path: path, chain: string(chainID)},
					drwaDeploymentIdentity:      &config.DRWADeploymentIdentityConfig{DB: qualA77IdentityParameters()},
					drwaInitialProgrammeStartup: startup,
					bootstrapComponents:         &mainFactoryMocks.BootstrapComponentsStub{BootstrapParams: &bootstrapMocks.BootstrapParamsHandlerMock{EpochCalled: func() uint32 { return identity.GenesisEpoch() }}},
					state: &factoryMock.StateComponentsHolderStub{
						AccountsAdapterCalled:         func() state.AccountsAdapter { return execution },
						AccountsAdapterProposalCalled: func() state.AccountsAdapter { return proposal },
					},
				}
				// Test fixture models the already-entered original factory
				// stage, not a node grant; the real guard still checks the
				// identity and actual AccountsDB reservations separately.
				factory.drwaOriginalGenesisStarted.Store(true)
				available := true
				calls := 0
				factory.drwaOriginalExecutedRelease = func(selected *config.DRWAInitialProgrammeStartup) bool {
					calls++
					return available && selected == startup && selected.ReleaseBinary == pin
				}
				unit, e := factory.openFinalizedDRWAGenesis(identity, metaGenesis)
				require.NoError(t, e)
				defer unit.Close()
				oldDeployment, oldRelease := source.history.deployment, source.executedRelease
				oldRetention, oldMeta := source.retention, source.initialMetaHistoryData
				defer func() {
					source.history.deployment, source.executedRelease = oldDeployment, oldRelease
					source.retention, source.initialMetaHistoryData = oldRetention, oldMeta
				}()
				source.history.deployment = factory.drwaInitialHistoryIdentity
				source.executedRelease = factory.verifyOriginalExecutedRelease
				require.ErrorIs(t, source.VerifyNativeInitialExecutedRelease(binding), drwa.ErrFinalityImport, "neither store reserved")
				require.NoError(t, execution.EnforceDRWANetworkPlaneHead())
				require.ErrorIs(t, source.VerifyNativeInitialExecutedRelease(binding), drwa.ErrFinalityImport, "proposal store unreserved")
				require.NoError(t, proposal.EnforceDRWANetworkPlaneHead())
				bad := binding
				bad.Predecessor = firstHash
				require.ErrorIs(t, source.VerifyNativeInitialExecutedRelease(bad), drwa.ErrFinalityImport)
				before := calls
				require.NoError(t, source.VerifyNativeInitialExecutedRelease(binding))
				require.Equal(t, before+2, calls, "independent observation brackets selected history")
				source.storage = &nativeHistoryReadInterruption{StorageService: storage, beforeGet: func(unit dataRetriever.UnitType, key []byte) {
					if unit == dataRetriever.GetHeadersDataUnit(shard) && bytes.Equal(key, firstHash) {
						available = false
					}
				}}
				require.ErrorIs(t, source.VerifyNativeInitialExecutedRelease(binding), drwa.ErrFinalityImport, "release observation no longer available")
				source.storage = storage
				available = true
				if shard == core.MetachainShardId {
					// This is the orchestration contract only, not a proof
					// of the authoritative meta data owner. The observer
					// below can only check ordinary retained root data.
					pins, openErr := openDRWAFinalityEvidenceRetention(storage, t.TempDir(), qualEvidenceDBConfig(), hash.Size(), qualEvidenceLimits(), true)
					require.NoError(t, openErr)
					source.retention = pins
					refusal := errors.New("independent meta data owner refused")
					source.initialMetaHistoryData = func(drwa.NativeInitialPlaneBinding) error { return refusal }
					available = false
					require.ErrorIs(t, source.VerifyNativeInitialPlaneHistory(binding), drwa.ErrFinalityImport, "no data read after release refusal")
					available = true
					require.ErrorIs(t, source.VerifyNativeInitialPlaneHistory(binding), refusal)
					source.initialMetaHistoryData = func(candidate drwa.NativeInitialPlaneBinding) error {
						return source.VerifyNativeInitialSelectedState(candidate, func(selected []byte, _ bool) error {
							_, readErr := accounts.GetTrie(selected)
							return readErr
						})
					}
					before = calls
					require.NoError(t, source.VerifyNativeInitialPlaneHistory(binding))
					require.Equal(t, before+4, calls, "selected history and independent release are reverified after data read")
				}
			})
			t.Run("selected committed legacy predecessor state", func(t *testing.T) {
				// A pre-V3 native header commits its own root, not an
				// execution-result item. This is a normal release-history
				// transition fixture under the same historical owner.
				var legacy data.HeaderHandler
				if shard == core.MetachainShardId {
					legacy = &block.MetaBlock{Nonce: 1, Round: 1, Epoch: 0, PrevHash: genesisHash,
						PrevRandSeed: genesis.GetRandSeed(), RandSeed: []byte{2}, ChainID: chainID,
						SoftwareVersion: []byte("fixture"), RootHash: firstRoot}
				} else {
					legacy = &block.Header{ShardID: shard, Nonce: 1, Round: 1, Epoch: 0, PrevHash: genesisHash,
						PrevRandSeed: genesis.GetRandSeed(), RandSeed: []byte{2}, ChainID: chainID,
						SoftwareVersion: []byte("fixture"), RootHash: firstRoot}
				}
				legacyHash := store(legacy)
				selectedParent := newHeader(2, legacy, legacyHash)
				selectedHash := store(selectedParent)
				selectedResult := makeResult(selectedParent, selectedHash, root)
				selectedBytes, e := mar.Marshal(selectedResult)
				require.NoError(t, e)
				require.NoError(t, results.PutInEpoch(selectedHash, selectedBytes, 0))
				chain.SetLastExecutionInfo(selectedParent, selectedResult)
				bound := binding
				bound.Predecessor = selectedHash
				var seen [][]byte
				require.NoError(t, source.VerifyNativeInitialSelectedState(bound, func(selected []byte, _ bool) error {
					tr, e := accounts.GetTrie(selected)
					if e != nil {
						return e
					}
					actual, e := tr.RootHash()
					if e != nil {
						return e
					}
					seen = append(seen, bytes.Clone(actual))
					return nil
				}))
				require.Equal(t, [][]byte{root, firstRoot, genesis.GetRootHash()}, seen)
				chain.SetLastExecutionInfo(prior, result)
				require.Equal(t, firstHash, store(first))
				require.Equal(t, priorHash, store(prior))
			})
			t.Run("independent original execution origin", func(t *testing.T) {
				require.NoError(t, source.verifySelectedNativeHistory(binding, firstHash))
				held, e := source.readSelectedNativeHistory(binding, firstHash)
				require.NoError(t, e)
				require.Equal(t, firstRoot, held)
				held[0] ^= 0xff
				held, e = source.readSelectedNativeHistory(binding, firstHash)
				require.NoError(t, e)
				require.Equal(t, firstRoot, held)
				// The parent header alone is not a committed origin
				// result in a later selected native header.
				require.ErrorIs(t, source.verifySelectedNativeHistory(binding, priorHash), drwa.ErrFinalityImport)
				require.ErrorIs(t, source.verifySelectedNativeHistory(binding, genesisHash), drwa.ErrFinalityImport)
				require.ErrorIs(t, source.verifySelectedNativeHistory(binding, binding.Executing), drwa.ErrFinalityImport)
				require.ErrorIs(t, source.verifySelectedNativeHistory(binding, []byte{1}), drwa.ErrFinalityImport)
				// A genuinely stored but unrelated native branch is not the
				// selected canonical holder origin.
				other := newHeader(1, genesis, genesisHash)
				require.NoError(t, other.SetRound(2))
				raw, e := mar.Marshal(other)
				require.NoError(t, e)
				otherHash := hash.Compute(string(raw))
				require.NoError(t, storage.Put(dataRetriever.GetHeadersDataUnit(shard), otherHash, raw))
				require.ErrorIs(t, source.verifySelectedNativeHistory(binding, otherHash), drwa.ErrFinalityImport)
			})
			t.Run("original persisted result unavailable or mismatched", func(t *testing.T) {
				require.NoError(t, results.Remove(firstHash))
				require.ErrorIs(t, source.verifySelectedNativeHistory(binding, firstHash), drwa.ErrFinalityImport)
				require.NoError(t, results.PutInEpoch(firstHash, resultRaw, 0))
				require.ErrorIs(t, source.verifySelectedNativeHistory(binding, firstHash), drwa.ErrFinalityImport)
				require.NoError(t, results.PutInEpoch(firstHash, firstResultRaw, 0))
				_, e := source.selectedNativeOriginResult(source.history, prior, firstHash, firstResult, source.history.maxBytes)
				require.ErrorIs(t, e, drwa.ErrFinalityImport)
				_, e = source.selectedNativeOriginResult(source.history, first, firstHash, firstResult, len(firstResultRaw)-1)
				require.ErrorIs(t, e, drwa.ErrFinalityImport)
				_, e = source.selectedNativeOriginResult(source.history, genesis, firstHash, firstResult, source.history.maxBytes)
				require.ErrorIs(t, e, drwa.ErrFinalityImport)
				_, e = source.selectedNativeOriginResult(source.history, first, firstHash, nil, source.history.maxBytes)
				require.ErrorIs(t, e, drwa.ErrFinalityImport)
				for _, unavailable := range []data.BaseExecutionResultHandler{&block.ExecutionResult{}, &block.MetaExecutionResult{}} {
					_, e = source.selectedNativeOriginResult(source.history, first, firstHash, unavailable, source.history.maxBytes)
					require.ErrorIs(t, e, drwa.ErrFinalityImport)
				}
				source.storage = dataRetriever.NewChainStorer()
				_, e = source.selectedNativeOriginResult(source.history, first, firstHash, firstResult, source.history.maxBytes)
				require.ErrorIs(t, e, drwa.ErrFinalityImport)
				source.storage = storage
			})
			t.Run("ambiguous or inconsistent native selected path refuses", func(t *testing.T) {
				// Negative native dependency fixtures, not alternative
				// accepted authority or a positive canonical observation.
				refuse := func(candidate data.HeaderHandler, origin []byte) {
					digest := store(candidate)
					selected := makeResult(candidate, digest, root)
					raw, e := mar.Marshal(selected)
					require.NoError(t, e)
					require.NoError(t, results.PutInEpoch(digest, raw, 0))
					chain.SetLastExecutionInfo(candidate, selected)
					bound := binding
					bound.Predecessor = digest
					require.ErrorIs(t, source.verifySelectedNativeHistory(bound, origin), drwa.ErrFinalityImport)
					chain.SetLastExecutionInfo(prior, result)
					require.Equal(t, priorHash, store(prior))
				}
				ambiguous := newHeader(2, first, firstHash)
				require.NoError(t, ambiguous.SetExecutionResultsHandlers([]data.BaseExecutionResultHandler{firstResult, firstResult}))
				refuse(ambiguous, firstHash)
				badLink := newHeader(2, first, firstHash)
				require.NoError(t, badLink.SetPrevRandSeed([]byte("inconsistent native dependency")))
				refuse(badLink, nil)
				badChain := newHeader(2, first, firstHash)
				require.NoError(t, badChain.SetChainID([]byte("different fixture chain")))
				refuse(badChain, nil)
			})
			t.Run("malformed persisted carried result refuses complete state walk", func(t *testing.T) {
				// Exercise the complete state walk, not only the origin
				// lookup. Malformed stored items never earn root credit.
				defer func() {
					chain.SetLastExecutionInfo(prior, result)
					require.Equal(t, priorHash, store(prior))
				}()
				var absentBase data.BaseExecutionResultHandler = &block.ExecutionResult{}
				if shard == core.MetachainShardId {
					absentBase = &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{}}
				}
				for _, tc := range []struct {
					name    string
					carried []data.BaseExecutionResultHandler
				}{
					{"missing base", []data.BaseExecutionResultHandler{absentBase}},
					{"duplicate", []data.BaseExecutionResultHandler{firstResult, firstResult}},
					{"wrong hash width", []data.BaseExecutionResultHandler{makeResult(first, []byte{1}, firstRoot)}},
					{"not earlier", []data.BaseExecutionResultHandler{makeResult(prior, priorHash, root)}},
				} {
					t.Run(tc.name, func(t *testing.T) {
						candidate := newHeader(2, first, firstHash)
						require.NoError(t, candidate.SetExecutionResultsHandlers(tc.carried))
						digest := store(candidate)
						selected := makeResult(candidate, digest, root)
						raw, e := mar.Marshal(selected)
						require.NoError(t, e)
						require.NoError(t, results.PutInEpoch(digest, raw, 0))
						chain.SetLastExecutionInfo(candidate, selected)
						bound := binding
						bound.Predecessor = digest
						var seen [][]byte
						err := source.VerifyNativeInitialSelectedState(bound, func(selected []byte, _ bool) error {
							seen = append(seen, bytes.Clone(selected))
							return nil
						})
						require.ErrorIs(t, err, drwa.ErrFinalityImport)
						require.Equal(t, [][]byte{root}, seen, "only current committed root visited")
					})
				}
			})
			t.Run("unavailable original birth owner", func(t *testing.T) {
				require.Nil(t, newNativeAcceptedHistory(nil, chain, validator, integrity, nonce, func() *drwa.DeploymentIdentity { return identity }, shard, chainID, 4096))
				chain.SetGenesisHeaderHash(nil)
				require.Nil(t, newNativeAcceptedHistory(source, chain, validator, integrity, nonce, func() *drwa.DeploymentIdentity { return identity }, shard, chainID, 4096))
				chain.SetGenesisHeaderHash(priorHash)
				require.Nil(t, newNativeAcceptedHistory(source, chain, validator, integrity, nonce, func() *drwa.DeploymentIdentity { return identity }, shard, chainID, 4096))
				chain.SetGenesisHeaderHash(genesisHash)
				require.ErrorIs(t, (&drwaFinalityEvidence{}).verifySelectedNativeHistory(binding, nil), drwa.ErrFinalityImport)
				missing := binding
				missing.Predecessor = nil
				require.ErrorIs(t, source.verifySelectedNativeHistory(missing, nil), drwa.ErrFinalityImport)
			})
			t.Run("index unavailable", func(t *testing.T) {
				index, e := storage.GetStorer(dataRetriever.GetHdrNonceHashDataUnit(shard))
				require.NoError(t, e)
				require.NoError(t, index.Remove(nonce.ToByteSlice(1)))
				require.ErrorIs(t, source.verifySelectedNativeHistory(binding, nil), drwa.ErrFinalityImport)
				require.Equal(t, firstHash, store(first))
			})
			t.Run("ancestor unavailable", func(t *testing.T) {
				headers, e := storage.GetStorer(dataRetriever.GetHeadersDataUnit(shard))
				require.NoError(t, e)
				require.NoError(t, headers.Remove(firstHash))
				require.ErrorIs(t, source.verifySelectedNativeHistory(binding, nil), drwa.ErrFinalityImport)
				require.Equal(t, firstHash, store(first))
			})
			t.Run("wrong kind stored in native header unit refuses", func(t *testing.T) {
				digest := hash.Compute(string(resultRaw))
				require.NoError(t, storage.Put(dataRetriever.GetHeadersDataUnit(shard), digest, resultRaw))
				remaining := source.history.maxBytes
				_, e := source.canonicalStoredHeader(source.history, digest, &remaining)
				require.ErrorIs(t, e, drwa.ErrFinalityImport)
			})
			t.Run("stale selected native parent", func(t *testing.T) {
				chain.SetLastExecutedBlockHeaderAndRootHash(first, firstHash, root)
				require.ErrorIs(t, source.verifySelectedNativeHistory(binding, nil), drwa.ErrFinalityImport)
				chain.SetLastExecutionInfo(prior, result)
			})
			t.Run("selected parent changes during native read", func(t *testing.T) {
				interrupted := false
				source.storage = &nativeHistoryReadInterruption{StorageService: storage, beforeGet: func(unit dataRetriever.UnitType, key []byte) {
					if !interrupted && unit == dataRetriever.GetHeadersDataUnit(shard) && bytes.Equal(key, firstHash) {
						interrupted = true
						chain.SetLastExecutedBlockHeaderAndRootHash(first, firstHash, root)
					}
				}}
				require.ErrorIs(t, source.verifySelectedNativeHistory(binding, nil), drwa.ErrFinalityImport)
				require.True(t, interrupted)
				source.storage = storage
				chain.SetLastExecutionInfo(prior, result)
			})
			t.Run("same selected hash with inconsistent native execution owner", func(t *testing.T) {
				chain.SetLastExecutedBlockHeaderAndRootHash(first, priorHash, root)
				require.ErrorIs(t, source.verifySelectedNativeHistory(binding, nil), drwa.ErrFinalityImport)
				chain.SetLastExecutionInfo(prior, result)
				wrongBase := *base
				wrongBase.HeaderRound = first.GetRound()
				var wrong data.BaseExecutionResultHandler
				if shard == core.MetachainShardId {
					wrong = &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{BaseExecutionResult: &wrongBase}}
				} else {
					wrong = &block.ExecutionResult{BaseExecutionResult: &wrongBase}
				}
				chain.SetLastExecutionInfo(prior, wrong)
				require.ErrorIs(t, source.verifySelectedNativeHistory(binding, nil), drwa.ErrFinalityImport)
				chain.SetLastExecutionInfo(prior, result)
				source.storage = dataRetriever.NewChainStorer()
				require.ErrorIs(t, source.verifySelectedNativeHistory(binding, nil), drwa.ErrFinalityImport)
				source.storage = storage
				require.NoError(t, results.PutInEpoch(priorHash, genesisRaw, 0))
				require.ErrorIs(t, source.verifySelectedNativeHistory(binding, nil), drwa.ErrFinalityImport)
				require.NoError(t, results.PutInEpoch(priorHash, resultRaw, 0))
			})
			t.Run("network root is not the local root selection", func(t *testing.T) {
				wrong := binding
				wrong.GenesisRoot = bytes.Clone(root)
				require.ErrorIs(t, source.verifySelectedNativeHistory(wrong, nil), drwa.ErrFinalityImport)
			})
			t.Run("unavailable native writer result", func(t *testing.T) {
				require.NoError(t, results.Remove(priorHash))
				require.ErrorIs(t, source.verifySelectedNativeHistory(binding, nil), drwa.ErrFinalityImport)
				require.NoError(t, results.PutInEpoch(priorHash, resultRaw, 0))
			})
			t.Run("unavailable deployment", func(t *testing.T) {
				currentIdentity = nil
				require.ErrorIs(t, source.verifySelectedNativeHistory(binding, nil), drwa.ErrFinalityImport)
				currentIdentity = identity
			})
			t.Run("original identity closes during native read", func(t *testing.T) {
				interrupted := false
				source.storage = &nativeHistoryReadInterruption{StorageService: storage, beforeGet: func(unit dataRetriever.UnitType, key []byte) {
					if !interrupted && unit == dataRetriever.GetHeadersDataUnit(shard) && bytes.Equal(key, firstHash) {
						interrupted = true
						currentIdentity = nil
					}
				}}
				require.ErrorIs(t, source.verifySelectedNativeHistory(binding, nil), drwa.ErrFinalityImport)
				require.True(t, interrupted)
				source.storage = storage
				currentIdentity = identity
			})
			t.Run("unavailable aggregate history", func(t *testing.T) {
				limit := source.history.maxBytes
				source.history.maxBytes = len(resultRaw) + len(firstHash)
				require.ErrorIs(t, source.verifySelectedNativeHistory(binding, nil), drwa.ErrFinalityImport)
				source.history.maxBytes = limit
			})
			t.Run("local genesis mutation refuses", func(t *testing.T) {
				chain.SetGenesisHeaderHash(bytes.Clone(priorHash))
				require.ErrorIs(t, source.verifySelectedNativeHistory(binding, nil), drwa.ErrFinalityImport)
				chain.SetGenesisHeaderHash(genesisHash)
				require.NoError(t, chain.SetGenesisHeader(prior))
				require.ErrorIs(t, source.verifySelectedNativeHistory(binding, nil), drwa.ErrFinalityImport)
				require.NoError(t, chain.SetGenesisHeader(genesis))
				source.history.chainID = nil
				require.ErrorIs(t, source.verifySelectedNativeHistory(binding, nil), drwa.ErrFinalityImport)
				source.history.chainID = chainID
				if shard == core.MetachainShardId {
					source.history.genesis = bytes.Clone(resultRaw)
					require.ErrorIs(t, source.verifySelectedNativeHistory(binding, nil), drwa.ErrFinalityImport)
					source.history.genesis = bytes.Clone(genesisRaw)
				}
			})
			require.NoError(t, source.verifySelectedNativeHistory(binding, nil))
			// The native path must be retrieved through the actual reopened
			// writer units, without any in-memory history index or LEG pins.
			require.NoError(t, storage.CloseAll())
			storage = openStorage()
			source.storage = storage
			source.history = newNativeAcceptedHistory(source, chain, validator, integrity, nonce,
				func() *drwa.DeploymentIdentity { return currentIdentity }, shard, chainID, qualEvidenceLimits().AggregateBytes)
			require.NotNil(t, source.history)
			require.NoError(t, source.verifySelectedNativeHistory(binding, nil))
			held, err := source.readSelectedNativeHistory(binding, firstHash)
			require.NoError(t, err)
			require.Equal(t, firstRoot, held)
			require.ErrorIs(t, plane.VerifyNativeInitialPlaneHistory(binding), drwa.ErrFinalityImport)
			_, holderAvailable = any(source).(drwa.NativeHolderHistorySource)
			require.False(t, holderAvailable)
		})
	}
}
