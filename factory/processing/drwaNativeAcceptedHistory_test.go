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
	storagePkg "github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/bootstrapMocks"
	consensusMock "github.com/multiversx/mx-chain-go/testscommon/consensus"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/mainFactoryMocks"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/trie"
	"github.com/multiversx/mx-chain-go/vm"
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

func (s *r22HistoryUnitUnavailable) GetStorer(unit dataRetriever.UnitType) (storagePkg.Storer, error) {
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

type y05InitialCursorStoreFault struct {
	storagePkg.Storer
	getKey, putKey     []byte
	getErr, putErr     error
	getCalls, putCalls int
}

func (s *y05InitialCursorStoreFault) Get(key []byte) ([]byte, error) {
	if s.getErr != nil && bytes.Equal(key, s.getKey) {
		s.getCalls++
		return nil, s.getErr
	}
	return s.Storer.Get(key)
}

func (s *y05InitialCursorStoreFault) Put(key, value []byte) error {
	if s.putErr != nil && bytes.Equal(key, s.putKey) {
		s.putCalls++
		return s.putErr
	}
	return s.Storer.Put(key, value)
}

func TestC2JCanonicalInitialPredecessor(t *testing.T) {
	nativeAcceptedHistorySelectedPath(t, false, false, true)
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

func nativeAcceptedHistorySelectedPath(t *testing.T, balanced, d01Only bool, c2jOnly ...bool) {
	t.Helper()
	shards := []uint32{core.MetachainShardId, 0}
	if len(c2jOnly) != 0 && c2jOnly[0] {
		shards = []uint32{0}
	}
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
			var genesisRoot []byte
			if len(c2jOnly) != 0 && c2jOnly[0] {
				limits := qualStageALimits()
				qualSP225PopulateGenesisStore(t, accounts, limits.Records, limits.RetainedBytes, limits.NewRecordsPerEpoch)
				root, readErr := accounts.RootHash()
				require.NoError(t, readErr)
				genesisRoot = root
			} else {
				genesisRoot = put("genesis")
			}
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
			var c2jMeta1, c2jMeta2 *block.MetaBlock
			var c2jMeta1Hash, c2jMeta2Hash []byte
			if len(c2jOnly) != 0 && c2jOnly[0] {
				c2jMeta1 = &block.MetaBlock{Nonce: 1, Round: 1, Epoch: 0, PrevHash: metaHash,
					PrevRandSeed: metaGenesis.RandSeed, RandSeed: []byte{2}, ChainID: chainID,
					SoftwareVersion: []byte("fixture"), RootHash: genesisRoot}
				raw, e := mar.Marshal(c2jMeta1)
				require.NoError(t, e)
				c2jMeta1Hash = hash.Compute(string(raw))
				c2jMeta2 = &block.MetaBlock{Nonce: 2, Round: 2, Epoch: 0, PrevHash: c2jMeta1Hash,
					PrevRandSeed: c2jMeta1.RandSeed, RandSeed: []byte{3}, ChainID: chainID,
					SoftwareVersion: []byte("fixture"), RootHash: genesisRoot,
					MiniBlockHeaders: []block.MiniBlockHeader{{Hash: hash.Compute("unprocessed cross miniblock"),
						SenderShardID: core.MetachainShardId, ReceiverShardID: shard, TxCount: 1}}}
				raw, e = mar.Marshal(c2jMeta2)
				require.NoError(t, e)
				c2jMeta2Hash = hash.Compute(string(raw))
			}
			first := newHeader(1, genesis, genesisHash)
			if c2jMeta1 != nil {
				first.(*block.HeaderV3).MetaBlockHashes = [][]byte{c2jMeta1Hash}
			}
			firstHash := store(first)
			prior := newHeader(2, first, firstHash)
			if c2jMeta2 != nil {
				prior.(*block.HeaderV3).MetaBlockHashes = [][]byte{c2jMeta2Hash}
			}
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
			retained, retentionErr := newDRWAFinalityEvidenceRetention(testscommon.CreateMemUnit(), hash.Size(), 20, 8192, true)
			require.NoError(t, retentionErr)
			source.retention = retained
			currentIdentity := identity
			source.history = newNativeAcceptedHistory(source, chain, validator, integrity, nonce, func() *drwa.DeploymentIdentity { return currentIdentity }, shard, chainID, qualEvidenceLimits().AggregateBytes)
			require.NotNil(t, source.history)
			if c2jMeta1 != nil {
				c2jCanonicalInitialPredecessorFixture(t, source, chain, storage, identity, genesisRoot,
					metaGenesis, c2jMeta1, c2jMeta1Hash, c2jMeta2, c2jMeta2Hash,
					prior, priorHash, root, shard, hash, mar)
				return
			}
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
				source.retention = retained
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
				// The retained record's epoch must agree with its encoded
				// native origin before this reader uses any finalized tuple.
				wrongEpoch := ref
				wrongEpoch.Consumer = hash.Compute("SYNTHETIC wrong epoch reference")
				epochHeader := *first.(*block.HeaderV3)
				epochHeader.Round++
				epochRaw, marshalErr := mar.Marshal(&epochHeader)
				require.NoError(t, marshalErr)
				epochHash := hash.Compute(string(epochRaw))
				require.NoError(t, pins.retainRegistrationAck(wrongEpoch, []drwa.RegistrationAckRecordSnapshot{
					{Unit: dataRetriever.BlockHeaderUnit, Shard: shard, Epoch: epochHeader.GetEpoch() + 1, Hash: epochHash, Record: epochRaw},
				}))
				_, _, readErr = source.ReadFinalizedRegistrationResult(context.Background(), wrongEpoch)
				require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
				require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(readErr))
				// Native last-executed history alone cannot settle the hold.
				_, _, readErr = source.ReadFinalizedRegistrationResult(context.Background(), ref)
				require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
				// No finalized tuple has passed the held origin yet: the
				// reference awaits history (retried, never a refusal).
				require.Equal(t, vm.DRWAPending, vm.ClassOfDRWAError(readErr))
				chain.SetFinalBlockInfo(prior.GetNonce(), priorHash, root)
				genesisNonce := source.history.genesisNonce
				source.history.genesisNonce = first.GetNonce()
				_, _, readErr = source.ReadFinalizedRegistrationResult(context.Background(), ref)
				source.history.genesisNonce = genesisNonce
				require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
				require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(readErr),
					"an origin at the admitted genesis cannot be a later finalized registration")
				// Lane I item 3: this node's own identity unit is node-local.
				deployment := source.history.deployment
				source.history.deployment = func() *drwa.DeploymentIdentity { return nil }
				_, _, readErr = source.ReadFinalizedRegistrationResult(context.Background(), ref)
				source.history.deployment = deployment
				require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
				require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(readErr))
				// This node's own open identity record fails to decode: its
				// startup bytes, never a public ACK refusal; the cause is kept.
				identityCodec, identityFault, identityHits := source.marshaller, errors.New("SYNTHETIC local identity decoder fault"), 0
				source.marshaller = &r24S04HistoryCodec{Marshalizer: identityCodec, fault: identityFault, hits: &identityHits,
					decodeBytes: currentIdentity.Header()}
				_, _, readErr = source.ReadFinalizedRegistrationResult(context.Background(), ref)
				source.marshaller = identityCodec
				require.ErrorIs(t, readErr, identityFault)
				require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
				require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(readErr))
				require.Equal(t, 1, identityHits)
				anchor, observed, readErr := source.ReadFinalizedRegistrationResult(context.Background(), ref)
				require.NoError(t, readErr)
				require.Equal(t, priorHash, anchor.GetHash())
				require.Equal(t, root, anchor.GetRootHash())
				require.Equal(t, firstResult, observed)
				// Every read of this node's own anchor writer record that fails
				// on a closed store keeps the cause, the refusal sentinel and the
				// node-local class, including the nested re-read of the anchor
				// check (verifyRegistrationFinalizedAnchor).
				anchorReads, failAt := 0, 0
				source.storage = &r24S04HistoryStorage{StorageService: storage, epochFault: func(key []byte, _ uint32) error {
					if !bytes.Equal(key, priorHash) {
						return nil
					}
					anchorReads++
					if anchorReads == failAt {
						return storagePkg.ErrDBIsClosed
					}
					return nil
				}}
				_, _, readErr = source.ReadFinalizedRegistrationResult(context.Background(), ref)
				require.NoError(t, readErr)
				total := anchorReads
				require.GreaterOrEqual(t, total, 2, "the anchor check reads the record and re-reads it")
				for failAt = 1; failAt <= total; failAt++ {
					anchorReads = 0
					_, _, readErr = source.ReadFinalizedRegistrationResult(context.Background(), ref)
					require.ErrorIs(t, readErr, storagePkg.ErrDBIsClosed, "anchor writer read %d of %d keeps the store cause", failAt, total)
					require.ErrorIs(t, readErr, drwa.ErrFinalityImport, "anchor writer read %d of %d", failAt, total)
					require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(readErr), "anchor writer read %d of %d", failAt, total)
				}
				source.storage = storage
				// Lane I item 3 (round 2 M20): the identity is gone only at
				// the final accepted-genesis re-check of this read: this
				// node's own identity unit keeps its class, it does not join
				// the moved-tuple refusal.
				calls := 0
				source.history.deployment = func() *drwa.DeploymentIdentity { calls++; return deployment() }
				_, _, readErr = source.ReadFinalizedRegistrationResult(context.Background(), ref)
				require.NoError(t, readErr)
				require.GreaterOrEqual(t, calls, 2)
				last, seen := calls, 0
				source.history.deployment = func() *drwa.DeploymentIdentity {
					seen++
					if seen >= last {
						return nil
					}
					return deployment()
				}
				_, _, readErr = source.ReadFinalizedRegistrationResult(context.Background(), ref)
				source.history.deployment = deployment
				require.Equal(t, last, seen, "only the final re-check saw no identity")
				require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
				require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(readErr))
				// Native storage unit unavailable, and then a canceled read
				// after the first genuine header lookup. No history is invented.
				source.storage = &r22HistoryUnitUnavailable{StorageService: storage, failure: outage}
				_, _, readErr = source.ReadFinalizedRegistrationResult(context.Background(), ref)
				require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
				// This node's own committed header record of the walk is
				// missing: node-local (the cause is kept), never a refusal.
				headerMiss := errors.New("SYNTHETIC: own header record miss")
				source.storage = &laneI3CHeaderReadFault{StorageService: storage, unit: dataRetriever.GetHeadersDataUnit(shard), key: priorHash, err: headerMiss}
				_, _, readErr = source.ReadFinalizedRegistrationResult(context.Background(), ref)
				require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
				require.ErrorIs(t, readErr, headerMiss)
				require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(readErr))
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
				require.Equal(t, vm.DRWAPending, vm.ClassOfDRWAError(readErr))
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
				// Settled-head walk: this node's own writer record of the
				// anchor is missing. The read keeps its node-local class
				// (rule F split from the anchor tuple comparison).
				require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(readErr))
				require.ErrorContains(t, readErr, "local DRWA record unavailable")
				// The final tuple is published before the writer stores the
				// results it names (shardblock.go CommitBlock: updateState,
				// then saveExecutedData, then the writer publication). Above
				// this node's last publication the same miss is a record still
				// in flight: pending, retried at the next wake, never a stop.
				source.history.registrationWriterPublished = func() uint64 { return prior.GetNonce() - 1 }
				_, _, readErr = source.ReadFinalizedRegistrationResult(context.Background(), ref)
				require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
				require.True(t, drwa.NativeHistoryNotHeld(readErr), "the store cause is kept")
				require.Equal(t, vm.DRWAPending, vm.ClassOfDRWAError(readErr))
				// Once the writer has published the anchor's tuple, the miss is
				// this node's own record fault again.
				source.history.registrationWriterPublished = func() uint64 { return prior.GetNonce() }
				_, _, readErr = source.ReadFinalizedRegistrationResult(context.Background(), ref)
				require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(readErr))
				require.True(t, drwa.NativeHistoryNotHeld(readErr), "the store cause is kept")
				require.ErrorContains(t, readErr, "local DRWA record unavailable")
				source.history.registrationWriterPublished = nil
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
				// This node's own writer record of the origin is missing:
				// node-local, never a refusal of the chain.
				require.ErrorIs(t, readErr, vm.ErrDRWAExecution)
				require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(readErr))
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
				require.Equal(t, vm.DRWAPending, vm.ClassOfDRWAError(readErr),
					"a finalized selection changed during this read and must be retried")
				source.storage = storage
				chain.SetFinalBlockInfo(prior.GetNonce(), priorHash, root)
				// The actual selected origin itself is delegated to the
				// current native result reader, not historic membership.
				chain.SetFinalBlockInfo(first.GetNonce(), firstHash, firstRoot)
				_, _, readErr = source.ReadFinalizedRegistrationResult(context.Background(), ref)
				require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
				require.Equal(t, vm.DRWAPending, vm.ClassOfDRWAError(readErr))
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
			t.Run("INITIAL cursor rejects invalid mode and local progress store faults", func(t *testing.T) {
				beforeRoot, rootErr := accounts.RootHash()
				require.NoError(t, rootErr)
				beforeJournal := accounts.JournalLen()
				oldRetention, oldCursor := source.retention, source.initialNativeCursor
				defer func() {
					source.retention, source.initialNativeCursor = oldRetention, oldCursor
				}()

				invalid := source.resumeInitialNativeHistory(binding, 0, nil, nil)
				require.ErrorIs(t, invalid, drwa.ErrFinalityImport)
				require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(invalid))
				require.Same(t, oldCursor, source.initialNativeCursor)

				checkpointStore := testscommon.CreateMemUnit()
				checkpointPins, pinErr := newDRWAFinalityEvidenceRetention(checkpointStore, hash.Size(), 20, 8192, true)
				require.NoError(t, pinErr)
				semantics := []byte("selected INITIAL checkpoint read fault")
				identity, identityErr := source.initialNativeCheckpointIdentity(binding, initialNativeCanonical, semantics)
				require.NoError(t, identityErr)
				readCause := errors.New("SYNTHETIC-FIXTURE: checkpoint store read failed")
				readFault := &y05InitialCursorStoreFault{Storer: checkpointStore,
					getKey: initialNativeCheckpointKey(identity), getErr: readCause}
				checkpointPins.store = readFault
				source.retention, source.initialNativeCursor = checkpointPins, nil
				readErr := source.resumeInitialNativeHistory(binding, initialNativeCanonical, nil, nil, semantics)
				require.ErrorIs(t, readErr, readCause)
				require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(readErr))
				require.Equal(t, 1, readFault.getCalls)
				require.Nil(t, source.initialNativeCursor)

				cursorStore := testscommon.CreateMemUnit()
				cursorPins, pinErr := newDRWAFinalityEvidenceRetention(cursorStore, hash.Size(), 20, 8192, true)
				require.NoError(t, pinErr)
				writeCause := errors.New("SYNTHETIC-FIXTURE: cursor store write failed")
				writeFault := &y05InitialCursorStoreFault{Storer: cursorStore,
					putKey: initialNativeCursorStoreKey(initialNativeCanonical), putErr: writeCause}
				cursorPins.store = writeFault
				source.retention, source.initialNativeCursor = cursorPins, nil
				writeErr := source.resumeInitialNativeHistory(binding, initialNativeCanonical, nil, nil)
				require.ErrorIs(t, writeErr, writeCause)
				require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(writeErr))
				require.Equal(t, 1, writeFault.putCalls)
				require.Nil(t, source.initialNativeCursor)
				_, missingErr := cursorStore.Get(initialNativeCursorStoreKey(initialNativeCanonical))
				require.ErrorIs(t, missingErr, storagePkg.ErrKeyNotFound)

				afterRoot, rootErr := accounts.RootHash()
				require.NoError(t, rootErr)
				require.Equal(t, beforeRoot, afterRoot)
				require.Equal(t, beforeJournal, accounts.JournalLen())
			})
			t.Run("initial spill verifies each selected root and stops on verifier refusal", func(t *testing.T) {
				var roots [][]byte
				var genesisFlags []bool
				var visited []uint64
				err := source.walkSelectedNativeInitialHistory(binding, func(selected []byte, isGenesis bool) error {
					roots = append(roots, bytes.Clone(selected))
					genesisFlags = append(genesisFlags, isGenesis)
					return nil
				}, func(header data.HeaderHandler) error {
					visited = append(visited, header.GetNonce())
					return nil
				})
				require.NoError(t, err)
				require.Equal(t, [][]byte{root, firstRoot, genesis.GetRootHash()}, roots)
				require.Equal(t, []bool{false, false, true}, genesisFlags)
				require.Equal(t, []uint64{2, 1}, visited)

				refusal := errors.New("selected root verifier refused")
				visited = nil
				err = source.walkSelectedNativeInitialHistory(binding, func(selected []byte, isGenesis bool) error {
					require.Equal(t, root, selected)
					require.False(t, isGenesis)
					return refusal
				}, func(header data.HeaderHandler) error {
					visited = append(visited, header.GetNonce())
					return nil
				})
				require.ErrorIs(t, err, refusal)
				require.Equal(t, []uint64{2}, visited, "refusal stops before reading earlier state")

				genesisRefusal := errors.New("selected genesis root verifier refused")
				roots = nil
				genesisFlags = nil
				err = source.walkSelectedNativeInitialHistory(binding, func(selected []byte, isGenesis bool) error {
					roots = append(roots, bytes.Clone(selected))
					genesisFlags = append(genesisFlags, isGenesis)
					if isGenesis {
						return genesisRefusal
					}
					return nil
				}, nil)
				require.ErrorIs(t, err, genesisRefusal)
				require.Equal(t, [][]byte{root, firstRoot, genesis.GetRootHash()}, roots)
				require.Equal(t, []bool{false, false, true}, genesisFlags)
			})
			t.Run("composite mode binds and rechecks one selected native history", func(t *testing.T) {
				require.NoError(t, source.BeginNativeInitialComposite(binding))
				defer source.EndNativeInitialComposite(false)
				other := binding
				other.Root = hash.Compute("different selected native root")
				require.ErrorIs(t, source.meteredInitialNativeHistory(other, initialNativeCanonical, nil, nil),
					drwa.ErrFinalityImport, "a different selected root cannot inherit composite progress")
				require.NoError(t, source.meteredInitialNativeHistory(binding, initialNativeCanonical, nil, nil))
				require.True(t, source.initialCompositeDone[initialNativeCanonical])
				require.NoError(t, source.meteredInitialNativeHistory(binding, initialNativeCanonical, nil, nil),
					"completed progress is accepted only after rechecking the current native owners")
			})
			t.Run("initial cursor completes once and resets after a visitor refusal", func(t *testing.T) {
				var roots [][]byte
				verify := func(selected []byte, _ bool) error {
					roots = append(roots, bytes.Clone(selected))
					return nil
				}
				for step := 0; step < 4; step++ {
					err := source.resumeInitialNativeHistory(binding, initialNativeState, verify, nil)
					if err == nil {
						break
					}
					require.ErrorIs(t, err, drwa.ErrInitialHistoryIncomplete)
				}
				require.Equal(t, [][]byte{root, firstRoot, genesis.GetRootHash()}, roots)
				require.NotNil(t, source.initialNativeCursor)
				require.True(t, source.initialNativeCursor.Completed)
				require.NoError(t, source.resumeInitialNativeHistory(binding, initialNativeState, verify, nil))
				require.Len(t, roots, 3, "completed history never repeats a root callback")
				source.initialNativeCursor = nil

				refusal := errors.New("native header visitor refused")
				err := source.resumeInitialNativeHistory(binding, initialNativeCanonical, nil, func(header data.HeaderHandler) error {
					require.Equal(t, uint64(2), header.GetNonce())
					return refusal
				})
				require.ErrorIs(t, err, refusal)
				require.Nil(t, source.initialNativeCursor, "a refusal before progress discards the cursor")

				rootRefusal := errors.New("committed root verifier refused")
				err = source.resumeInitialNativeHistory(binding, initialNativeState, func(selected []byte, isGenesis bool) error {
					require.Equal(t, root, selected)
					require.False(t, isGenesis)
					return rootRefusal
				}, nil)
				require.ErrorIs(t, err, rootRefusal)
				require.Nil(t, source.initialNativeCursor, "root refusal also discards incomplete progress")

				err = source.resumeInitialNativeHistory(binding, initialNativeCanonical, nil, nil)
				require.ErrorIs(t, err, drwa.ErrInitialHistoryIncomplete)
				require.NotNil(t, source.initialNativeCursor)
				source.initialNativeCursor.child = &block.HeaderV3{Nonce: 99, PrevHash: hash.Compute("wrong native ancestor")}
				err = source.resumeInitialNativeHistory(binding, initialNativeCanonical, nil, nil)
				require.ErrorIs(t, err, drwa.ErrFinalityImport,
					"a cursor cannot bridge an invalid native header link")
				require.Nil(t, source.initialNativeCursor)

				identity, digestErr := source.initialNativeBindingDigest(binding)
				require.NoError(t, digestErr)
				source.initialNativeCursor = &initialNativeHistoryCursor{Mode: initialNativeOwnShard,
					Binding: identity, Next: bytes.Clone(source.history.genesisHash), First: true}
				err = source.resumeInitialNativeHistory(binding, initialNativeOwnShard, nil, nil)
				require.ErrorIs(t, err, drwa.ErrFinalityImport,
					"own-shard history cannot start at genesis without any selected predecessor")
				require.Nil(t, source.initialNativeCursor)

				verifyAgain := func([]byte, bool) error { return nil }
				err = source.resumeInitialNativeHistory(binding, initialNativeState, verifyAgain, nil)
				require.ErrorIs(t, err, drwa.ErrInitialHistoryIncomplete)
				require.NotNil(t, source.initialNativeCursor)
				source.initialNativeCursor.Next = bytes.Clone(source.history.genesisHash)
				source.initialNativeCursor.child = nil
				source.initialNativeCursor.PendingCount = 1
				err = source.resumeInitialNativeHistory(binding, initialNativeState, verifyAgain, nil)
				require.ErrorIs(t, err, drwa.ErrFinalityImport,
					"a pending carried result cannot disappear at selected genesis")
				require.Nil(t, source.initialNativeCursor)

				source.initialNativeCursor = &initialNativeHistoryCursor{Mode: initialNativeCanonical,
					Binding: identity, Next: hash.Compute("missing retained selected ancestor")}
				err = source.resumeInitialNativeHistory(binding, initialNativeCanonical, nil, nil)
				require.ErrorIs(t, err, drwa.ErrFinalityImport,
					"an unavailable canonical header cannot advance the persisted cursor")
				require.Nil(t, source.initialNativeCursor)

				source.initialNativeCursor = &initialNativeHistoryCursor{Version: 1, Mode: initialNativeCanonical,
					Binding: identity, Next: bytes.Clone(priorHash), First: true,
					CarriedDigest: make([]byte, hash.Size()),
					saved: &initialNativeHistoryCursor{Version: 1, Mode: initialNativeCanonical,
						Binding: identity, Next: bytes.Clone(firstHash), ChildHash: hash.Compute("different replayed child")}}
				err = source.resumeInitialNativeHistory(binding, initialNativeCanonical, nil, nil)
				require.ErrorIs(t, err, drwa.ErrFinalityImport,
					"a saved cursor must match its replayed authenticated prefix")
				require.Nil(t, source.initialNativeCursor)
			})
			if shard != core.MetachainShardId {
				t.Run("initial history spans several metered native reads", func(t *testing.T) {
					oldLimit := source.history.maxBytes
					defer func() { source.history.maxBytes = oldLimit }()
					limit := max(len(firstResultRaw), len(resultRaw))
					for _, item := range []data.HeaderHandler{genesis, first, prior} {
						raw, marshalErr := mar.Marshal(item)
						require.NoError(t, marshalErr)
						cost := len(raw) + hash.Size()
						if item == first {
							cost += len(firstResultRaw)
						}
						if cost > limit {
							limit = cost
						}
					}
					source.history.maxBytes = limit + 1
					require.ErrorIs(t, source.verifySelectedNativeHistory(binding, nil), drwa.ErrFinalityImport,
						"the single-read aggregate cannot contain the complete selected history")
					require.NoError(t, canonical.VerifyNativeInitialCanonicalHistory(binding))
					require.NoError(t, source.VerifyNativeInitialSelectedState(binding, func([]byte, bool) error { return nil }))
				})
				t.Run("authenticated long lag carries beyond one record allowance", func(t *testing.T) {
					const depth = 24
					oldLimit := source.history.maxBytes
					defer func() {
						source.history.maxBytes = oldLimit
						chain.SetLastExecutionInfo(prior, result)
					}()
					previous, previousHash := prior, priorHash
					var originals []data.BaseExecutionResultHandler
					var records []data.HeaderHandler
					var digests [][]byte
					appendRecord := func(header data.HeaderHandler) data.BaseExecutionResultHandler {
						digest := store(header)
						observed := makeResult(header, digest, root)
						encoded, marshalErr := mar.Marshal(observed)
						require.NoError(t, marshalErr)
						require.NoError(t, results.PutInEpoch(digest, encoded, 0))
						records = append(records, header)
						digests = append(digests, digest)
						previous, previousHash = header, digest
						return observed
					}
					for i := 0; i < depth; i++ {
						origin := newHeader(uint64(i+3), previous, previousHash)
						if i == 0 {
							require.NoError(t, origin.SetExecutionResultsHandlers([]data.BaseExecutionResultHandler{result}))
						}
						originals = append(originals, appendRecord(origin))
					}
					var carrierResult data.BaseExecutionResultHandler
					for i := depth - 1; i >= 0; i-- {
						carrier := newHeader(uint64(2*depth+2-i), previous, previousHash)
						carried := []data.BaseExecutionResultHandler{originals[i]}
						if carrierResult != nil {
							carried = append(carried, carrierResult)
						}
						require.NoError(t, carrier.SetExecutionResultsHandlers(carried))
						carrierResult = appendRecord(carrier)
					}
					chain.SetLastExecutionInfo(previous, carrierResult)
					longBinding := binding
					longBinding.Predecessor = previousHash
					executing := newHeader(previous.GetNonce()+1, previous, previousHash)
					executingRaw, marshalErr := mar.Marshal(executing)
					require.NoError(t, marshalErr)
					longBinding.Executing = hash.Compute(string(executingRaw))
					limit := 0
					for i, header := range records {
						raw, readErr := mar.Marshal(header)
						require.NoError(t, readErr)
						stored, readErr := results.GetFromEpoch(digests[i], 0)
						require.NoError(t, readErr)
						limit = max(limit, len(raw)+len(stored)+hash.Size())
					}
					limit = max(limit, len(genesisRaw)+hash.Size(), len(firstResultRaw)+hash.Size())
					require.Greater(t, depth, limit/hash.Size(), "the old carried-result cutoff must reject this history")
					source.history.maxBytes = limit + 1
					verifyLongLag := func(wantMissing bool) {
						t.Helper()
						completed := false
						incompleteCount := 0
						for attempt := 0; attempt < 2*depth+4; attempt++ {
							err := source.VerifyNativeInitialSelectedState(longBinding, func([]byte, bool) error { return nil })
							if !wantMissing && err == nil {
								completed = true
								break
							}
							if wantMissing && err != nil && !errors.Is(err, drwa.ErrInitialHistoryIncomplete) {
								require.ErrorIs(t, err, drwa.ErrFinalityImport)
								completed = true
								break
							}
							require.ErrorIs(t, err, drwa.ErrInitialHistoryIncomplete,
								"a single invocation may only spend its aggregate evidence allowance")
							incompleteCount++
						}
						require.True(t, completed, "the complete authenticated history must be reached through bounded continuation")
						require.Positive(t, incompleteCount, "the one-record evidence allowance must force continuation")
					}
					verifyLongLag(false)
					require.NoError(t, results.Remove(digests[0]))
					verifyLongLag(true)
				})
			}
			// The valid canonical native path alone does not authenticate
			// an original executing release in this component fixture.
			require.ErrorIs(t, source.VerifyNativeInitialExecutedRelease(binding), drwa.ErrFinalityImport)
			require.ErrorIs(t, (&drwaFinalityEvidence{}).VerifyNativeInitialCanonicalHistory(binding), drwa.ErrFinalityImport)
			// Actual header reachability does NOT establish either plane
			// no-reset history or own-shard applicability.
			var plane drwa.NativeInitialPlaneHistorySource = source
			require.ErrorIs(t, plane.VerifyNativeInitialPlaneHistory(binding), drwa.ErrFinalityImport)
			holder, holderAvailable := any(source).(drwa.NativeHolderHistorySource)
			require.True(t, holderAvailable)
			require.False(t, source.holderHistoryReady(), "native path alone does not install holder history")
			require.ErrorIs(t, holder.VerifyFirstHolderRecord(nil, nil, nil, nil), drwa.ErrFinalityImport)
			t.Run("metered initial native cursor cold replay", func(t *testing.T) {
				unit := testscommon.CreateMemUnit()
				pins, e := newDRWAFinalityEvidenceRetention(unit, hash.Size(), 20, 8192, true)
				require.NoError(t, e)
				original := source.retention
				source.retention = pins
				source.initialNativeCursor = nil
				defer func() { source.retention, source.initialNativeCursor = original, nil }()
				require.ErrorIs(t, source.resumeInitialNativeHistory(binding, initialNativeCanonical, nil, nil),
					drwa.ErrInitialHistoryIncomplete, "one step cannot admit the selected prefix")
				saved, e := source.loadInitialNativeCursor()
				require.NoError(t, e)
				require.Equal(t, firstHash, saved.Next)
				source.initialNativeCursor = nil
				require.NoError(t, source.meteredInitialNativeHistory(binding, initialNativeCanonical, nil, nil),
					"a cold reader must recheck saved progress before completing")
				raw, e := unit.Get([]byte(initialNativeHistoryCursorKey))
				require.NoError(t, e)
				source.initialNativeCursor = nil
				raw[0] ^= 1
				require.NoError(t, unit.Put([]byte(initialNativeHistoryCursorKey), raw))
				require.ErrorIs(t, source.meteredInitialNativeHistory(binding, initialNativeCanonical, nil, nil),
					drwa.ErrFinalityImport, "tampered progress cannot substitute for history")
			})
			t.Run("long authenticated initial cursor", func(t *testing.T) {
				unit := testscommon.CreateMemUnit()
				pins, e := newDRWAFinalityEvidenceRetention(unit, hash.Size(), 20, 8192, true)
				require.NoError(t, e)
				originalRetention := source.retention
				source.retention = pins
				source.initialNativeCursor = nil
				defer func() {
					chain.SetLastExecutionInfo(prior, result)
					source.retention, source.initialNativeCursor = originalRetention, nil
				}()
				deepParent, deepHash := prior, bytes.Clone(priorHash)
				for n := uint64(3); n < 24; n++ {
					next := newHeader(n, deepParent, deepHash)
					deepHash = store(next)
					deepParent = next
				}
				deepResult := makeResult(deepParent, deepHash, root)
				deepRaw, e := mar.Marshal(deepResult)
				require.NoError(t, e)
				require.NoError(t, results.PutInEpoch(deepHash, deepRaw, 0))
				chain.SetLastExecutionInfo(deepParent, deepResult)
				deep := binding
				deep.Predecessor = bytes.Clone(deepHash)
				reads := 0
				originalStorage := source.storage
				source.storage = &nativeHistoryReadInterruption{StorageService: originalStorage,
					beforeGet: func(unit dataRetriever.UnitType, _ []byte) {
						if unit == dataRetriever.GetHeadersDataUnit(shard) {
							reads++
						}
					}}
				defer func() { source.storage = originalStorage }()
				require.ErrorIs(t, source.verifySelectedNativeHistoryFullDepth(deep), drwa.ErrInitialHistoryIncomplete)
				require.Equal(t, drwa.NativeInitialHistoryStepsPerInvocation, reads)
				source.initialNativeCursor = nil // cold reopen of non-authoritative progress
				completed := false
				for attempt := 0; attempt < 8; attempt++ {
					before := reads
					e = source.verifySelectedNativeHistoryFullDepth(deep)
					require.LessOrEqual(t, reads-before, drwa.NativeInitialHistoryStepsPerInvocation)
					if e == nil {
						completed = true
						break
					}
					require.ErrorIs(t, e, drwa.ErrInitialHistoryIncomplete)
				}
				require.True(t, completed, "authenticated long-lag history is resumed, not refused by depth")
			})
			t.Run("N-2 INITIAL cursor node-local causes", func(t *testing.T) {
				claudeN2InitialCursorCauses(t, claudeN2CursorFixture{source: source, binding: binding, storage: storage,
					shard: shard, chain: chain, prior: prior, priorHash: priorHash, result: result, root: root,
					firstHash: firstHash, results: results, newHeader: newHeader, store: store, makeResult: makeResult,
					mar: mar, hash: hash})
			})
			t.Run("pending native results spill across retries", func(t *testing.T) {
				unit := testscommon.CreateMemUnit()
				pins, e := newDRWAFinalityEvidenceRetention(unit, hash.Size(), 20, 8192, true)
				require.NoError(t, e)
				originalRetention := source.retention
				source.retention = pins
				source.initialNativeCursor = nil
				defer func() {
					chain.SetLastExecutionInfo(prior, result)
					source.retention, source.initialNativeCursor = originalRetention, nil
				}()
				headers := map[uint64]data.HeaderHandler{1: first, 2: prior}
				hashes := map[uint64][]byte{1: firstHash, 2: priorHash}
				deepParent, deepHash := prior, bytes.Clone(priorHash)
				for n := uint64(3); n <= 40; n++ {
					next := newHeader(n, deepParent, deepHash)
					var pending []data.BaseExecutionResultHandler
					if n == 3 || n == 22 || n >= 23 {
						pending = append(pending, makeResult(deepParent, deepHash, root))
					}
					if n >= 23 {
						target := n - 20
						pending = append(pending, makeResult(headers[target], hashes[target], root))
					}
					if len(pending) != 0 {
						require.NoError(t, next.SetExecutionResultsHandlers(pending))
					}
					deepHash = store(next)
					writerResult := makeResult(next, deepHash, root)
					writerRaw, marshalErr := mar.Marshal(writerResult)
					require.NoError(t, marshalErr)
					require.NoError(t, results.PutInEpoch(deepHash, writerRaw, 0))
					headers[n], hashes[n] = next, deepHash
					deepParent = next
				}
				deepResult := makeResult(deepParent, deepHash, root)
				deepRaw, e := mar.Marshal(deepResult)
				require.NoError(t, e)
				require.NoError(t, results.PutInEpoch(deepHash, deepRaw, 0))
				chain.SetLastExecutionInfo(deepParent, deepResult)
				deep := binding
				deep.Predecessor = bytes.Clone(deepHash)
				verify := func([]byte, bool) error { return nil }
				for range 2 {
					require.ErrorIs(t, source.meteredInitialNativeHistory(deep, initialNativeState, verify, nil), drwa.ErrInitialHistoryIncomplete)
					require.NotNil(t, source.initialNativeCursor)
					require.LessOrEqual(t, len(source.initialNativeCursor.carried), 1,
						"only the immediate predecessor result may remain live")
				}
				require.GreaterOrEqual(t, source.initialNativeCursor.PendingCount, uint64(16))
				source.initialNativeCursor = nil // cold replay authenticates the spilled locators
				completed := false
				for range 16 {
					e = source.meteredInitialNativeHistory(deep, initialNativeState, verify, nil)
					if source.initialNativeCursor != nil {
						require.LessOrEqual(t, len(source.initialNativeCursor.carried), 1)
					}
					if e == nil {
						completed = true
						break
					}
					require.ErrorIs(t, e, drwa.ErrInitialHistoryIncomplete)
				}
				require.True(t, completed)
			})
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
						// Lane J2, old -> new: the mode closed at the genesis root;
						// it now closes at the first retained historical root. The
						// previous walk's checkpoint is spliced on (the completed
						// record is not replayed), so the walk may end before genesis.
						e = source.VerifyNativeInitialOwnShardApplicability(ctx, selected, func(visited []byte, genesis bool) error {
							if genesis || !bytes.Equal(visited, root) {
								clock.Reset()
							}
							return observe(visited, genesis)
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
						// EXT-6: the DRWA workset has its own AggregateBytes
						// allowance; the native walk is charged separately.
						require.Equal(t, source.history.maxBytes, remaining)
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
					walkLeft := 0
					_, e = source.walkSelectedNativeHistory(binding, head.Origin, nil, nil, &walkLeft)
					require.NoError(t, e)
					walkUsed := source.history.maxBytes - walkLeft
					require.Positive(t, walkUsed)
					read, used, e := source.holderSuccessData(binding, logical, head)
					require.Error(t, e, "selected retained root contains no holder workset")
					require.Empty(t, read)
					require.Greater(t, used, walkUsed, "actual native storage read: %v", e)
					require.LessOrEqual(t, used, walkUsed+source.history.maxBytes)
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
					// This selected native path and its committed system trie have
					// no holder original. The production history owner may prove
					// first use here, but must refuse a retained head or association.
					oldActivation := source.history.localActivation
					defer func() {
						source.history.localActivation = oldActivation
						source.holderSuccessWorkset = nil
						source.holderHistoryData = nil
						source.holderAuthorityData = nil
						source.holderCandidateData = nil
						source.holderCurrentPromotion = nil
						source.holderTime = nil
					}()
					source.history.localActivation = func(uint32, uint64) (bool, error) { return true, nil }
					source.holderSuccessWorkset = actual
					source.holderHistoryData = importer.NativeHolderHistoryData(source)
					source.holderAuthorityData = importer.NativeHolderOriginAuthorityData(source)
					source.holderCandidateData = importer.NativeHolderCandidateData(source)
					source.holderCurrentPromotion = importer.NativeHolderCurrentPromotionData(source)
					source.holderTime = &qualR50SP264InactiveTime{accounts: accounts}
					require.True(t, source.holderHistoryReady())
					require.NoError(t, source.VerifyFirstHolderRecord(ctx, logical, priorHash, root))
					require.ErrorIs(t, source.VerifyFirstHolderRecord(ctx, logical, firstHash, root), drwa.ErrFinalityImport)
					require.ErrorIs(t, source.VerifyFirstHolderRecord(ctx, logical, priorHash, firstRoot), drwa.ErrFinalityImport)
					chain.SetLastExecutionInfo(first, firstResult)
					require.ErrorIs(t, source.VerifyFirstHolderRecord(ctx, logical, priorHash, root), drwa.ErrFinalityImport)
					chain.SetLastExecutionInfo(prior, result)
					_, e = source.RetainedHolderRecord(ctx, logical, priorHash, root)
					require.ErrorIs(t, e, drwa.ErrFinalityImport)
					_, e = source.ReadHolderSuccessAssociation(ctx, logical, head)
					require.ErrorIs(t, e, drwa.ErrFinalityImport)
					var native drwa.NativeHolderRetainedAssociationDataSource = source
					out, e := native.ReadNativeRetainedHolderAssociationData(nil, logical, head, priorHash, root)
					require.ErrorIs(t, e, drwa.ErrFinalityImport)
					require.Empty(t, out)
					currentIdentity = nil
					out, e = native.ReadNativeRetainedHolderAssociationData(ctx, logical, head, priorHash, root)
					require.ErrorIs(t, e, drwa.ErrFinalityImport)
					require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(e))
					require.Empty(t, out)
					currentIdentity = identity
					t.Run("local deployment decoder cause", func(t *testing.T) {
						codec := source.marshaller
						cause := errors.New("SYNTHETIC local deployment decoder fault")
						hits := 0
						source.marshaller = &r24S04HistoryCodec{Marshalizer: codec, fault: cause, hits: &hits, decodeBytes: identity.Header()}
						defer func() { source.marshaller = codec }()
						read, fault := native.ReadNativeRetainedHolderAssociationData(ctx, logical, head, priorHash, root)
						require.Empty(t, read)
						require.ErrorIs(t, fault, cause)
						require.ErrorIs(t, fault, drwa.ErrFinalityImport)
						require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(fault))
						require.Equal(t, 1, hits)
					})
					out, e = native.ReadNativeRetainedHolderAssociationData(ctx, logical, head, priorHash, root)
					require.Error(t, e, "ordinary retained original workset is unavailable")
					require.Empty(t, out)
					require.Equal(t, 2, calls)
					require.Equal(t, source.history.maxBytes, observedRemaining)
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
						require.Equal(t, walkUsed, used, "a refused workset reports only the native walk")
					}

					// F-1: the holder walk runs on the transaction path, so its
					// bound is the uniform AggregateBytes (maxBytes), never the
					// per-role native read budget: a walk longer than maxBytes
					// refuses identically whatever readBytes a node selected; the
					// workset keeps its own allowance and bound.
					func() {
						savedMax, savedRead := source.history.maxBytes, source.history.readBytes
						defer func() { source.history.maxBytes, source.history.readBytes = savedMax, savedRead }()
						source.history.maxBytes = walkUsed - 1
						for _, selection := range []int{0, savedMax, 8388608} {
							source.history.readBytes = selection
							longCalls := 0
							source.holderSuccessData = source.bindSelectedHolderSuccessData(func(selected, key []byte, head drwa.NativeHolderCanonicalHead, remaining int) (drwa.NativeHolderSuccessRead, int, error) {
								longCalls++
								return drwa.NativeHolderSuccessRead{}, 1, drwa.ErrFinalityImport
							})
							_, _, e := source.holderSuccessData(binding, logical, head)
							require.ErrorIs(t, e, drwa.ErrFinalityImport)
							require.Zero(t, longCalls, "a walk over maxBytes refuses before the workset (selection %d)", selection)
						}
						source.history.maxBytes, source.history.readBytes = savedMax, savedRead
						source.holderSuccessData = source.bindSelectedHolderSuccessData(func(selected, key []byte, head drwa.NativeHolderCanonicalHead, remaining int) (drwa.NativeHolderSuccessRead, int, error) {
							require.Equal(t, savedMax, remaining, "the workset keeps its own AggregateBytes allowance")
							return drwa.NativeHolderSuccessRead{}, remaining + 1, nil
						})
						_, _, e := source.holderSuccessData(binding, logical, head)
						require.ErrorIs(t, e, drwa.ErrFinalityImport, "a workset beyond its allowance still refuses")
					}()

					// REVIEW_RECHECK R-1 (lane I): the holder walk decides each
					// cause at its source. The aggregate budget, a link or a
					// content refusal is the same refusal on every node
					// (deterministic, never vm.ErrDRWAExecution); a selected
					// header missing from this node's store, stored bytes that
					// are not the selected record, or a nonce index naming
					// another record are node-local; the workset reader's own
					// class is kept.
					func() {
						savedMax := source.history.maxBytes
						defer func() { source.history.maxBytes = savedMax }()
						worksetErr := error(drwa.ErrFinalityImport)
						source.holderSuccessData = source.bindSelectedHolderSuccessData(func(selected, key []byte, head drwa.NativeHolderCanonicalHead, remaining int) (drwa.NativeHolderSuccessRead, int, error) {
							return drwa.NativeHolderSuccessRead{}, 1, worksetErr
						})
						deterministic := func(label string) {
							t.Helper()
							_, _, e := source.holderSuccessData(binding, logical, head)
							require.Same(t, drwa.ErrFinalityImport, e, label)
							require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(e), label)
						}
						nodeLocal := func(label string) {
							t.Helper()
							_, _, e := source.holderSuccessData(binding, logical, head)
							require.ErrorIs(t, e, vm.ErrDRWAExecution, label)
							require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(e), label)
						}
						source.history.maxBytes = walkUsed - 1
						deterministic("a walk over the aggregate budget")
						source.history.maxBytes = savedMax
						deterministic("a workset content refusal")
						worksetErr = core.NewGetNodeFromDBErrWithKey([]byte("TEST ONLY key"), errors.New("TEST ONLY missing node"), "trie")
						nodeLocal("a workset store fault")
						worksetErr = vm.ErrDRWANativeWorkPending
						_, _, e := source.holderSuccessData(binding, logical, head)
						require.Equal(t, vm.DRWAPending, vm.ClassOfDRWAError(e), "pending workset")
						worksetErr = drwa.ErrFinalityImport

						headers := dataRetriever.GetHeadersDataUnit(shard)
						headerStore, e := storage.GetStorer(headers)
						require.NoError(t, e)
						stored, e := storage.Get(headers, firstHash)
						require.NoError(t, e)
						require.NoError(t, headerStore.Remove(firstHash))
						nodeLocal("a selected header missing from this node's store")
						require.NoError(t, storage.Put(headers, firstHash, append(bytes.Clone(stored), 0)))
						nodeLocal("stored bytes that are not the selected record")
						require.NoError(t, storage.Put(headers, firstHash, stored))
						deterministic("restored")
						indexes := dataRetriever.GetHdrNonceHashDataUnit(shard)
						indexKey := nonce.ToByteSlice(first.GetNonce())
						require.NoError(t, storage.Put(indexes, indexKey, priorHash))
						nodeLocal("a nonce index naming another record")
						require.NoError(t, storage.Put(indexes, indexKey, firstHash))
						deterministic("restored index")
					}()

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
					for _, tc := range []string{"stable", "identity closed", "parent changed", "header closed", "association store closes after read"} {
						t.Run(tc, func(t *testing.T) {
							clock.Reset()
							ctx, e := clock.BeginBound(block, func() (func(), error) { return func() {}, nil }, func() error { return nil })
							require.NoError(t, e)
							defer clock.Reset()
							defer func() {
								currentIdentity = identity
								chain.SetLastExecutionInfo(prior, result)
							}()
							store := source.storage
							defer func() { source.storage = store }()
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
								case "association store closes after read":
									source.storage = &r22HistoryUnitUnavailable{StorageService: store, failure: storagePkg.ErrDBIsClosed}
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
								if tc == "association store closes after read" {
									require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(e))
									require.ErrorIs(t, e, storagePkg.ErrDBIsClosed)
								}
							}
						})
					}
					// SYNTHETIC — localnet only; does not satisfy any authentic-source
					// requirement (entry 296). This exercises the factory's lineage
					// orchestration over real selected headers/results. Only the
					// process/drwa writer test supplies genuine holder DATA.
					t.Run("synthetic retained lineage orchestration", func(t *testing.T) {
						clock.Reset()
						ctx, e := clock.BeginBound(block, func() (func(), error) { return func() {}, nil }, func() error { return nil })
						require.NoError(t, e)
						defer clock.Reset()
						chain.SetLastExecutionInfo(prior, result)
						currentIdentity = identity
						encoded := []byte("SYNTHETIC holder FINAL lineage probe")
						version := binary.BigEndian.AppendUint64(nil, 1)
						commitment := hash.Compute(string(encoded))
						record := drwa.NativeHolderHistoricalRecord{Encoded: encoded, Version: version,
							Commitment: commitment, Origin: firstHash}
						selectedHead := drwa.NativeHolderCanonicalHead{Version: version, Commitment: commitment, Origin: firstHash}
						association := drwa.NativeHolderSuccessRead{DecisionEnvelope: encoded, Association: []byte("SYNTHETIC association")}
						authority := drwa.NativeHolderOriginAuthority{Purpose: []byte("SYNTHETIC CDA")}
						priorData, priorWorkset := source.holderHistoryData, source.holderSuccessWorkset
						priorAuthority, priorCandidate := source.holderAuthorityData, source.holderCandidateData
						priorPromotion, priorTime := source.holderCurrentPromotion, source.holderTime
						defer func() {
							source.holderHistoryData, source.holderSuccessWorkset = priorData, priorWorkset
							source.holderAuthorityData, source.holderCandidateData = priorAuthority, priorCandidate
							source.holderCurrentPromotion, source.holderTime = priorPromotion, priorTime
						}()
						source.holderHistoryData = func(selected, key []byte, _ bool, remaining int) (drwa.NativeHolderHistoricalRecord, int, error) {
							require.Equal(t, logical, key)
							require.Positive(t, remaining)
							if bytes.Equal(selected, root) {
								return record, len(encoded), nil
							}
							return drwa.NativeHolderHistoricalRecord{}, len(key), nil
						}
						source.holderSuccessWorkset = func(selected, key []byte, got drwa.NativeHolderCanonicalHead, remaining int) (drwa.NativeHolderSuccessRead, int, error) {
							require.Equal(t, firstRoot, selected)
							require.Equal(t, logical, key)
							require.Equal(t, selectedHead, got)
							require.Positive(t, remaining)
							return association, len(association.DecisionEnvelope) + len(association.Association), nil
						}
						source.holderAuthorityData = func(key []byte, got drwa.NativeHolderHistoricalRecord, read drwa.NativeHolderSuccessRead) (drwa.NativeHolderOriginAuthority, error) {
							require.Equal(t, logical, key)
							require.Equal(t, record.Commitment, got.Commitment)
							require.Equal(t, association, read)
							return authority, nil
						}
						source.holderCandidateData = func(key []byte, candidateVersion uint64, predecessor, body, origin []byte) (drwa.NativeHolderHistoricalRecord, error) {
							require.Equal(t, logical, key)
							require.EqualValues(t, 1, candidateVersion)
							require.Empty(t, predecessor)
							require.Equal(t, encoded, body)
							require.Equal(t, firstHash, origin)
							return record, nil
						}
						source.holderTime = &x48SelectedHolderTime{HeaderTimeSource: priorTime, context: ctx}
						got, e := source.RetainedHolderRecord(ctx, logical, priorHash, root)
						require.NoError(t, e)
						require.Equal(t, selectedHead, got)
						read, e := source.ReadHolderSuccessAssociation(ctx, logical, selectedHead)
						require.NoError(t, e)
						require.Equal(t, association, read)
						original, e := source.HolderDecisionOriginAuthority(ctx, logical, selectedHead)
						require.NoError(t, e)
						require.Equal(t, authority, original)
						unbound, unboundErr := source.HolderDecisionOriginAuthority(nil, logical, selectedHead)
						require.Equal(t, drwa.NativeHolderOriginAuthority{}, unbound)
						require.ErrorIs(t, unboundErr, drwa.ErrFinalityImport)
						require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(unboundErr),
							"a decision authority read requires the native evaluated header")
						require.ErrorIs(t, source.VerifyFirstHolderRecord(ctx, logical, priorHash, root), drwa.ErrFinalityImport)
						wrong := selectedHead
						wrong.Commitment = hash.Compute("SYNTHETIC wrong head")
						_, e = source.ReadHolderSuccessAssociation(ctx, logical, wrong)
						require.ErrorIs(t, e, drwa.ErrFinalityImport)
						_, e = source.holderSelectedOriginWorkset(ctx, logical, selectedHead, firstRoot)
						require.NoError(t, e)
						_, e = source.holderSelectedOriginWorkset(ctx, logical, selectedHead, root)
						require.ErrorIs(t, e, drwa.ErrFinalityImport)
						// The origin workset must preserve the selected history and
						// allowance checks even when the source changes during a read.
						t.Run("selected workset identity unavailable", func(t *testing.T) {
							deployment := source.history.deployment
							source.history.deployment = func() *drwa.DeploymentIdentity { return nil }
							defer func() { source.history.deployment = deployment }()
							read, fault := source.holderSelectedOriginWorkset(ctx, logical, selectedHead, firstRoot)
							require.Equal(t, drwa.NativeHolderSuccessRead{}, read)
							require.ErrorIs(t, fault, drwa.ErrFinalityImport)
							require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(fault))
						})
						t.Run("selected workset zero allowance use", func(t *testing.T) {
							workset := source.holderSuccessWorkset
							source.holderSuccessWorkset = func([]byte, []byte, drwa.NativeHolderCanonicalHead, int) (drwa.NativeHolderSuccessRead, int, error) {
								return association, 0, nil
							}
							defer func() { source.holderSuccessWorkset = workset }()
							read, fault := source.holderSelectedOriginWorkset(ctx, logical, selectedHead, firstRoot)
							require.Equal(t, drwa.NativeHolderSuccessRead{}, read)
							require.ErrorIs(t, fault, drwa.ErrFinalityImport)
							require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(fault))
						})
						t.Run("selected workset genesis changes during read", func(t *testing.T) {
							workset := source.holderSuccessWorkset
							source.holderSuccessWorkset = func(selected, key []byte, head drwa.NativeHolderCanonicalHead, remaining int) (drwa.NativeHolderSuccessRead, int, error) {
								read, used, fault := workset(selected, key, head, remaining)
								chain.SetGenesisHeaderHash(hash.Compute("SYNTHETIC changed genesis during selected workset"))
								return read, used, fault
							}
							defer func() {
								source.holderSuccessWorkset = workset
								chain.SetGenesisHeaderHash(genesisHash)
							}()
							read, fault := source.holderSelectedOriginWorkset(ctx, logical, selectedHead, firstRoot)
							require.Equal(t, drwa.NativeHolderSuccessRead{}, read)
							require.ErrorIs(t, fault, drwa.ErrFinalityImport)
							require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(fault),
								"a changed local genesis hash cannot become a public refusal")
						})
						t.Run("selected workset identity closes during read", func(t *testing.T) {
							workset, deployment := source.holderSuccessWorkset, source.history.deployment
							source.holderSuccessWorkset = func(selected, key []byte, head drwa.NativeHolderCanonicalHead, remaining int) (drwa.NativeHolderSuccessRead, int, error) {
								read, used, fault := workset(selected, key, head, remaining)
								source.history.deployment = func() *drwa.DeploymentIdentity { return nil }
								return read, used, fault
							}
							defer func() { source.holderSuccessWorkset, source.history.deployment = workset, deployment }()
							read, fault := source.holderSelectedOriginWorkset(ctx, logical, selectedHead, firstRoot)
							require.Equal(t, drwa.NativeHolderSuccessRead{}, read)
							require.ErrorIs(t, fault, drwa.ErrFinalityImport)
							require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(fault),
								"the open deployment identity is this node's record")
						})
						t.Run("selected parent result store closes during read", func(t *testing.T) {
							workset, store := source.holderSuccessWorkset, source.storage
							source.holderSuccessWorkset = func(selected, key []byte, head drwa.NativeHolderCanonicalHead, remaining int) (drwa.NativeHolderSuccessRead, int, error) {
								read, used, fault := workset(selected, key, head, remaining)
								// After the detached workset read, this node's own
								// execution-result store closes (positive store evidence).
								source.storage = &r22HistoryUnitUnavailable{StorageService: store, failure: storagePkg.ErrDBIsClosed}
								return read, used, fault
							}
							defer func() { source.holderSuccessWorkset, source.storage = workset, store }()
							read, fault := source.holderSelectedOriginWorkset(ctx, logical, selectedHead, firstRoot)
							require.Equal(t, drwa.NativeHolderSuccessRead{}, read)
							require.ErrorIs(t, fault, drwa.ErrFinalityImport)
							require.ErrorIs(t, fault, storagePkg.ErrDBIsClosed, "the store cause is kept")
							require.ErrorIs(t, fault, vm.ErrDRWAExecution)
							require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(fault),
								"this node's store closing at the recheck of its own selected parent is never a public refusal")
						})
						t.Run("selected parent writer record read fails on a closed store", func(t *testing.T) {
							workset, store := source.holderSuccessWorkset, source.storage
							source.holderSuccessWorkset = func(selected, key []byte, head drwa.NativeHolderCanonicalHead, remaining int) (drwa.NativeHolderSuccessRead, int, error) {
								read, used, fault := workset(selected, key, head, remaining)
								// The unit is still bound; reading this node's own
								// writer record fails because its store closed.
								source.storage = &r24S04HistoryStorage{StorageService: store, epochFault: func([]byte, uint32) error {
									return storagePkg.ErrDBIsClosed
								}}
								return read, used, fault
							}
							defer func() { source.holderSuccessWorkset, source.storage = workset, store }()
							read, fault := source.holderSelectedOriginWorkset(ctx, logical, selectedHead, firstRoot)
							require.Equal(t, drwa.NativeHolderSuccessRead{}, read)
							require.ErrorIs(t, fault, drwa.ErrFinalityImport)
							require.ErrorIs(t, fault, storagePkg.ErrDBIsClosed, "the store cause is kept")
							require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(fault))
						})
						t.Run("selected parent recheck control", func(t *testing.T) {
							read, fault := source.holderSelectedOriginWorkset(ctx, logical, selectedHead, firstRoot)
							require.NoError(t, fault)
							require.NotEqual(t, drwa.NativeHolderSuccessRead{}, read)
						})
						evidence := hash.Compute("SYNTHETIC evidence shape")
						read, e = source.ReadHolderSuccessPromotion(logical, selectedHead, firstRoot, evidence)
						require.NoError(t, e)
						require.Equal(t, association, read)
						require.NoError(t, source.VerifyHolderPromotion(logical, 1, nil, encoded, firstHash, evidence))
						// TEST ONLY: the in-block promotion callback is synthetic here.
						// The process/drwa test separately checks the real callback.
						currentHead := selectedHead
						currentHead.Version = binary.BigEndian.AppendUint64(nil, 2)
						currentHead.Commitment = hash.Compute("SYNTHETIC current promotion")
						originalWorkset, originalAuthority, originalPromotion := source.holderSuccessWorkset, source.holderAuthorityData, source.holderCurrentPromotion
						source.holderCurrentPromotion = func(_ *drwa.HeaderTimeContext, key []byte, got drwa.NativeHolderCanonicalHead) error {
							if bytes.Equal(key, logical) && bytes.Equal(got.Version, currentHead.Version) &&
								bytes.Equal(got.Commitment, currentHead.Commitment) && bytes.Equal(got.Origin, currentHead.Origin) {
								return nil
							}
							return drwa.ErrHolderDecisionAdmission
						}
						source.holderSuccessWorkset = func(selected, key []byte, got drwa.NativeHolderCanonicalHead, remaining int) (drwa.NativeHolderSuccessRead, int, error) {
							if bytes.Equal(got.Commitment, currentHead.Commitment) {
								require.Equal(t, firstRoot, selected)
								require.Equal(t, logical, key)
								require.Positive(t, remaining)
								return association, len(association.DecisionEnvelope) + len(association.Association), nil
							}
							return originalWorkset(selected, key, got, remaining)
						}
						source.holderAuthorityData = func(key []byte, got drwa.NativeHolderHistoricalRecord, read drwa.NativeHolderSuccessRead) (drwa.NativeHolderOriginAuthority, error) {
							if bytes.Equal(got.Commitment, currentHead.Commitment) {
								require.Equal(t, logical, key)
								require.Equal(t, association, read)
								return authority, nil
							}
							return originalAuthority(key, got, read)
						}
						read, e = source.ReadHolderSuccessAssociation(ctx, logical, currentHead)
						require.NoError(t, e)
						require.Equal(t, association, read)
						original, e = source.HolderDecisionOriginAuthority(ctx, logical, currentHead)
						require.NoError(t, e)
						require.Equal(t, authority, original)
						currentWorkset := source.holderSuccessWorkset
						// The current-block fallback must still have both its
						// native original workset and the decoded authority.
						source.holderSuccessWorkset = func(selected, key []byte, got drwa.NativeHolderCanonicalHead, remaining int) (drwa.NativeHolderSuccessRead, int, error) {
							if bytes.Equal(got.Commitment, currentHead.Commitment) {
								return drwa.NativeHolderSuccessRead{}, 0, drwa.ErrFinalityImport
							}
							return originalWorkset(selected, key, got, remaining)
						}
						_, e = source.ReadHolderSuccessAssociation(ctx, logical, currentHead)
						require.ErrorIs(t, e, drwa.ErrFinalityImport)
						_, e = source.HolderDecisionOriginAuthority(ctx, logical, currentHead)
						require.ErrorIs(t, e, drwa.ErrFinalityImport)
						source.holderSuccessWorkset = currentWorkset
						source.holderAuthorityData = func(key []byte, got drwa.NativeHolderHistoricalRecord, read drwa.NativeHolderSuccessRead) (drwa.NativeHolderOriginAuthority, error) {
							if bytes.Equal(got.Commitment, currentHead.Commitment) {
								return drwa.NativeHolderOriginAuthority{}, drwa.ErrFinalityImport
							}
							return originalAuthority(key, got, read)
						}
						_, e = source.HolderDecisionOriginAuthority(ctx, logical, currentHead)
						require.ErrorIs(t, e, drwa.ErrFinalityImport)
						source.holderSuccessWorkset, source.holderAuthorityData, source.holderCurrentPromotion = originalWorkset, originalAuthority, originalPromotion
						baselineRecord := record
						baselineData, baselineWorkset, baselineAuthority := source.holderHistoryData, source.holderSuccessWorkset, source.holderAuthorityData
						refuseHistory := func(name string, mutate func()) {
							t.Run(name, func(t *testing.T) {
								defer func() {
									record = baselineRecord
									source.holderHistoryData, source.holderSuccessWorkset, source.holderAuthorityData = baselineData, baselineWorkset, baselineAuthority
									chain.SetLastExecutionInfo(prior, result)
								}()
								mutate()
								_, gotErr := source.RetainedHolderRecord(ctx, logical, priorHash, root)
								require.ErrorIs(t, gotErr, drwa.ErrFinalityImport)
							})
						}
						refuseHistory("missing retained", func() { record.Encoded = nil })
						refuseHistory("bad version size", func() { record.Version = nil })
						refuseHistory("first version two", func() { record.Version = binary.BigEndian.AppendUint64(nil, 2) })
						refuseHistory("wrong predecessor", func() { record.Predecessor = hash.Compute("SYNTHETIC wrong predecessor") })
						refuseHistory("unknown origin", func() { record.Origin = hash.Compute("SYNTHETIC unknown origin") })
						refuseHistory("negative byte charge", func() {
							source.holderHistoryData = func(selected, key []byte, genesis bool, remaining int) (drwa.NativeHolderHistoricalRecord, int, error) {
								got, _, readErr := baselineData(selected, key, genesis, remaining)
								return got, -1, readErr
							}
						})
						refuseHistory("record in genesis", func() {
							source.holderHistoryData = func(selected, key []byte, genesis bool, remaining int) (drwa.NativeHolderHistoricalRecord, int, error) {
								if genesis {
									return record, len(encoded), nil
								}
								return baselineData(selected, key, genesis, remaining)
							}
						})
						refuseHistory("zero workset charge", func() {
							source.holderSuccessWorkset = func(selected, key []byte, head drwa.NativeHolderCanonicalHead, remaining int) (drwa.NativeHolderSuccessRead, int, error) {
								got, _, readErr := baselineWorkset(selected, key, head, remaining)
								return got, 0, readErr
							}
						})
						refuseHistory("authority unavailable", func() {
							source.holderAuthorityData = func([]byte, drwa.NativeHolderHistoricalRecord, drwa.NativeHolderSuccessRead) (drwa.NativeHolderOriginAuthority, error) {
								return drwa.NativeHolderOriginAuthority{}, drwa.ErrHolderDecisionAdmission
							}
						})
						refuseHistory("selected parent changes during read", func() {
							source.holderSuccessWorkset = func(selected, key []byte, head drwa.NativeHolderCanonicalHead, remaining int) (drwa.NativeHolderSuccessRead, int, error) {
								got, used, readErr := baselineWorkset(selected, key, head, remaining)
								chain.SetLastExecutionInfo(first, firstResult)
								return got, used, readErr
							}
						})
						t.Run("genesis changes during workset read", func(t *testing.T) {
							defer chain.SetGenesisHeaderHash(genesisHash)
							defer func() { source.holderSuccessWorkset = baselineWorkset }()
							source.holderSuccessWorkset = func(selected, key []byte, head drwa.NativeHolderCanonicalHead, remaining int) (drwa.NativeHolderSuccessRead, int, error) {
								got, used, readErr := baselineWorkset(selected, key, head, remaining)
								chain.SetGenesisHeaderHash(hash.Compute("SYNTHETIC changed genesis"))
								return got, used, readErr
							}
							_, gotErr := source.RetainedHolderRecord(ctx, logical, priorHash, root)
							require.ErrorIs(t, gotErr, drwa.ErrFinalityImport)
						})
						t.Run("selected result removed during workset read", func(t *testing.T) {
							defer func() { require.NoError(t, results.PutInEpoch(priorHash, resultRaw, 0)) }()
							defer func() { source.holderSuccessWorkset = baselineWorkset }()
							source.holderSuccessWorkset = func(selected, key []byte, head drwa.NativeHolderCanonicalHead, remaining int) (drwa.NativeHolderSuccessRead, int, error) {
								got, used, readErr := baselineWorkset(selected, key, head, remaining)
								require.NoError(t, results.Remove(priorHash))
								return got, used, readErr
							}
							_, gotErr := source.RetainedHolderRecord(ctx, logical, priorHash, root)
							require.ErrorIs(t, gotErr, drwa.ErrFinalityImport)
						})
						_, e = source.HolderDecisionOriginAuthority(ctx, []byte("SYNTHETIC wrong key"), selectedHead)
						require.ErrorIs(t, e, drwa.ErrFinalityImport)
						previousPromotion := source.holderCurrentPromotion
						source.holderCurrentPromotion = func(*drwa.HeaderTimeContext, []byte, drwa.NativeHolderCanonicalHead) error {
							return drwa.ErrHolderDecisionAdmission
						}
						_, e = source.HolderDecisionOriginAuthority(ctx, logical, wrong)
						require.ErrorIs(t, e, drwa.ErrFinalityImport)
						source.holderCurrentPromotion = previousPromotion
						unknownHead := selectedHead
						unknownHead.Origin = hash.Compute("SYNTHETIC unknown origin")
						_, e = source.holderSelectedOriginWorkset(ctx, logical, unknownHead, nil)
						require.ErrorIs(t, e, drwa.ErrFinalityImport)
						_, e = source.holderSelectedOriginWorkset(ctx, logical, selectedHead, []byte("bad root"))
						require.ErrorIs(t, e, drwa.ErrFinalityImport)
						_, e = source.ReadHolderSuccessPromotion(logical, selectedHead, firstRoot, nil)
						require.ErrorIs(t, e, drwa.ErrFinalityImport)
						_, e = source.ReadHolderSuccessPromotion(logical, selectedHead, root, evidence)
						require.ErrorIs(t, e, drwa.ErrFinalityImport)
						originalTime := source.holderTime
						source.holderTime = priorTime
						_, e = source.ReadHolderSuccessPromotion(logical, selectedHead, firstRoot, evidence)
						require.ErrorIs(t, e, drwa.ErrFinalityImport)
						require.ErrorIs(t, source.VerifyHolderPromotion(logical, 1, nil, encoded, firstHash, evidence), drwa.ErrFinalityImport)
						source.holderTime = originalTime
						originalCandidate := source.holderCandidateData
						source.holderCandidateData = func([]byte, uint64, []byte, []byte, []byte) (drwa.NativeHolderHistoricalRecord, error) {
							return drwa.NativeHolderHistoricalRecord{}, drwa.ErrHolderDecisionAdmission
						}
						require.ErrorIs(t, source.VerifyHolderPromotion(logical, 1, nil, encoded, firstHash, evidence), drwa.ErrFinalityImport)
						source.holderCandidateData = originalCandidate
						originalAuthority = source.holderAuthorityData
						source.holderAuthorityData = func([]byte, drwa.NativeHolderHistoricalRecord, drwa.NativeHolderSuccessRead) (drwa.NativeHolderOriginAuthority, error) {
							return drwa.NativeHolderOriginAuthority{}, drwa.ErrFinalityImport
						}
						require.ErrorIs(t, source.VerifyHolderPromotion(logical, 1, nil, encoded, firstHash, evidence), drwa.ErrFinalityImport)
						source.holderAuthorityData = originalAuthority
						unknownOrigin := hash.Compute("SYNTHETIC unknown promotion origin")
						source.holderCandidateData = func([]byte, uint64, []byte, []byte, []byte) (drwa.NativeHolderHistoricalRecord, error) {
							changed := record
							changed.Origin = unknownOrigin
							return changed, nil
						}
						require.ErrorIs(t, source.VerifyHolderPromotion(logical, 1, nil, encoded, unknownOrigin, evidence), drwa.ErrFinalityImport)
						source.holderCandidateData = originalCandidate
						source.holderCandidateData = func([]byte, uint64, []byte, []byte, []byte) (drwa.NativeHolderHistoricalRecord, error) {
							wrong := record
							wrong.Origin = hash.Compute("SYNTHETIC unknown origin")
							return wrong, nil
						}
						require.ErrorIs(t, source.VerifyHolderPromotion(logical, 1, nil, encoded, firstHash, evidence), drwa.ErrFinalityImport)
						source.holderCandidateData = originalCandidate
						// Expiring the selected evaluated header after the real
						// history read must fail the final context recheck.
						source.holderSuccessWorkset = func(selected, key []byte, head drwa.NativeHolderCanonicalHead, remaining int) (drwa.NativeHolderSuccessRead, int, error) {
							got, used, readErr := baselineWorkset(selected, key, head, remaining)
							clock.Reset()
							return got, used, readErr
						}
						_, e = source.RetainedHolderRecord(ctx, logical, priorHash, root)
						require.ErrorIs(t, e, drwa.ErrFinalityImport)
					})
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
				// INITIAL state continuity is per-record metered: an accepted
				// history may be deeper than one aggregate evidence read. The
				// ordinary canonical reader keeps its original aggregate limit.
				priorRaw, e := mar.Marshal(prior)
				require.NoError(t, e)
				firstRaw, e := mar.Marshal(first)
				require.NoError(t, e)
				perRecord := max(len(priorRaw)+hash.Size(), len(firstRaw)+hash.Size(), len(genesisRaw)+hash.Size(), len(resultRaw), len(firstResultRaw)) + 1
				oldLimit := source.history.maxBytes
				source.history.maxBytes = perRecord
				require.ErrorIs(t, source.verifySelectedNativeHistory(binding, nil), drwa.ErrFinalityImport)
				require.NoError(t, source.VerifyNativeInitialCanonicalHistory(binding))
				seen, lastGenesis = nil, false
				require.NoError(t, selected.VerifyNativeInitialSelectedState(binding, observe))
				require.Equal(t, [][]byte{root, firstRoot, genesis.GetRootHash()}, seen)
				source.history.maxBytes = oldLimit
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
				// A supported restart authenticates the original release through
				// the sealed predecessor configuration and identity record. The
				// exited process callback is intentionally unavailable.
				startup.Persisted = true
				startup.PredecessorConfiguration = startup.SelectedConfiguration.Clone()
				factory.drwaOriginalGenesisStarted.Store(false)
				available = false
				before = calls
				require.NoError(t, source.VerifyNativeInitialExecutedRelease(binding))
				require.Equal(t, before, calls)
				predecessor := startup.PredecessorConfiguration
				startup.PredecessorConfiguration = nil
				require.ErrorIs(t, source.VerifyNativeInitialExecutedRelease(binding), drwa.ErrFinalityImport,
					"persisted continuity requires the authenticated predecessor configuration")
				startup.PredecessorConfiguration = predecessor
				require.NoError(t, source.VerifyNativeInitialExecutedRelease(binding))
				startup.Persisted = false
				startup.PredecessorConfiguration = nil
				factory.drwaOriginalGenesisStarted.Store(true)
				available = true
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
				_, e := source.canonicalStoredHeader(source.history, digest, &remaining, selectedHistoryRefusal)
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
			holder, holderAvailable = any(source).(drwa.NativeHolderHistorySource)
			require.True(t, holderAvailable)
			require.False(t, source.holderHistoryReady(), "reopening native storage alone does not install holder history")
			require.ErrorIs(t, holder.VerifyFirstHolderRecord(nil, nil, nil, nil), drwa.ErrFinalityImport)
		})
	}
}
