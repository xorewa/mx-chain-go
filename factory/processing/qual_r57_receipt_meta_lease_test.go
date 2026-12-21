package processing

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	converter "github.com/multiversx/mx-chain-core-go/data/typeConverters/uint64ByteSlice"
	crypto "github.com/multiversx/mx-chain-crypto-go"
	"github.com/multiversx/mx-chain-go/common/disabled"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	factoryCore "github.com/multiversx/mx-chain-go/factory/core"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/blockInfoProviders"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Lane I item 3 (Round 57) receipt-equality fixture, test only.
//
// r57LeaseNode is the metachain lease world (qualSP238HLease: the production
// factory's system VM, ESDT contract, classification owner, lease ingress,
// processor version 2, metachain transaction processor and preprocessor)
// placed on the R57 native chain: an original database path, the sealed
// deployment identity, the committed genesis and blocks 1-2 with their
// results on the world's own user accounts, and the classified synthetic
// lifecycle that installs the native accepted history. fresh: the original
// node since genesis. persisted: the same chain's node restarted into the
// metachain at a later epoch (from: its original role), its chain holding
// the upstream rootless bootstrap genesis.
type r57LeaseNode struct {
	w                    *qualSP238HLease
	source               *drwaFinalityEvidence
	prior                data.HeaderHandler
	firstHash, priorHash []byte
	epoch                uint32
	// historyReads counts this node's native reads of committed block 1,
	// which only the native accepted history walk reads.
	historyReads int
	gateBound    bool
	// The committed chain's owners, to extend it by one block.
	service *dataRetriever.ChainStorer
	chain   interface {
		SetLastExecutionInfo(data.HeaderHandler, data.BaseExecutionResultHandler)
	}
	priorResult data.BaseExecutionResultHandler
}

type r57CountingStorage struct {
	dataRetriever.StorageService
	get func(dataRetriever.UnitType, []byte)
}

func (s *r57CountingStorage) Get(unit dataRetriever.UnitType, key []byte) ([]byte, error) {
	s.get(unit, key)
	return s.StorageService.Get(unit, key)
}

const r57LeaseChainID = "inert-chain"

func r57NewLeaseNode(t *testing.T, persisted bool, from, epoch uint32) *r57LeaseNode {
	t.Helper()
	const shard = core.MetachainShardId
	node := &r57LeaseNode{epoch: epoch}
	user := qualSP225GenesisStoreBudget(t, 100, 1<<20, 50)
	classified := func(pcf *processComponentsFactory) {
		// The classified synthetic lifecycle (as qualR31C1NativeHistoryFactory
		// selects it): the native accepted history and the metachain INITIAL
		// readers are installed only on a classified node.
		effective := qualS1EffectiveConfigs(t)
		pcf.config.GeneralSettings = effective.GeneralConfig.GeneralSettings
		raw := []byte("DRWAEnforcementEnableEpoch = 12\n[DRWASyntheticLifecycle]\nClassifiedSyntheticQualification = true\nMaxCertificateValidityMilliseconds = 100\n")
		path := filepath.Join(t.TempDir(), "drwa.toml")
		require.NoError(t, os.WriteFile(path, raw, 0600))
		var err error
		pcf.drwaConfigurationCandidate, err = factoryCore.NewDRWAConfigurationCandidateFromPinnedOverlay(effective, path, sha256.Sum256(raw),
			int64(len(raw)), factoryCore.DRWAConfigurationSupport{ProcessorV1: true, RelayedV3: true})
		require.NoError(t, err)
		pcf.coreData.(*factoryMock.CoreComponentsMock).ChainIdCalled = func() string { return r57LeaseChainID }
	}
	chainOn := func(pcf *processComponentsFactory) {
		coreMock := pcf.coreData.(*factoryMock.CoreComponentsMock)
		coreMock.UInt64ByteSliceConv = converter.NewBigEndianConverter()
		coreMock.FieldsSizeCheckerField = qualF2R1SizeChecker(t, pcf)
		mar, hash, nonce := pcf.coreData.InternalMarshalizer(), pcf.coreData.Hasher(), pcf.coreData.Uint64ByteSliceConverter()
		startup := pcf.drwaInitialProgrammeStartup
		startup.OriginalDatabasePath = t.TempDir()
		// The limits qualSP238HOwners gives this world's node.
		startup.Limits = config.DRWAInitialProgrammeLimits{RecordBytes: 4096, AggregateBytes: 1 << 16, Records: 100, RetainedBytes: 1 << 20,
			NewRecordsPerEpoch: 50, FieldBytes: 2048, RoleBytes: 64, Members: 8,
			AdmissionRole: []byte("admission role of the test"), IndependentRole: []byte("independent role of the test")}
		startup.Minimum = config.DRWAMinimumGenesis{ProfileDigest: [32]byte{1}, ReleaseDigest: [32]byte{2}, MaxEverTokens: 8, RegistryProofBytes: 1 << 20}
		pcf.drwaDeploymentIdentity = &config.DRWADeploymentIdentityConfig{DB: qualEvidenceDBConfig()}
		coreMock.PathHdl = &testscommon.PathManagerStub{DatabasePathCalled: func() string { return startup.OriginalDatabasePath }}

		service := dataRetriever.NewChainStorer()
		t.Cleanup(func() { require.NoError(t, service.CloseAll()) })
		headerUnit, nonceUnit := dataRetriever.GetHeadersDataUnit(shard), dataRetriever.GetHdrNonceHashDataUnit(shard)
		for _, unit := range []dataRetriever.UnitType{headerUnit, nonceUnit} {
			storer, _ := qualEvidenceNativeStorer(t, t.TempDir(), unit, epoch)
			service.AddStorer(unit, storer)
		}
		writer, _ := x10EvidenceWriterStorer(t, t.TempDir(), epoch, nil)
		service.AddStorer(dataRetriever.ExecutionResultsUnit, writer)
		service.SetEpochForPutOperation(epoch)
		chain, err := blockchain.NewMetaChain(disabled.NewAppStatusHandler())
		require.NoError(t, err)
		owner := pcf.data.(*factoryMock.DataComponentsMock)
		owner.Blkc = chain
		var firstHash []byte
		owner.Storage = &r57CountingStorage{StorageService: service, get: func(unit dataRetriever.UnitType, key []byte) {
			if unit == headerUnit && firstHash != nil && bytes.Equal(key, firstHash) {
				node.historyReads++
			}
		}}
		provider, err := blockInfoProviders.NewFinalBlockInfo(chain)
		require.NoError(t, err)
		wrapper, err := state.NewAccountsDBApi(user, provider)
		require.NoError(t, err)
		repo, err := state.NewAccountsRepository(state.ArgsAccountsRepository{FinalStateAccountsWrapper: wrapper,
			CurrentStateAccountsWrapper: wrapper, HistoricalStateAccountsWrapper: wrapper})
		require.NoError(t, err)
		holder := pcf.state.(*factoryMock.StateComponentsHolderStub)
		holder.AccountsRepositoryCalled = func() state.AccountsRepository { return repo }
		holder.AccountsAdapterProposalCalled = func() state.AccountsAdapter { return user }
		if persisted {
			original := dataRetriever.NewChainStorer()
			_, err = OpenDRWAFinalityEvidenceRetention(original, startup.OriginalDatabasePath,
				pcf.drwaDeploymentIdentity.DB, hash.Size(), startup.Limits, true)
			require.NoError(t, err)
			require.NoError(t, original.CloseAll())
		}

		genesisRoot, err := user.RootHash()
		require.NoError(t, err)
		var genesis data.HeaderHandler = &block.MetaBlock{RootHash: genesisRoot, ChainID: []byte(r57LeaseChainID)}
		require.NoError(t, pcf.prepareGenesisBlock(map[uint32]data.HeaderHandler{shard: genesis}))
		genesisHash := chain.GetGenesisHeaderHash()
		x10SeedSyntheticIdentityRoot(t, pcf, genesis, from, epoch, "valid", !persisted, genesisRoot)

		put := func(key string) []byte {
			system, e := user.LoadAccount(core.SystemAccountAddress)
			require.NoError(t, e)
			require.NoError(t, system.(state.UserAccountHandler).SaveKeyValue([]byte(key), []byte("r57 lease fixture value")))
			require.NoError(t, user.SaveAccount(system))
			committed, e := user.Commit()
			require.NoError(t, e)
			return committed
		}
		store := func(header data.HeaderHandler) []byte {
			raw, e := mar.Marshal(header)
			require.NoError(t, e)
			digest := hash.Compute(string(raw))
			require.NoError(t, service.Put(headerUnit, digest, raw))
			require.NoError(t, service.Put(nonceUnit, nonce.ToByteSlice(header.GetNonce()), digest))
			return digest
		}
		newHeader := func(n uint64, parent data.HeaderHandler, parentHash []byte) data.HeaderHandler {
			return &block.MetaBlockV3{Nonce: n, Round: 1000 + n, Epoch: epoch, PrevHash: parentHash, PrevRandSeed: parent.GetRandSeed(),
				RandSeed: []byte{byte(n + 1)}, ChainID: []byte(r57LeaseChainID), SoftwareVersion: []byte("r57"),
				LastExecutionResult: &block.MetaExecutionResultInfo{}, TimestampMs: (1000 + n) * 1000}
		}
		makeResult := func(header data.HeaderHandler, digest, root []byte) data.BaseExecutionResultHandler {
			return &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
				HeaderHash: digest, HeaderNonce: header.GetNonce(), HeaderRound: header.GetRound(), HeaderEpoch: header.GetEpoch(), RootHash: root}}}
		}
		first := newHeader(1, genesis, genesisHash)
		firstHash = store(first)
		prior := newHeader(2, first, firstHash)
		firstRoot := put("r57 lease committed first block")
		firstResult := makeResult(first, firstHash, firstRoot)
		require.NoError(t, prior.SetExecutionResultsHandlers([]data.BaseExecutionResultHandler{firstResult}))
		priorHash := store(prior)
		root := put("r57 lease committed selected parent")
		result := makeResult(prior, priorHash, root)
		chain.SetLastExecutionInfo(prior, result)
		results, err := service.GetStorer(dataRetriever.ExecutionResultsUnit)
		require.NoError(t, err)
		for _, item := range []struct {
			key    []byte
			result data.BaseExecutionResultHandler
		}{{priorHash, result}, {firstHash, firstResult}} {
			raw, e := mar.Marshal(item.result)
			require.NoError(t, e)
			require.NoError(t, results.PutInEpoch(item.key, raw, epoch))
		}
		node.prior, node.firstHash, node.priorHash = prior, firstHash, priorHash
		node.service, node.chain, node.priorResult = service, chain, result
		pcf.drwaRegistrationIngressInputs.intentGas = 5_000_000

		if persisted {
			startup.Persisted = true
			// The upstream later-epoch bootstrap genesis
			// (genesis/process createEmptyGenesisBlocks).
			placeholder := &block.MetaBlock{Nonce: pcf.genesisNonce, Round: pcf.genesisRound, Epoch: pcf.config.EpochStartConfig.GenesisEpoch}
			blocks := map[uint32]data.HeaderHandler{shard: placeholder}
			require.NoError(t, pcf.setGenesisHeader(blocks))
			require.NoError(t, pcf.prepareGenesisBlock(blocks))
			require.Empty(t, chain.GetGenesisHeader().GetRootHash())
		} else {
			pcf.drwaOriginalGenesisStarted.Store(true)
			pcf.drwaOriginalExecutedRelease = func(selected *config.DRWAInitialProgrammeStartup) bool { return selected.ReleaseBinary.Present() }
		}
		require.NoError(t, user.EnforceDRWANetworkPlaneHead())
	}
	qualSP238HBeforeBeginExecution = func(w *qualSP238HLease, classification *drwa.MetaClassification) {
		require.NoError(t, w.node.pcf.bindDRWANativeMetaInitialPlane(classification, w.owners))
		node.gateBound = true
	}
	t.Cleanup(func() { qualSP238HBeforeBeginExecution = nil })
	node.w = qualSP238HLeaseNewWithFactory(t, user, classified, chainOn)
	qualSP238HBeforeBeginExecution = nil
	node.source = node.w.owners.FinalityImport.EvidenceRetention().(*drwaFinalityEvidence)
	return node
}

// r57LeaseOutcome is everything one lease operation gives the chain, as the
// production processor reports it: the miniblock result, the transaction's
// return code and error, every native observation in order (each SCR the
// forwarder receives, every log entry, the fee and developer fee, the gas
// refund), the state root after the operation, and the INITIAL gate's own
// outcome and history reads (of the block it ran in).
type r57LeaseOutcome struct {
	last         int
	processErr   string
	returnCodes  []r57ReturnCode
	observations []r57Observation
	root         []byte
	gate         error
	gateReads    int
	opReads      int
}

// r57ReturnCode is one transaction result callback, kept as its two fields.
type r57ReturnCode struct {
	code vmcommon.ReturnCode
	err  string
}

// r57Observation is one native observation of the production processor,
// every value kept as its own slice (no joined form): the SCRs the
// forwarder receives (each marshalled on its own), the log entries (each
// field and each topic and data item on its own), the fee amounts (cost,
// developer fee) and the refunded gas.
type r57Observation struct {
	kind    string
	hash    []byte
	scrs    [][]byte
	logs    []r57LogEntry
	amounts []*big.Int
	refund  *uint64
}

type r57LogEntry struct {
	identifier, address []byte
	topics, data        [][]byte
}

func r57Clone(items [][]byte) [][]byte {
	if items == nil {
		return nil
	}
	out := make([][]byte, len(items))
	for i, item := range items {
		out[i] = bytes.Clone(item)
	}
	return out
}

// r57Kind is the observations of one kind, in order.
func (o r57LeaseOutcome) r57Kind(kind string) []r57Observation {
	var out []r57Observation
	for _, observation := range o.observations {
		if observation.kind == kind {
			out = append(out, observation)
		}
	}
	return out
}

// r57LeaseTx is one signed original of a block.
type r57LeaseTx struct {
	key   crypto.PrivateKey
	nonce uint64
	value int64
	gas   uint64
	call  string
}

func (n *r57LeaseNode) leaseOperation(t *testing.T, call string) r57LeaseOutcome {
	t.Helper()
	key, err := n.w.keyGen.PrivateKeyFromByteArray(bytes.Repeat([]byte{0x57}, 32))
	require.NoError(t, err)
	return n.operateBlock(t, 0, []r57LeaseTx{{key: key, call: call}})[0]
}

// operateBlock opens the next block of the node's committed chain as the
// block processor does, runs the INITIAL gate once on its own, then runs
// each original through the production route, and discards the attempt.
// timestampMs zero is the chain's own pace.
func (n *r57LeaseNode) operateBlock(t *testing.T, timestampMs uint64, txs []r57LeaseTx) []r57LeaseOutcome {
	t.Helper()
	w := n.w
	mar := w.source.ProtoMarshalizer
	nonce := n.prior.GetNonce() + 1
	if timestampMs == 0 {
		timestampMs = (1000 + nonce) * 1000
	}
	header := &block.MetaBlockV3{Nonce: nonce, Round: n.prior.GetRound() + 1, Epoch: n.epoch, PrevHash: n.priorHash, PrevRandSeed: n.prior.GetRandSeed(),
		RandSeed: []byte{byte(nonce + 1)}, ChainID: []byte(r57LeaseChainID), SoftwareVersion: []byte("r57"),
		LastExecutionResult: &block.MetaExecutionResultInfo{}, TimestampMs: timestampMs}
	raw, err := mar.Marshal(header)
	require.NoError(t, err)
	// The block processor opens the block on the import owner and installs
	// it in the hook; the lease evaluates this same header.
	require.NoError(t, w.owners.BeginBlock(header, w.node.pcf.coreData.Hasher().Compute(string(raw))))
	ctx, end, err := qualSP224Evaluate(t, w.node.hook, header)
	require.NoError(t, err)
	defer end()
	defer w.owners.EndBlock(false)

	// The INITIAL gate the lease runs (leaseOperations.go
	// RunDRWALeaseOperation and registrationCandidate.go ->
	// verifyNativeMetaInitialPlane), observed once on its own in the block.
	reads := n.historyReads
	gate := w.owners.FinalityImport.VerifyNativeMetaInitialPlane(ctx)
	gateReads := n.historyReads - reads

	var outcomes []r57LeaseOutcome
	for _, item := range txs {
		out := r57LeaseOutcome{gate: gate, gateReads: gateReads}
		sender, err := item.key.GeneratePublic().ToByteArray()
		require.NoError(t, err)
		shardOf := w.shards.ComputeId(sender)
		tx, txHash, receipt := w.originalWithValue(item.key, sender, item.nonce, big.NewInt(item.value), item.call)
		if item.gas != 0 && item.gas != tx.GasLimit {
			tx, txHash, receipt = r57LeaseOriginal(t, w, item, sender)
		}
		require.True(t, nativeValidation.RequiresDRWANativeValidationReceipt(tx))
		encoded, err := mar.Marshal(tx)
		require.NoError(t, err)
		w.pool.AddDataWithNativeValidationReceipt(txHash, tx, len(encoded), process.ShardCacherIdentifier(shardOf, core.MetachainShardId), receipt)
		w.results, w.logs = nil, nil
		w.nativeObserver = func(kind string, hash []byte, value interface{}) {
			observation := r57Observation{kind: kind, hash: bytes.Clone(hash)}
			switch v := value.(type) {
			case [][]byte:
				observation.scrs = r57Clone(v)
			case []*vmcommon.LogEntry:
				for _, entry := range v {
					observation.logs = append(observation.logs, r57LogEntry{identifier: bytes.Clone(entry.Identifier),
						address: bytes.Clone(entry.Address), topics: r57Clone(entry.Topics), data: r57Clone(entry.Data)})
				}
			case []*big.Int:
				for _, amount := range v {
					observation.amounts = append(observation.amounts, new(big.Int).Set(amount))
				}
			case uint64:
				gas := v
				observation.refund = &gas
			default:
				require.Failf(t, "unknown native observation", "%s: %T", kind, value)
			}
			out.observations = append(out.observations, observation)
		}
		w.transactionResult = func(code vmcommon.ReturnCode, err error) {
			result := r57ReturnCode{code: code}
			if err != nil {
				result.err = err.Error()
			}
			out.returnCodes = append(out.returnCodes, result)
		}
		t.Cleanup(func() { w.nativeObserver, w.transactionResult = nil, nil })
		reads = n.historyReads
		last, processErr := w.process(&block.MiniBlock{SenderShardID: shardOf, ReceiverShardID: core.MetachainShardId, Type: block.TxBlock, TxHashes: [][]byte{txHash}})
		out.opReads = n.historyReads - reads
		w.nativeObserver, w.transactionResult = nil, nil
		out.last = last
		if processErr != nil {
			out.processErr = processErr.Error()
		}
		// The state root with the operation's writes.
		out.root, err = w.node.user.RootHash()
		require.NoError(t, err)
		w.results, w.logs = nil, nil
		outcomes = append(outcomes, out)
	}
	// The block attempt is discarded: the next block starts from the same state.
	require.NoError(t, w.node.user.RevertToSnapshot(0))
	return outcomes
}

// r57LeaseOriginal is qualSP238HLease.originalWithValue with the item's gas limit.
func r57LeaseOriginal(t *testing.T, w *qualSP238HLease, item r57LeaseTx, sender []byte) (*transaction.Transaction, []byte, *nativeValidation.NativeValidationReceipt) {
	t.Helper()
	s := w.source
	tx := &transaction.Transaction{Nonce: item.nonce, SndAddr: sender, RcvAddr: bytes.Clone(core.ESDTSCAddress), Value: big.NewInt(item.value),
		GasPrice: 1, GasLimit: item.gas, Data: []byte(item.call), ChainID: []byte(s.ChainID), Version: 1}
	message, err := tx.GetDataForSigning(s.Converter, s.SignMarshalizer, s.TxSignHasher)
	require.NoError(t, err)
	tx.Signature, err = s.Signer.Sign(item.key, message)
	require.NoError(t, err)
	raw, err := s.ProtoMarshalizer.Marshal(tx)
	require.NoError(t, err)
	intercepted, err := nativeValidation.NewInterceptedTransaction(raw, s.ProtoMarshalizer, s.SignMarshalizer, s.Hasher, s.KeyGen, s.Signer,
		s.Converter, s.Coordinator, s.FeeHandler, s.VerifiedTransactions, s.ArgsParser, []byte(s.ChainID), false, s.TxSignHasher, s.VersionChecker, s.EnableEpochsHandler)
	require.NoError(t, err)
	require.NoError(t, intercepted.CheckValidity())
	return intercepted.Transaction().(*transaction.Transaction), intercepted.Hash(), intercepted.NativeValidationReceipt()
}

// Lane I item 3 (Round 57), receipt equality, test only: one full DRWA
// metachain lease operation (the activation entry of a token that is not
// registered) through the production lease route and processor version 2,
// on a fresh metachain node and on a node restarted into the metachain at a
// later epoch over the same committed chain. Both nodes install the native
// accepted history (the restarted one the persisted owner), bind the
// INITIAL gate as the block processor does, and read the committed history
// in the gate; everything the operation gives the chain is equal byte for
// byte.
func TestQualR57ReceiptMetaLeaseOperationMatchesFresh(t *testing.T) {
	call := vm.DRWAActivationFunction + "@" + hex.EncodeToString([]byte("FRESH-abcdef")) + "@01@02"
	for _, restart := range r57Restarts {
		t.Run(restart.name, func(t *testing.T) {
			fresh := r57NewLeaseNode(t, false, core.MetachainShardId, r57Epoch)
			restarted := r57NewLeaseNode(t, true, restart.from, r57Epoch)
			for _, n := range []*r57LeaseNode{fresh, restarted} {
				require.True(t, n.gateBound, "the INITIAL gate is bound before BeginExecution")
				require.NotNil(t, n.source.history, "the native accepted history owner is installed")
				require.NotNil(t, n.source.initialMetaHistoryData)
			}
			require.False(t, fresh.source.history.persisted)
			require.True(t, restarted.source.history.persisted, "the restarted node's owner is the persisted one")
			require.Empty(t, restarted.w.node.pcf.data.Blockchain().GetGenesisHeader().GetRootHash(), "its chain holds the placeholder")
			require.Equal(t, fresh.source.history.genesis, restarted.source.history.genesis)
			require.Equal(t, fresh.priorHash, restarted.priorHash, "the same committed chain")

			for operation := 0; operation < 2; operation++ {
				freshOutcome := fresh.leaseOperation(t, call)
				restartedOutcome := restarted.leaseOperation(t, call)
				// The gate accepts on both nodes and reads the history.
				require.NoError(t, freshOutcome.gate)
				require.NoError(t, restartedOutcome.gate)
				require.Positive(t, freshOutcome.gateReads, "the fresh gate reads committed block 1")
				require.Positive(t, restartedOutcome.gateReads, "the persisted gate reads committed block 1")
				require.Positive(t, restartedOutcome.opReads, "the operation's own gate reads the persisted history")
				require.Equal(t, freshOutcome.opReads, restartedOutcome.opReads)
				// The operation itself: processed, the entry's ordinary denial.
				require.Empty(t, freshOutcome.processErr)
				require.Equal(t, 0, freshOutcome.last)
				require.NotEmpty(t, freshOutcome.observations)
				for _, o := range []r57LeaseOutcome{freshOutcome, restartedOutcome} {
					r57RequireActivationDenial(t, o)
				}
				require.Equal(t, freshOutcome, restartedOutcome, "operation %d", operation)
			}
		})
	}
}

// extendChain commits the world's current state as one more committed
// metachain block carrying its parent's execution result, as the block
// processor and the execution manager leave it.
func (n *r57LeaseNode) extendChain(t *testing.T) {
	t.Helper()
	pcf := n.w.node.pcf
	mar, hash, nonce := pcf.coreData.InternalMarshalizer(), pcf.coreData.Hasher(), pcf.coreData.Uint64ByteSliceConverter()
	root, err := n.w.node.user.Commit()
	require.NoError(t, err)
	next := n.prior.GetNonce() + 1
	header := &block.MetaBlockV3{Nonce: next, Round: n.prior.GetRound() + 1, Epoch: n.epoch, PrevHash: n.priorHash, PrevRandSeed: n.prior.GetRandSeed(),
		RandSeed: []byte{byte(next + 1)}, ChainID: []byte(r57LeaseChainID), SoftwareVersion: []byte("r57"),
		LastExecutionResult: &block.MetaExecutionResultInfo{}, TimestampMs: (1000 + next) * 1000}
	require.NoError(t, header.SetExecutionResultsHandlers([]data.BaseExecutionResultHandler{n.priorResult}))
	raw, err := mar.Marshal(header)
	require.NoError(t, err)
	digest := hash.Compute(string(raw))
	require.NoError(t, n.service.Put(dataRetriever.GetHeadersDataUnit(core.MetachainShardId), digest, raw))
	require.NoError(t, n.service.Put(dataRetriever.GetHdrNonceHashDataUnit(core.MetachainShardId), nonce.ToByteSlice(next), digest))
	result := &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: digest, HeaderNonce: next, HeaderRound: header.Round, HeaderEpoch: n.epoch, RootHash: root}}}
	resultRaw, err := mar.Marshal(result)
	require.NoError(t, err)
	results, err := n.service.GetStorer(dataRetriever.ExecutionResultsUnit)
	require.NoError(t, err)
	require.NoError(t, results.PutInEpoch(digest, resultRaw, n.epoch))
	n.chain.SetLastExecutionInfo(header, result)
	n.prior, n.priorHash, n.priorResult = header, digest, result
}

// r57RequireActivationDenial is the activation entry's ordinary denial of a
// token that is not registered, as measured on the fresh node: user error,
// no SCR forwarded, one signalError log naming the sender and the denial,
// the whole gas limit charged (fee 60000000, developer fee 0), no refund.
func r57RequireActivationDenial(t *testing.T, o r57LeaseOutcome) {
	t.Helper()
	require.Equal(t, 0, o.last)
	require.Empty(t, o.processErr)
	require.Equal(t, []r57ReturnCode{{code: vmcommon.UserError}}, o.returnCodes)
	for _, forwarded := range o.r57Kind("forwarder") {
		require.Empty(t, forwarded.scrs, "no SCR")
	}
	logs := o.r57Kind("log")
	require.Len(t, logs, 1)
	require.Len(t, logs[0].logs, 1)
	entry := logs[0].logs[0]
	require.Equal(t, []byte(core.SignalErrorOperation), entry.identifier)
	require.Len(t, entry.topics, 2)
	require.Equal(t, []byte("DRWA operation refused"), entry.topics[1])
	fees := o.r57Kind("fee")
	require.Len(t, fees, 1)
	require.Equal(t, []*big.Int{big.NewInt(60_000_000), big.NewInt(0)}, fees[0].amounts)
	require.Empty(t, o.r57Kind("refund"), "no refund")
}
