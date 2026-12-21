package processing

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	blockFactory "github.com/multiversx/mx-chain-go/factory/block"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process"
	nativeBlock "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/headerCheck"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/bootstrapMocks"
	"github.com/multiversx/mx-chain-go/testscommon/mainFactoryMocks"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Lane I item 3 (Round 57): a persisted metachain history constructor.
//
// r57MetaNode is one metachain node of one synthetic DRWA chain, built by
// the production factory (newDRWAFinalityImport) over its own native
// stores. fresh: an original node running since genesis; its chain genesis
// is the accepted metachain genesis. persisted: a node of the same chain
// restarted into the metachain at a later epoch (a Persisted startup
// record; from is its original role, shard 0 for a shard->meta soft
// restart); its chain genesis is the upstream rootless later-epoch
// bootstrap header (genesis/process createEmptyGenesisBlocks). The
// committed chain (genesis state, blocks 1 and 2, their results and roots)
// is written identically on both, so every hash and root is equal.
type r57MetaNode struct {
	pcf                     *processComponentsFactory
	accounts                *state.AccountsDB
	service                 *dataRetriever.ChainStorer
	chain                   data.ChainHandler
	owner                   *drwaMetaFinalityImport
	finality                *drwa.FinalityImport
	shard                   uint32
	source                  *drwaFinalityEvidence
	genesisRaw, genesisHash []byte
	genesisRoot             []byte
	prior                   data.HeaderHandler
	firstHash, priorHash    []byte
	root                    []byte
	epoch                   uint32
}

// r57CorruptRecord truncates the restarted node's sealed record after it is
// written (the torn-record refusal case only).
var r57CorruptRecord bool

func r57NewMetaNode(t *testing.T, persisted bool, from, epoch uint32, mode string) (*r57MetaNode, error) {
	t.Helper()
	return r57NewNode(t, core.MetachainShardId, persisted, from, epoch, mode)
}

// r57NewNode is r57NewMetaNode for any role: shard is this node's current
// role. On an execution shard the synthetic metachain genesis of the sealed
// identity is committed into the same native user trie (as every native
// node generates the authoritative metachain genesis into it).
func r57NewNode(t *testing.T, shard uint32, persisted bool, from, epoch uint32, mode string) (*r57MetaNode, error) {
	t.Helper()
	accounts := nativeHistoryTestAccounts(t, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b())
	t.Cleanup(func() { require.NoError(t, accounts.Close()) })
	records, retainedBytes, newRecordsPerEpoch := qualSP225NodeBudget()
	qualSP225PopulateGenesisStore(t, accounts, records, retainedBytes, newRecordsPerEpoch)
	pcf, _, settled := qualR31C1NativeHistoryFactoryOnAccounts(t, shard, accounts)
	owner := pcf.data.(*factoryMock.DataComponentsMock)
	chain := owner.Blockchain()
	service := owner.Storage.(*dataRetriever.ChainStorer)
	startup := pcf.drwaInitialProgrammeStartup
	// The minimum genesis qualSP225PopulateGenesisStore commits.
	startup.Minimum = config.DRWAMinimumGenesis{ProfileDigest: [32]byte{1}, ReleaseDigest: [32]byte{2}, MaxEverTokens: 8, RegistryProofBytes: 1 << 20}
	pcf.coreData.(*factoryMock.CoreComponentsMock).PathHdl = &testscommon.PathManagerStub{
		DatabasePathCalled: func() string { return startup.OriginalDatabasePath },
	}
	mar, hash, nonce := pcf.coreData.InternalMarshalizer(), pcf.coreData.Hasher(), pcf.coreData.Uint64ByteSliceConverter()
	pcf.coreData.(*factoryMock.CoreComponentsMock).EnableEpochsHandlerField = qualWindowTimeFlags()
	headerUnit := dataRetriever.GetHeadersDataUnit(shard)
	nonceUnit := dataRetriever.GetHdrNonceHashDataUnit(shard)
	for _, unit := range []dataRetriever.UnitType{headerUnit, nonceUnit} {
		storer, _ := qualEvidenceNativeStorer(t, t.TempDir(), unit, epoch)
		service.AddStorer(unit, storer)
	}
	writer, _ := x10EvidenceWriterStorer(t, t.TempDir(), epoch, nil)
	service.AddStorer(dataRetriever.ExecutionResultsUnit, writer)
	service.SetEpochForPutOperation(epoch)
	if persisted {
		// The original start opened the retention journal.
		original := dataRetriever.NewChainStorer()
		_, err := OpenDRWAFinalityEvidenceRetention(original, startup.OriginalDatabasePath,
			pcf.drwaDeploymentIdentity.DB, hash.Size(), startup.Limits, true)
		require.NoError(t, err)
		require.NoError(t, original.CloseAll())
	}
	genesisRoot, err := accounts.RootHash()
	require.NoError(t, err)
	genesis := chain.GetGenesisHeader()
	require.Equal(t, genesisRoot, genesis.GetRootHash())
	genesisRaw, err := mar.Marshal(genesis)
	require.NoError(t, err)
	genesisHash := hash.Compute(string(genesisRaw))
	require.NoError(t, pcf.prepareGenesisBlock(map[uint32]data.HeaderHandler{shard: genesis}))
	x10SeedSyntheticIdentityRoot(t, pcf, genesis, from, epoch, mode, !persisted, genesisRoot)
	if persisted && r57CorruptRecord {
		// This node's own sealed record, interrupted: half its bytes.
		identityPath, e := drwaIdentityPath(startup.OriginalDatabasePath)
		require.NoError(t, e)
		path := filepath.Join(identityPath, drwaOriginalGenerationProvenanceKey)
		raw, e := os.ReadFile(path)
		require.NoError(t, e)
		require.NoError(t, os.Chmod(path, 0600))
		require.NoError(t, os.WriteFile(path, raw[:len(raw)/2], 0400))
	}

	// The committed chain after genesis: two native metachain blocks.
	put := func(key string) []byte {
		system, e := accounts.LoadAccount(core.SystemAccountAddress)
		require.NoError(t, e)
		require.NoError(t, system.(state.UserAccountHandler).SaveKeyValue([]byte(key), []byte("r57 native fixture value")))
		require.NoError(t, accounts.SaveAccount(system))
		committed, e := accounts.Commit()
		require.NoError(t, e)
		return committed
	}
	chainID := []byte(pcf.coreData.ChainID())
	store := func(header data.HeaderHandler) []byte {
		raw, e := mar.Marshal(header)
		require.NoError(t, e)
		digest := hash.Compute(string(raw))
		require.NoError(t, service.Put(headerUnit, digest, raw))
		require.NoError(t, service.Put(nonceUnit, nonce.ToByteSlice(header.GetNonce()), digest))
		return digest
	}
	newHeader := func(n uint64, parent data.HeaderHandler, parentHash []byte) data.HeaderHandler {
		// Rounds past the configured Supernova round (enableRounds.toml 440).
		if shard != core.MetachainShardId {
			return &block.HeaderV3{ShardID: shard, Nonce: n, Round: 1000 + n, Epoch: epoch, PrevHash: parentHash, PrevRandSeed: parent.GetRandSeed(),
				RandSeed: []byte{byte(n + 1)}, ChainID: chainID, SoftwareVersion: []byte("r57"), LastExecutionResult: &block.ExecutionResultInfo{},
				TimestampMs: (1000 + n) * 1000}
		}
		return &block.MetaBlockV3{Nonce: n, Round: 1000 + n, Epoch: epoch, PrevHash: parentHash, PrevRandSeed: parent.GetRandSeed(),
			RandSeed: []byte{byte(n + 1)}, ChainID: chainID, SoftwareVersion: []byte("r57"), LastExecutionResult: &block.MetaExecutionResultInfo{},
			TimestampMs: (1000 + n) * 1000}
	}
	makeResult := func(header data.HeaderHandler, digest, root []byte) data.BaseExecutionResultHandler {
		base := &block.BaseExecutionResult{HeaderHash: digest, HeaderNonce: header.GetNonce(), HeaderRound: header.GetRound(),
			HeaderEpoch: header.GetEpoch(), RootHash: root}
		if shard != core.MetachainShardId {
			return &block.ExecutionResult{BaseExecutionResult: base}
		}
		return &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{BaseExecutionResult: base}}
	}
	first := newHeader(1, genesis, genesisHash)
	firstHash := store(first)
	prior := newHeader(2, first, firstHash)
	firstRoot := put("r57 committed first block")
	firstResult := makeResult(first, firstHash, firstRoot)
	require.NoError(t, prior.SetExecutionResultsHandlers([]data.BaseExecutionResultHandler{firstResult}))
	if v3, ok := prior.(*block.HeaderV3); ok {
		// A shard header names the last result it carries.
		v3.LastExecutionResult = &block.ExecutionResultInfo{ExecutionResult: firstResult.(*block.ExecutionResult).BaseExecutionResult}
	}
	priorHash := store(prior)
	root := put("r57 committed selected parent")
	result := makeResult(prior, priorHash, root)
	chain.(interface {
		SetLastExecutionInfo(data.HeaderHandler, data.BaseExecutionResultHandler)
	}).SetLastExecutionInfo(prior, result)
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

	coordinator := pcf.bootstrapComponents.ShardCoordinator()
	if persisted {
		startup.Persisted = true
		fresh21StorageTestLaterEpochHeaders(t, pcf, accounts)
		pcf.bootstrapComponents.(*mainFactoryMocks.BootstrapComponentsStub).BootstrapParams =
			&bootstrapMocks.BootstrapParamsHandlerMock{EpochCalled: func() uint32 { return epoch }}
		blocks := x10NativeRestartGenesis(t, pcf)
		require.NoError(t, pcf.setGenesisHeader(blocks))
		require.NoError(t, pcf.prepareGenesisBlock(blocks))
		require.Empty(t, chain.GetGenesisHeader().GetRootHash(), "the upstream later-epoch bootstrap genesis is rootless")
	} else {
		pcf.bootstrapComponents = &mainFactoryMocks.BootstrapComponentsStub{ShCoordinator: coordinator,
			BootstrapParams: &bootstrapMocks.BootstrapParamsHandlerMock{EpochCalled: func() uint32 { return 0 }}}
		holder := pcf.state.(*factoryMock.StateComponentsHolderStub)
		holder.AccountsAdapterProposalCalled = func() state.AccountsAdapter { return accounts }
		// The original node's own executable observer (same process).
		pcf.drwaOriginalGenesisStarted.Store(true)
		pcf.drwaOriginalExecutedRelease = func(selected *config.DRWAInitialProgrammeStartup) bool { return selected == startup }
	}
	versions, err := blockFactory.NewHeaderVersionHandler([]config.VersionByEpochs{{StartEpoch: 0, Version: "*"}}, "r57")
	require.NoError(t, err)
	integrity, err := headerCheck.NewHeaderIntegrityVerifier(chainID, versions)
	require.NoError(t, err)
	pcf.bootstrapComponents.(*mainFactoryMocks.BootstrapComponentsStub).HdrIntegrityVerifier = integrity
	validator, err := nativeBlock.NewHeaderValidator(nativeBlock.ArgsHeaderValidator{
		Hasher: hash, Marshalizer: mar, EnableEpochsHandler: pcf.coreData.EnableEpochsHandler(),
	})
	require.NoError(t, err)
	require.NoError(t, accounts.EnforceDRWANetworkPlaneHead())
	node := &r57MetaNode{pcf: pcf, accounts: accounts, service: service, chain: chain, genesisRaw: genesisRaw,
		genesisHash: genesisHash, genesisRoot: genesisRoot, prior: prior, firstHash: firstHash, priorHash: priorHash,
		root: root, epoch: epoch, shard: shard}
	if shard != core.MetachainShardId {
		// The settled head is the selected parent (the fork detector's).
		settled = []process.ForkDetector{&x10RevisionForkDetector{ForkDetector: &processMocks.ForkDetectorStub{GetHighestSettledBlockInfoCalled: func() (uint64, []byte) {
			return prior.GetNonce(), priorHash
		}}}}
	}
	handler, err := pcf.newDRWAFinalityImport(accounts, validator, settled...)
	if err != nil {
		return node, err
	}
	if shard == core.MetachainShardId {
		node.owner = handler.(*drwaMetaFinalityImport)
		node.finality = node.owner.FinalityImport
	} else {
		node.finality = handler.(*drwa.FinalityImport)
		// The block processor binds the shard registry's settlement.
		registry := pcf.drwaShardRegistrySource.(*drwa.ShardRegistry)
		require.NoError(t, node.finality.BindRegistrySettlement(registry, startup.Minimum.MaxEverTokens))
	}
	node.source = node.finality.EvidenceRetention().(*drwaFinalityEvidence)
	return node, nil
}

// r57Outcome is what one node gives for a DRWA metachain INITIAL operation
// at the native history gate: the block opens (BeginBlock), the lease's
// native INITIAL plane predicate runs (VerifyNativeMetaInitialPlane, the
// only step of a metachain INITIAL lease operation that reads the history
// owner: drwa/leaseOperations.go RunDRWALeaseOperation), and the block
// attempt ends unexecuted. err is the outcome (nil: accepted); class its
// DRWA class; committed the node's committed root; rootBefore/rootAfter
// its state root around the gate and journal the entries the gate added;
// retained the node's retention journal.
type r57Outcome struct {
	err                   error
	class                 vm.DRWAErrorClass
	committed             []byte
	rootBefore, rootAfter []byte
	journal               int
	retained              []byte
	profile               [32]byte
	profileErr            error
}

func (n *r57MetaNode) executing() data.HeaderHandler {
	if n.shard != core.MetachainShardId {
		return &block.HeaderV3{ShardID: n.shard, Nonce: 3, Round: 1003, Epoch: n.epoch, PrevHash: n.priorHash, PrevRandSeed: n.prior.GetRandSeed(),
			RandSeed: []byte{4}, ChainID: []byte(n.pcf.coreData.ChainID()), SoftwareVersion: []byte("r57"),
			LastExecutionResult: &block.ExecutionResultInfo{}, TimestampMs: 1003000}
	}
	return &block.MetaBlockV3{Nonce: 3, Round: 1003, Epoch: n.epoch, PrevHash: n.priorHash, PrevRandSeed: n.prior.GetRandSeed(),
		RandSeed: []byte{4}, ChainID: []byte(n.pcf.coreData.ChainID()), SoftwareVersion: []byte("r57"),
		LastExecutionResult: &block.MetaExecutionResultInfo{}, TimestampMs: 1003000}
}

func (n *r57MetaNode) initialOperation(t *testing.T) r57Outcome {
	t.Helper()
	mar, hash := n.pcf.coreData.InternalMarshalizer(), n.pcf.coreData.Hasher()
	clock, err := drwa.NewEvaluatedHeaderTime(qualWindowTimeFlags(), mar, hash)
	require.NoError(t, err)
	executing := n.executing()
	digest, err := core.CalculateHash(mar, hash, executing)
	require.NoError(t, err)
	var out r57Outcome
	out.committed, err = n.accounts.RootHash()
	require.NoError(t, err)
	require.NoError(t, n.finality.BeginBlock(executing, digest))
	// The block's own opening writes (BeginBlock) precede the gate.
	out.rootBefore, err = n.accounts.RootHash()
	require.NoError(t, err)
	journal := n.accounts.JournalLen()
	ctx, err := clock.BeginBound(executing, func() (func(), error) { return func() {}, nil }, func() error { return nil })
	require.NoError(t, err)
	if n.shard == core.MetachainShardId {
		out.err = n.finality.VerifyNativeMetaInitialPlane(ctx)
	} else {
		// The shard INITIAL operation's plane check (the holder admission's
		// VerifyNativeHolderAppliedPlane), on the node's selected parent.
		identity := n.pcf.drwaInitialPlaneIdentity()
		require.NotNil(t, identity)
		out.err = n.finality.VerifyNativeShardInitialPlane(ctx, drwa.HolderAppliedPlaneBinding{Token: []byte("R57-INITIAL"),
			Shard: n.shard, Predecessor: n.priorHash, PredecessorRoot: n.root, NetworkDomain: identity.Domain()})
	}
	out.class = vm.ClassOfDRWAError(out.err)
	out.rootAfter, err = n.accounts.RootHash()
	require.NoError(t, err)
	out.journal = n.accounts.JournalLen() - journal
	// The INITIAL active-profile reader the same source binds (the
	// factory's bindInitialProfileReader, installed with the history).
	out.profile, out.profileErr = n.source.ReadVerifiedActiveProfileDigestAt(ctx)
	n.finality.EndBlock(false)
	require.NoError(t, n.accounts.RevertToSnapshot(0))
	out.retained, err = n.source.retention.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	return out
}

func r57RequireSameOutcome(t *testing.T, fresh, restarted r57Outcome) {
	t.Helper()
	require.Equal(t, fresh.class, restarted.class, "fresh %v, restarted %v", fresh.err, restarted.err)
	if fresh.err == nil {
		require.NoError(t, restarted.err)
	} else {
		require.EqualError(t, restarted.err, fresh.err.Error())
	}
	require.Equal(t, fresh.committed, restarted.committed, "the same committed chain")
	require.Equal(t, fresh.rootBefore, restarted.rootBefore, "the same opened block")
	require.Equal(t, fresh.rootAfter, restarted.rootAfter, "the same state root")
	require.Equal(t, fresh.rootBefore, fresh.rootAfter, "the gate writes no state")
	require.Equal(t, fresh.journal, restarted.journal)
	require.Zero(t, restarted.journal, "the gate adds no journal entry")
	require.Equal(t, fresh.retained, restarted.retained, "the same retained evidence")
	require.Equal(t, fresh.profile, restarted.profile, "the same INITIAL active profile")
	require.Equal(t, vm.ClassOfDRWAError(fresh.profileErr), vm.ClassOfDRWAError(restarted.profileErr))
	if fresh.profileErr == nil {
		require.NoError(t, restarted.profileErr)
	} else {
		require.EqualError(t, restarted.profileErr, fresh.profileErr.Error())
	}
}

var r57Restarts = []struct {
	name string
	from uint32
}{
	{"shard0-to-meta-soft-restart", 0},
	{"meta-later-epoch-restart", core.MetachainShardId},
}

const r57Epoch = uint32(13)

// Lane I item 3 (Round 57), the proof and red test: a node restarted into
// the metachain at a later epoch (persisted startup; the upstream rootless
// bootstrap genesis on its chain) gives a DRWA metachain INITIAL operation
// the same outcome, state root and retained evidence as a fresh metachain
// node on the same chain. On 774d9812725 the restarted node installed no
// history owner and its metachain INITIAL readers took the rootless
// placeholder as the accepted genesis.
func TestQualR57LaneIPersistedMetaInitialMatchesFresh(t *testing.T) {
	for _, restart := range r57Restarts {
		t.Run(restart.name, func(t *testing.T) {
			fresh, err := r57NewMetaNode(t, false, core.MetachainShardId, r57Epoch, "valid")
			require.NoError(t, err)
			restarted, err := r57NewMetaNode(t, true, restart.from, r57Epoch, "valid")
			require.NoError(t, err)
			require.Equal(t, fresh.genesisHash, restarted.genesisHash)
			require.Equal(t, fresh.priorHash, restarted.priorHash)
			require.NotEqual(t, fresh.genesisHash, restarted.chain.GetGenesisHeaderHash(), "the restarted chain holds the placeholder")

			// The history owners: the fresh one anchors on its chain
			// genesis, the persisted one on the sealed record; same bytes.
			require.NotNil(t, fresh.source.history)
			require.NotNil(t, restarted.source.history, "a persisted metachain installs its history owner")
			require.False(t, fresh.source.history.persisted)
			require.True(t, restarted.source.history.persisted)
			require.Equal(t, fresh.source.history.genesis, restarted.source.history.genesis)
			require.Equal(t, fresh.source.history.genesisHash, restarted.source.history.genesisHash)
			require.Equal(t, fresh.genesisRaw, restarted.source.history.genesis)
			require.NotNil(t, restarted.source.initialMetaHistoryData, "the metachain history data verifier is installed")

			require.NotNil(t, restarted.source.initialActiveProfile, "the INITIAL profile reader is bound with the history")

			freshOutcome := fresh.initialOperation(t)
			require.NoError(t, freshOutcome.err, "the fresh metachain accepts the INITIAL operation")
			require.NoError(t, freshOutcome.profileErr)
			require.Equal(t, [32]byte{1}, freshOutcome.profile, "the committed genesis profile")
			restartedOutcome := restarted.initialOperation(t)
			r57RequireSameOutcome(t, freshOutcome, restartedOutcome)
			// A second operation in a new block attempt: the same again.
			r57RequireSameOutcome(t, fresh.initialOperation(t), restarted.initialOperation(t))
		})
	}
}

// The persisted constructor's missing and corrupt history: each is this
// node's own record or wiring (node-local); a persisted metachain never
// reaches an INITIAL operation without its owner, and nothing is public.
func TestQualR57LaneIPersistedMetaHistoryRefusals(t *testing.T) {
	t.Run("startup", func(t *testing.T) {
		for _, mode := range []string{"missing-pin", "wrong-pin", "torn-record"} {
			t.Run(mode, func(t *testing.T) {
				seed := mode
				if mode == "torn-record" {
					seed = "valid"
				}
				var node *r57MetaNode
				var err error
				r57CorruptRecord = mode == "torn-record"
				t.Cleanup(func() { r57CorruptRecord = false })
				node, err = r57NewMetaNode(t, true, 0, r57Epoch, seed)
				// The sealed record is this node's own: its absence or a
				// mismatch aborts startup; no history owner is installed.
				require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
				require.Nil(t, node.owner)
			})
		}
	})
	t.Run("at-use", func(t *testing.T) {
		for _, fault := range []string{"missing-ancestor", "corrupt-ancestor"} {
			t.Run(fault, func(t *testing.T) {
				fresh, err := r57NewMetaNode(t, false, core.MetachainShardId, r57Epoch, "valid")
				require.NoError(t, err)
				restarted, err := r57NewMetaNode(t, true, 0, r57Epoch, "valid")
				require.NoError(t, err)
				for _, n := range []*r57MetaNode{fresh, restarted} {
					unit := dataRetriever.GetHeadersDataUnit(core.MetachainShardId)
					storer, e := n.service.GetStorer(unit)
					require.NoError(t, e)
					if fault == "missing-ancestor" {
						require.NoError(t, storer.RemoveFromCurrentEpoch(n.firstHash))
					} else {
						other, e := n.pcf.coreData.InternalMarshalizer().Marshal(&block.MetaBlockV3{Nonce: 1, Round: 1001,
							Epoch: n.epoch, ChainID: []byte(n.pcf.coreData.ChainID()), SoftwareVersion: []byte("other")})
						require.NoError(t, e)
						require.NoError(t, storer.Put(n.firstHash, other))
					}
				}
				freshOutcome := fresh.initialOperation(t)
				restartedOutcome := restarted.initialOperation(t)
				require.Error(t, restartedOutcome.err)
				require.ErrorIs(t, restartedOutcome.err, vm.ErrDRWAExecution, "this node's own record: node-local")
				require.Equal(t, vm.DRWANodeLocal, restartedOutcome.class)
				r57RequireSameOutcome(t, freshOutcome, restartedOutcome)
			})
		}
	})
}
