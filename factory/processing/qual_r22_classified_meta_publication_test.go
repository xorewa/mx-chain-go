package processing

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	converter "github.com/multiversx/mx-chain-core-go/data/typeConverters/uint64ByteSlice"
	"github.com/multiversx/mx-chain-go/common/disabled"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/block/postprocess"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/blockInfoProviders"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	dataMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/stretchr/testify/require"
)

type r22MetaPublication struct {
	cold               *r22ColdPublicationStores
	separateHistory    bool
	feeOwner           process.TransactionFeeHandler
	readActualPeerRoot bool
	peerExecutionCalls atomic.Uint64
	chain              data.ChainHandler
	pools              dataRetriever.PoolsHolder
	service            *dataRetriever.ChainStorer
	tracker            interface {
		AddExecutionResult(data.BaseExecutionResultHandler) (bool, error)
		GetPendingExecutionResults() ([]data.BaseExecutionResultHandler, error)
		GetLastNotarizedExecutionResult() (data.BaseExecutionResultHandler, error)
	}
	verifier interface {
		VerifyHeaderExecutionResults(data.HeaderHandler) error
	}
	writes []r22JoinStorageRecord
	mu     sync.Mutex
}

func (p *r22MetaPublication) configure(t *testing.T, pcf *processComponentsFactory, user *state.AccountsDB) {
	t.Helper()
	var err error
	p.chain, err = blockchain.NewMetaChain(disabled.NewAppStatusHandler())
	require.NoError(t, err)
	p.pools = dataMock.NewPoolsHolderMock()
	t.Cleanup(func() { require.NoError(t, p.pools.Close()) })
	p.service = dataRetriever.NewChainStorer()
	t.Cleanup(func() {
		if p.service != nil {
			require.NoError(t, p.service.CloseAll())
		}
	})
	for unit := dataRetriever.TransactionUnit; unit <= dataRetriever.ExecutionResultsUnit; unit++ {
		s := testscommon.CreateMemUnit()
		if unit == dataRetriever.MetaBlockUnit || unit == dataRetriever.ExecutionResultsUnit {
			if p.cold != nil {
				s = p.cold.native(t, unit, 12)
			}
			s = &r22JoinStorageTrace{Storer: s, unit: unit, records: &p.writes, mu: &p.mu}
		}
		p.service.AddStorer(unit, s)
	}
	dataOwner := pcf.data.(*factoryMock.DataComponentsMock)
	dataOwner.Storage, dataOwner.Blkc, dataOwner.DataPool = p.service, p.chain, p.pools
	pcf.drwaDeploymentIdentity = &config.DRWADeploymentIdentityConfig{DB: qualEvidenceDBConfig()}
	pcf.drwaInitialProgrammeStartup.OriginalDatabasePath = t.TempDir()
	if p.cold != nil {
		pcf.drwaInitialProgrammeStartup.OriginalDatabasePath = p.cold.dir
	}
	if p.separateHistory {
		pcf.drwaInitialProgrammeStartup.Limits.AggregateBytes = 8192
		// Lane J2, old -> new (G-3, R-6): Bytes 32 KiB -> the shipped X65 R2
		// selection 8,388,608; a budget below one per-type native record is
		// a configuration fault at startup.
		pcf.drwaInitialProgrammeCompanion.NativeHistory = config.DRWANativeHistoryLimits{Bytes: 8388608, Entries: 64}
	}
	pcf.coreData.(*factoryMock.CoreComponentsMock).ChainIdCalled = func() string { return "inert-chain" }
	pcf.coreData.(*factoryMock.CoreComponentsMock).UInt64ByteSliceConv = converter.NewBigEndianConverter()
	root, err := user.RootHash()
	require.NoError(t, err)
	g := &block.MetaBlock{RootHash: root, ChainID: []byte("inert-chain")}
	require.NoError(t, p.chain.SetGenesisHeader(g))
	h, err := core.CalculateHash(pcf.coreData.InternalMarshalizer(), pcf.coreData.Hasher(), g)
	require.NoError(t, err)
	p.chain.SetGenesisHeaderHash(h)
	// Same live native account repository construction as the classified
	// ACK-selection installation fixture. No ACK or consensus evidence is
	// fabricated; this is a required construction dependency only.
	provider, err := blockInfoProviders.NewFinalBlockInfo(p.chain)
	require.NoError(t, err)
	wrapper, err := state.NewAccountsDBApi(user, provider)
	require.NoError(t, err)
	repo, err := state.NewAccountsRepository(state.ArgsAccountsRepository{FinalStateAccountsWrapper: wrapper, CurrentStateAccountsWrapper: wrapper, HistoricalStateAccountsWrapper: wrapper})
	require.NoError(t, err)
	pcf.state.(*factoryMock.StateComponentsHolderStub).AccountsRepositoryCalled = func() state.AccountsRepository { return repo }
}

// Complete the F6 local checkpoint's V3 result commitment from its actual
// committed prestate. This supplies native commit bookkeeping, not a proof
// of independently authenticated historical consensus.
func (p *r22MetaPublication) completeStart(c *qualF6Chain, start *block.MetaBlockV3) {
	prior := &block.MetaBlock{Nonce: start.Nonce - 1, Round: start.Round - 1, Epoch: start.Epoch,
		RootHash: bytes.Clone(c.root), ValidatorStatsRootHash: bytes.Clone(c.peerRoot), ChainID: bytes.Clone(start.ChainID)}
	priorHash := c.hashOf(prior)
	start.PrevHash = priorHash
	start.LastExecutionResult = &block.MetaExecutionResultInfo{ExecutionResult: &block.BaseMetaExecutionResult{
		BaseExecutionResult:    &block.BaseExecutionResult{HeaderHash: priorHash, HeaderNonce: prior.Nonce, HeaderRound: prior.Round, HeaderEpoch: prior.Epoch, RootHash: bytes.Clone(c.root)},
		ValidatorStatsRootHash: bytes.Clone(c.peerRoot), AccumulatedFeesInEpoch: big.NewInt(0), DevFeesInEpoch: big.NewInt(0),
	}}
	p.pools.Headers().AddHeader(priorHash, prior)
}

type r22MetaPublicationPools struct {
	dataRetriever.PoolsHolder
	transactions dataRetriever.ShardedDataCacherNotifier
}

func (p *r22MetaPublicationPools) Transactions() dataRetriever.ShardedDataCacherNotifier {
	return p.transactions
}

func (p *r22MetaPublication) initialize(t *testing.T, c *qualF6Chain) {
	t.Helper()
	// The execution preprocessor and the native commit must read the same
	// signed, receipted transaction pool, not two synthetic copies.
	transactions, ok := c.w.pool.(dataRetriever.ShardedDataCacherNotifier)
	require.True(t, ok)
	p.pools = &r22MetaPublicationPools{PoolsHolder: p.pools, transactions: transactions}
	parent := c.last.(*block.MetaBlockV3)
	previous := &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{
		BaseExecutionResult:    &block.BaseExecutionResult{HeaderHash: c.hash, HeaderNonce: c.nonce, HeaderRound: c.round, HeaderEpoch: parent.Epoch, RootHash: c.root},
		ValidatorStatsRootHash: c.peerRoot, AccumulatedFeesInEpoch: big.NewInt(0), DevFeesInEpoch: big.NewInt(0),
	}}
	require.NoError(t, p.chain.SetCurrentBlockHeaderAndRootHash(parent, c.root))
	p.chain.SetCurrentBlockHeaderHash(c.hash)
	p.chain.SetLastExecutedBlockHeaderAndRootHash(parent, c.hash, c.root)
	p.chain.SetLastExecutionInfo(parent, previous)
	p.pools.Headers().AddHeader(c.hash, parent)
}

func TestQualR22ClassifiedMetaCarryingResultPublication(t *testing.T) {
	r22ClassifiedMetaCarryingResultPublication(t, false, false)
}

func TestQualR24SP222InstalledMetaWriterFeeCorrespondence(t *testing.T) {
	r22ClassifiedMetaCarryingResultPublication(t, false, true)
}

type r22PublicationExtra uint8

const (
	r22PublicationSelectedHistory r22PublicationExtra = iota + 1
	r22PublicationOrderedEligibility
	r22PublicationColdLastUse
	r22PublicationSeparateColdLastUse
)

func r22ClassifiedMetaCarryingResultPublication(t *testing.T, lastUse, realFee bool, extra ...r22PublicationExtra) {
	t.Helper()
	for _, scenario := range []struct {
		name        string
		enforcement uint32
	}{{"enabled", 12}, {"disabled", 13}} {
		t.Run(scenario.name, func(t *testing.T) {
			store := qualSP225GenesisStoreBudget(t, 100, 1<<20, 50)
			p := &r22MetaPublication{}
			for _, check := range extra {
				if check == r22PublicationColdLastUse || check == r22PublicationSeparateColdLastUse {
					p.cold = newR22ColdPublicationStores(t)
					p.separateHistory = check == r22PublicationSeparateColdLastUse
				}
			}
			if realFee {
				p.feeOwner = postprocess.NewFeeAccumulator()
			}
			for _, check := range extra {
				if check == r22PublicationOrderedEligibility {
					p.readActualPeerRoot = true
				}
			}
			c := qualF6NewChainOnWithPublication(t, store, p, func(pcf *processComponentsFactory) {
				r22ClassifiedMetaConfigure(t, pcf, scenario.enforcement)
				p.configure(t, pcf, store)
			})
			t.Cleanup(func() { require.NoError(t, c.blocks.Close()) })
			source := c.w.owners.FinalityImport.EvidenceRetention().(*drwaFinalityEvidence)
			require.Same(t, source, c.w.owners.NativeWindowRetention())
			mar := c.w.source.ProtoMarshalizer
			encode := func(v interface{}) []byte { raw, err := mar.Marshal(v); require.NoError(t, err); return raw }
			key, sender := qualSP238Key(t, c.w)
			call := "issue@" + hex.EncodeToString([]byte("Ordinary")) + "@" + hex.EncodeToString([]byte("ORDN")) + "@03e8@02"
			tx, hash, receipt := c.original(key, sender, 0, big.NewInt(1000), c.move+qualF6LiveESDTGas, call)
			s, sh := c.next()
			candidate := c.w.node.pcf.drwaConfigurationCandidate
			if scenario.enforcement == 12 {
				require.NoError(t, candidate.CheckEnforcedBlock(s.Epoch, s.Round))
			} else {
				require.EqualError(t, candidate.CheckEnforcedBlock(s.Epoch, s.Round), "DRWA is inactive for epoch 12 round 500")
			}
			body := &block.Body{MiniBlocks: []*block.MiniBlock{c.pool(sender, tx, hash, receipt)}}
			p.pools.Headers().AddHeader(sh, s)
			result, err := c.blocks.ProcessBlockProposal(s, sh, body)
			require.NoError(t, err)
			require.Equal(t, sh, result.GetHeaderHash())
			require.Equal(t, s.Nonce, result.GetHeaderNonce())
			require.Equal(t, s.Round, result.GetHeaderRound())
			require.Equal(t, s.Epoch, result.GetHeaderEpoch())
			if realFee {
				meta, ok := result.(*block.MetaExecutionResult)
				require.True(t, ok)
				charge := c.w.fees[string(hash)]
				require.NotNil(t, charge)
				require.Positive(t, charge.Sign())
				require.Equal(t, charge, p.feeOwner.GetAccumulatedFees())
				require.Equal(t, charge, meta.GetAccumulatedFees())
				require.Equal(t, p.feeOwner.GetDeveloperFees(), meta.GetDeveloperFees())
				require.Equal(t, charge, meta.GetAccumulatedFeesInEpoch())
			}
			require.NoError(t, c.blocks.CommitBlockProposalState(s, sh))
			root, err := store.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, result.GetRootHash())
			require.NotEqual(t, c.root, root)
			token := ""
			for _, line := range c.w.outcome() {
				require.False(t, strings.HasPrefix(line, "signalError|"), "%q", line)
				if strings.HasPrefix(line, "issue|") {
					token = strings.Split(line, "|")[1]
				}
			}
			require.Regexp(t, "^ORDN-[0-9a-f]{6}$", token)
			ordinaryRecord := c.esdtRecord(token)
			require.NotEmpty(t, ordinaryRecord)
			require.NoError(t, c.executionError())
			expected := encode(result)
			peer, err := c.w.node.peer.RootHash()
			require.NoError(t, err)
			require.Equal(t, c.peerRoot, peer)
			require.Zero(t, store.JournalLen())
			require.Zero(t, c.w.node.peer.JournalLen())
			added, err := p.tracker.AddExecutionResult(result)
			require.NoError(t, err)
			require.True(t, added)
			p.chain.SetLastExecutedBlockHeaderAndRootHash(s, sh, root)
			p.chain.SetLastExecutionInfo(s, result)
			require.NoError(t, c.blocks.CommitBlock(s, body))
			storedTx, err := p.service.Get(dataRetriever.TransactionUnit, hash)
			require.NoError(t, err)
			require.Equal(t, encode(tx), storedTx)
			storer, err := p.service.GetStorer(dataRetriever.ExecutionResultsUnit)
			require.NoError(t, err)
			_, err = storer.Get(sh)
			require.True(t, storage.IsNotFoundInStorageErr(err), "%v", err)
			_, err = source.readRetained(dataRetriever.ExecutionResultsUnit, s.Epoch, sh)
			require.ErrorIs(t, err, storage.ErrKeyNotFound)
			// The installed reader must observe native unavailability until
			// the carrying block commits, even though S has executed. Native
			// storage supplies the exact error contract (including for cold
			// stores, whose not-found errors are formatted, not sentinels).
			assertUnpublished := func() {
				t.Helper()
				retainedBefore, err := source.retention.store.Get([]byte(finalityRetentionKey))
				require.NoError(t, err)
				retainedBefore = bytes.Clone(retainedBefore)
				writesBefore := append([]r22JoinStorageRecord(nil), p.writes...)
				native, nativeErr := storer.GetFromEpoch(sh, s.Epoch)
				require.True(t, storage.IsNotFoundInStorageErr(nativeErr), "%v", nativeErr)
				require.Empty(t, native)
				got, err := source.ExecutionResult(sh, s.Epoch)
				require.EqualError(t, err, nativeErr.Error())
				require.Nil(t, got)
				actualRoot, err := store.RootHash()
				require.NoError(t, err)
				require.Equal(t, root, actualRoot)
				require.Zero(t, store.JournalLen())
				actualPeer, err := c.w.node.peer.RootHash()
				require.NoError(t, err)
				require.Equal(t, peer, actualPeer)
				require.Zero(t, c.w.node.peer.JournalLen())
				require.Equal(t, ordinaryRecord, c.esdtRecord(token))
				require.Equal(t, writesBefore, p.writes)
				retainedAfter, err := source.retention.store.Get([]byte(finalityRetentionKey))
				require.NoError(t, err)
				require.Equal(t, retainedBefore, retainedAfter)
			}
			assertUnpublished()
			// H is the native local carrying-header fixture, not a claimed
			// independently authenticated consensus header.
			h := &block.MetaBlockV3{Nonce: s.Nonce + 1, Round: s.Round + 1, Epoch: s.Epoch, TimestampMs: s.TimestampMs + 1000, ChainID: bytes.Clone(s.ChainID), PrevHash: bytes.Clone(sh), PrevRandSeed: bytes.Clone(s.RandSeed)}
			require.NoError(t, h.SetExecutionResultsHandlers([]data.BaseExecutionResultHandler{result}))
			info, err := process.CreateLastExecutionResultInfoFromExecutionResult(h.Round, result, core.MetachainShardId)
			require.NoError(t, err)
			require.NoError(t, h.SetLastExecutionResultHandler(info))
			hh := c.hashOf(h)
			require.NotEqual(t, sh, hh)
			require.Equal(t, expected, encode(h.GetExecutionResultsHandlers()[0]))

			// The local native result verifier must compare the full produced
			// result, not merely its base identity and committed state root.
			// Use a copy for the negative assertion, never commit it.
			different := &block.MetaExecutionResult{}
			require.NoError(t, mar.Unmarshal(different, expected))
			require.NotEmpty(t, different.ReceiptsHash)
			different.ReceiptsHash[0] ^= 1
			refused := *h
			require.NoError(t, refused.SetExecutionResultsHandlers([]data.BaseExecutionResultHandler{different}))
			require.True(t, refused.GetLastExecutionResultHandler().Equal(h.GetLastExecutionResultHandler()))
			require.Equal(t, root, different.GetRootHash())
			beforeWrites := append([]r22JoinStorageRecord(nil), p.writes...)
			beforeRetention, err := source.retention.store.Get([]byte(finalityRetentionKey))
			require.NoError(t, err)
			require.ErrorIs(t, p.verifier.VerifyHeaderExecutionResults(&refused), process.ErrExecutionResultDoesNotMatch)
			gotRoot, err := store.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, gotRoot)
			gotPeer, err := c.w.node.peer.RootHash()
			require.NoError(t, err)
			require.Equal(t, peer, gotPeer)
			require.Zero(t, store.JournalLen())
			require.Zero(t, c.w.node.peer.JournalLen())
			require.Equal(t, beforeWrites, p.writes)
			afterRetention, err := source.retention.store.Get([]byte(finalityRetentionKey))
			require.NoError(t, err)
			require.Equal(t, beforeRetention, afterRetention)

			require.NoError(t, p.verifier.VerifyHeaderExecutionResults(h))
			// Successful verification is not publication.
			assertUnpublished()
			p.pools.Headers().AddHeader(hh, h)
			require.NoError(t, c.blocks.CommitBlock(h, &block.Body{}))
			got, err := storer.GetFromEpoch(sh, s.Epoch)
			require.NoError(t, err)
			require.Equal(t, expected, got)
			got, err = source.readRetained(dataRetriever.ExecutionResultsUnit, s.Epoch, sh)
			require.NoError(t, err)
			require.Equal(t, expected, got)
			got, err = source.ExecutionResult(sh, s.Epoch)
			require.NoError(t, err)
			require.Equal(t, expected, got)
			if realFee {
				// Exact native writer readback, not a new authenticated ACK.
				record := drwa.RegistrationAckRecordSnapshot{Unit: dataRetriever.ExecutionResultsUnit, Shard: core.MetachainShardId, Hash: sh, Epoch: s.Epoch, Record: expected}
				writer, readErr := source.readRegistrationApplicationWriterResult(record)
				require.NoError(t, readErr)
				require.Equal(t, expected, writer)
				badFee := &block.MetaExecutionResult{}
				require.NoError(t, mar.Unmarshal(badFee, expected))
				badFee.AccumulatedFees = new(big.Int).Add(badFee.AccumulatedFees, big.NewInt(1))
				record.Record = encode(badFee)
				retentionBefore, readErr := source.retention.store.Get([]byte(finalityRetentionKey))
				require.NoError(t, readErr)
				writer, readErr = source.readRegistrationApplicationWriterResult(record)
				require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
				require.Nil(t, writer)
				observedRoot, readErr := store.RootHash()
				require.NoError(t, readErr)
				require.Equal(t, root, observedRoot)
				require.Zero(t, store.JournalLen())
				observedPeer, readErr := c.w.node.peer.RootHash()
				require.NoError(t, readErr)
				require.Equal(t, peer, observedPeer)
				require.Zero(t, c.w.node.peer.JournalLen())
				retentionAfter, readErr := source.retention.store.Get([]byte(finalityRetentionKey))
				require.NoError(t, readErr)
				require.Equal(t, retentionBefore, retentionAfter)
			}
			if p.separateHistory {
				_, err = source.retention.read(dataRetriever.ExecutionResultsUnit, s.Epoch, sh)
				require.ErrorIs(t, err, storage.ErrKeyNotFound)
				require.Equal(t, 8192, source.retention.maxBytes)
				require.NotNil(t, source.windowStore)
			} else {
				reopened, err := newDRWAFinalityEvidenceRetention(source.retention.store, source.retention.hashBytes, source.retention.maxEntries, source.retention.maxBytes, false)
				require.NoError(t, err)
				got, err = reopened.readWindow(dataRetriever.ExecutionResultsUnit, s.Epoch, sh, source.windowConsumer(sh))
				require.NoError(t, err)
				require.Equal(t, expected, got)
			}
			require.NoError(t, source.windowFault)
			pending, err := p.tracker.GetPendingExecutionResults()
			require.NoError(t, err)
			require.Empty(t, pending)
			confirmed, err := p.tracker.GetLastNotarizedExecutionResult()
			require.NoError(t, err)
			require.Equal(t, expected, encode(confirmed))
			_, err = storer.Get(hh)
			require.True(t, storage.IsNotFoundInStorageErr(err), "%v", err)
			_, err = source.readRetained(dataRetriever.ExecutionResultsUnit, h.Epoch, hh)
			require.ErrorIs(t, err, storage.ErrKeyNotFound)
			got, err = p.service.Get(dataRetriever.MetaBlockUnit, hh)
			require.NoError(t, err)
			require.Equal(t, encode(h), got)
			require.Equal(t, []r22JoinStorageRecord{
				{Unit: dataRetriever.MetaBlockUnit, Key: sh, Value: encode(s)},
				{Unit: dataRetriever.MetaBlockUnit, Key: hh, Value: encode(h)},
				{Unit: dataRetriever.ExecutionResultsUnit, Epoch: s.Epoch, Key: sh, Value: expected},
			}, p.writes)
			got, err = store.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, got)
			require.Zero(t, store.JournalLen())
			gotPeer, err = c.w.node.peer.RootHash()
			require.NoError(t, err)
			require.Equal(t, peer, gotPeer)
			require.Zero(t, c.w.node.peer.JournalLen())
			require.Equal(t, ordinaryRecord, c.esdtRecord(token))
			require.NoError(t, c.executionError())
			for _, check := range extra {
				switch check {
				case r22PublicationSelectedHistory:
					r22InstalledOriginResultReadback(t, c, source, s, sh, h, hh, root, expected)
				case r22PublicationOrderedEligibility:
					r22InstalledOrderedEligibility(t, c, p, source, s, sh, h, hh, expected, token, ordinaryRecord)
				case r22PublicationColdLastUse, r22PublicationSeparateColdLastUse:
					// Cold storage readback is performed by the retained fixture below.
				default:
					t.Fatal("unknown test extension")
				}
			}
			if p.cold != nil {
				r22ColdPublicationLastUse(t, c, p, source, s, sh, encode(s), expected)
			}
			if lastUse {
				r22RetainedPublicationLastUse(t, c, source, s, sh, encode(s), expected)
			}
			if base := os.Getenv("R22_META_PUBLICATION_OUTPUT"); !realFee && base != "" {
				t.Setenv("R22_META_PUBLICATION_CASE", base+"-"+scenario.name+".json")
				r22MetaWrite(t, "R22_META_PUBLICATION_CASE", struct {
					Source, SourceHash, Carrier, CarrierHash, Result, Root, PeerRoot, OrdinaryRecord []byte
					Writes                                                                           []r22JoinStorageRecord
				}{encode(s), sh, encode(h), hh, expected, root, peer, ordinaryRecord, p.writes})
			}
		})
	}
}
