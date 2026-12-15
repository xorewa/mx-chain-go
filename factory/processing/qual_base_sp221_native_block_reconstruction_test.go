package processing_test

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/common/ordering"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/epochStart"
	mxerrors "github.com/multiversx/mx-chain-go/errors"
	coreComp "github.com/multiversx/mx-chain-go/factory/core"
	dataComp "github.com/multiversx/mx-chain-go/factory/data"
	"github.com/multiversx/mx-chain-go/factory/mock"
	processComp "github.com/multiversx/mx-chain-go/factory/processing"
	stateComp "github.com/multiversx/mx-chain-go/factory/state"
	"github.com/multiversx/mx-chain-go/process"
	executionCache "github.com/multiversx/mx-chain-go/process/asyncExecution/cache"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	componentsMock "github.com/multiversx/mx-chain-go/testscommon/components"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/stretchr/testify/require"
)

// Local ordinary execution, not authenticated consensus or protected
// admission. The actual shard factory creates the native coordinator and
// its VM, transaction, fee, receipt, log and state owners.
func TestQualBaseSP221NativeBlockReconstruction(t *testing.T) {
	qualR38SP221NativeBlockReconstruction(t, false, false)
}

// The same ordinary local fixture, through the scheduler and block processor
// installed together by the production process factory. No consensus,
// protected admission or restart is simulated or claimed.
func TestQualR38SP221InstalledSchedulerPublication(t *testing.T) {
	qualR38SP221NativeBlockReconstruction(t, true, false)
}

// The creator variant uses the already installed ordinary native processor
// rather than the hand-assembled header/body in the original replay control.
func TestQualBaseSP221OrdinaryInstalledCreatorReplay(t *testing.T) {
	qualR38SP221NativeBlockReconstruction(t, true, true)
}

func qualR38SP221NativeBlockReconstruction(t *testing.T, installed, creator bool) {
	t.Helper()
	coord := mock.NewMultiShardsCoordinatorMock(2)
	coreArgs := componentsMock.GetCoreArgs()
	// Keep genesis on the legacy format and configure a coherent local V3
	// activation tuple, as required by the native core factory.
	coreArgs.EpochConfig.EnableEpochs.SupernovaEnableEpoch = 1
	coreArgs.Config.Versions.VersionsByEpochs = []config.VersionByEpochs{{StartEpoch: 0, StartRound: 0, Version: "*"}, {StartEpoch: 1, StartRound: 20, Version: "3"}}
	coreArgs.RoundConfig.RoundActivations["SupernovaEnableRound"] = config.ActivationRoundByName{Round: "20"}
	gs := &coreArgs.Config.GeneralSettings
	cp := gs.ChainParametersByEpoch[0]
	cp.EnableEpoch = 1
	gs.ChainParametersByEpoch = append(gs.ChainParametersByEpoch, cp)
	ecg := gs.EpochChangeGracePeriodByEpoch[0]
	ecg.EnableEpoch = 1
	gs.EpochChangeGracePeriodByEpoch = append(gs.EpochChangeGracePeriodByEpoch, ecg)
	pe := gs.ProcessConfigsByEpoch[0]
	pe.EnableEpoch = 1
	gs.ProcessConfigsByEpoch = append(gs.ProcessConfigsByEpoch, pe)
	es := gs.EpochStartConfigsByEpoch[0]
	es.EnableEpoch = 1
	gs.EpochStartConfigsByEpoch = append(gs.EpochStartConfigsByEpoch, es)
	ce := gs.ConsensusConfigsByEpoch[0]
	ce.EnableEpoch = 1
	gs.ConsensusConfigsByEpoch = append(gs.ConsensusConfigsByEpoch, ce)
	pr := gs.ProcessConfigsByRound[0]
	pr.EnableRound = 20
	// This fixture executes a Wasm creation and a transfer under coverage.
	// Keep the proposal's time budget separate from execution correctness.
	pr.MaxBlockProcessingTimeMs = 90_000
	gs.ProcessConfigsByRound = append(gs.ProcessConfigsByRound, pr)
	er := gs.EpochStartConfigsByRound[0]
	er.EnableRound = 20
	gs.EpochStartConfigsByRound = append(gs.EpochStartConfigsByRound, er)
	cr := gs.ConsensusConfigsByRound[0]
	cr.EnableRound = 20
	gs.ConsensusConfigsByRound = append(gs.ConsensusConfigsByRound, cr)
	af := coreArgs.Config.Antiflood.ConfigsByRound[0]
	af.Round = 20
	coreArgs.Config.Antiflood.ConfigsByRound = []config.AntifloodConfigByRound{coreArgs.Config.Antiflood.ConfigsByRound[0], af}
	gl := coreArgs.EconomicsConfig.FeeSettings.GasLimitSettings[0]
	gl.EnableEpoch = 1
	coreArgs.EconomicsConfig.FeeSettings.GasLimitSettings = append(coreArgs.EconomicsConfig.FeeSettings.GasLimitSettings, gl)
	sr := coreArgs.RatingsConfig.ShardChain.RatingStepsByEpoch[0]
	sr.EnableEpoch = 1
	coreArgs.RatingsConfig.ShardChain.RatingStepsByEpoch = append(coreArgs.RatingsConfig.ShardChain.RatingStepsByEpoch, sr)
	mr := coreArgs.RatingsConfig.MetaChain.RatingStepsByEpoch[0]
	mr.EnableEpoch = 1
	coreArgs.RatingsConfig.MetaChain.RatingStepsByEpoch = append(coreArgs.RatingsConfig.MetaChain.RatingStepsByEpoch, mr)
	cf, err := coreComp.NewCoreComponentsFactory(coreArgs)
	require.NoError(t, err)
	cc, err := coreComp.NewManagedCoreComponents(cf)
	require.NoError(t, err)
	require.NoError(t, cc.Create())
	require.Equal(t, 90*time.Second, cc.ProcessConfigsHandler().GetMaxBlockProcessingTime(22))
	defer cc.Close()
	status := componentsMock.GetStatusCoreComponents()
	stateArgs := componentsMock.GetStateFactoryArgs(cc, status)
	storage := dataRetriever.NewChainStorer()
	storage.AddStorer(dataRetriever.UserAccountsUnit, testscommon.CreateMemUnit())
	storage.AddStorer(dataRetriever.PeerAccountsUnit, testscommon.CreateMemUnit())
	stateArgs.StorageService = storage
	sf, err := stateComp.NewStateComponentsFactory(stateArgs)
	require.NoError(t, err)
	managed, err := stateComp.NewManagedStateComponents(sf)
	require.NoError(t, err)
	require.NoError(t, managed.Create())
	defer managed.Close()
	// Configure the native storage owner before constructing it. Enabling
	// persistence only on the later process factory leaves a disabled storer.
	dataArgs := componentsMock.GetDataArgs(cc, coord)
	dataArgs.Config.LogsAndEvents.SaveInStorageEnabled = installed
	dataFactory, err := dataComp.NewDataComponentsFactory(dataArgs)
	require.NoError(t, err)
	dc, err := dataComp.NewManagedDataComponents(dataFactory)
	require.NoError(t, err)
	require.NoError(t, dc.Create())
	crypto := componentsMock.GetCryptoComponents(cc)
	network := componentsMock.GetNetworkComponents(crypto)
	args := componentsMock.GetProcessArgs(coord, cc, dc, crypto, managed, network)
	args.EpochConfig = coreArgs.EpochConfig
	args.Config.Versions.VersionsByEpochs = coreArgs.Config.Versions.VersionsByEpochs
	args.Config.Antiflood = coreArgs.Config.Antiflood
	// The process factory receives its own config from GetProcessArgs. Give
	// the instrumented Wasm deployment a local VM deadline independent of
	// runner load; the completion signal still gates every log assertion.
	args.Config.VirtualMachine.Execution.TimeOutForSCExecutionInMilliseconds = 60_000
	args.RoundConfig = coreArgs.RoundConfig
	args.TxExecutionOrderHandler = ordering.NewOrderedCollection()
	if installed {
		// Exercise the ordinary persisted-log option through the same factory.
		args.Config.LogsAndEvents.SaveInStorageEnabled = true
	}
	// Use the shipped gas schedule, including its stock per-transaction limits.
	gasNotifier, err := forking.NewGasScheduleNotifier(forking.ArgsNewGasScheduleNotifier{
		GasScheduleConfig: coreArgs.EpochConfig.GasSchedule,
		ConfigDir:         coreArgs.ConfigPathsHolder.GasScheduleDirectoryName,
		EpochNotifier:     cc.EpochNotifier(), WasmVMChangeLocker: cc.WasmVMChangeLocker(),
	})
	require.NoError(t, err)
	args.GasSchedule = gasNotifier
	pcf, err := processComp.NewProcessComponentsFactory(args)
	require.NoError(t, err)
	var bp process.BlockProcessor
	var manager process.ExecutionManager
	var trigger epochStart.TriggerHandler
	var installedLogs process.TransactionLogProcessorDatabase
	var closeInstalled func()
	if installed {
		components, err := processComp.NewManagedProcessComponents(pcf)
		require.NoError(t, err)
		require.ErrorIs(t, components.CheckSubcomponents(), mxerrors.ErrNilProcessComponents)
		require.Nil(t, components.BlockProcessor())
		require.Nil(t, components.ExecutionManager())
		require.Nil(t, components.ScheduledTxsExecutionHandler())
		require.Nil(t, components.TxLogsProcessor())
		require.NoError(t, components.Create())
		defer func() { require.NoError(t, components.Close()) }()
		bp, manager = components.BlockProcessor(), components.ExecutionManager()
		trigger = components.EpochStartTrigger()
		installedLogs = components.TxLogsProcessor()
		require.NotNil(t, installedLogs)
		scheduledOwner := components.ScheduledTxsExecutionHandler()
		require.NotNil(t, scheduledOwner)
		require.Same(t, bp, components.BlockProcessor())
		require.Same(t, manager, components.ExecutionManager())
		require.Same(t, installedLogs, components.TxLogsProcessor())
		closeInstalled = func() {
			t.Helper()
			require.Same(t, bp, components.BlockProcessor())
			require.Same(t, manager, components.ExecutionManager())
			require.Same(t, trigger, components.EpochStartTrigger())
			require.Same(t, scheduledOwner, components.ScheduledTxsExecutionHandler())
			require.Same(t, installedLogs, components.TxLogsProcessor())
			require.NoError(t, components.Close())
			require.ErrorIs(t, components.CheckSubcomponents(), mxerrors.ErrNilProcessComponents)
			require.Nil(t, components.BlockProcessor())
			require.Nil(t, components.ExecutionManager())
			require.Nil(t, components.EpochStartTrigger())
			require.Nil(t, components.ScheduledTxsExecutionHandler())
			require.Nil(t, components.TxLogsProcessor())
		}
		require.NotNil(t, bp)
		require.NotNil(t, manager)
	} else {
		_, err = pcf.Create()
		require.NoError(t, err)
		bp, _, err = pcf.NewBlockProcessor(
			&testscommon.RequestHandlerStub{}, &processMocks.ForkDetectorStub{},
			&mock.EpochStartTriggerStub{}, &mock.BoostrapStorerStub{},
			&testscommon.ValidatorStatisticsProcessorStub{}, &mock.HeaderValidatorStub{},
			&mock.BlockTrackerStub{}, &mock.PendingMiniBlocksHandlerStub{}, &sync.RWMutex{},
			&testscommon.ScheduledTxsExecutionStub{}, &testscommon.ProcessedMiniBlocksTrackerStub{},
			&testscommon.ReceiptsRepositoryStub{}, &testscommon.BlockProcessingCutoffStub{},
			&testscommon.MissingTrieNodesNotifierStub{}, &testscommon.SentSignatureTrackerStub{},
			&processMocks.ExecutionManagerMock{},
		)
		require.NoError(t, err)
	}
	codec, hasher := cc.InternalMarshalizer(), cc.Hasher()
	canonical, proposal := managed.AccountsAdapter(), managed.AccountsAdapterProposal()
	peer := managed.PeerAccounts()
	sender, receiver := bytes.Repeat([]byte{0x22}, 32), bytes.Repeat([]byte{0x44}, 32)
	require.Equal(t, coord.SelfId(), coord.ComputeId(sender))
	require.Equal(t, coord.SelfId(), coord.ComputeId(receiver))
	a, err := canonical.LoadAccount(sender)
	require.NoError(t, err)
	money := new(big.Int).Exp(big.NewInt(10), big.NewInt(23), nil)
	require.NoError(t, a.(state.UserAccountHandler).AddToBalance(money))
	require.NoError(t, canonical.SaveAccount(a))
	before, err := canonical.Commit()
	require.NoError(t, err)
	before = bytes.Clone(before)
	peerBefore, err := peer.RootHash()
	require.NoError(t, err)
	peerBefore = bytes.Clone(peerBefore)
	require.NoError(t, proposal.RecreateTrie(holders.NewDefaultRootHashesHolder(before)))
	previous := &block.Header{Nonce: 21, Round: 21, Epoch: 1, ShardID: coord.SelfId(), RootHash: before}
	if installed {
		// Ordinary local predecessor fixture, using the native epoch transition
		// hook used by shard commit (process/block/shardblock.go:1310–1312).
		// Upstream trigger_test.go:1340–1371 uses SetProcessed with a local
		// epoch-start header. Do not seed the trigger or storage directly.
		meta := &block.MetaBlock{Epoch: previous.Epoch, Round: previous.Round - 1}
		metaHash, err := core.CalculateHash(codec, hasher, meta)
		require.NoError(t, err)
		previous.EpochStartMetaHash = metaHash
		require.True(t, previous.IsStartOfEpochBlock())
		require.NotNil(t, trigger)
		trigger.SetProcessed(previous, &block.Body{})
		committed, err := trigger.LastCommitedEpochStartHdr()
		require.NoError(t, err)
		require.Equal(t, previous, committed)
		stored, err := trigger.GetEpochStartHdrFromStorage(previous.Epoch)
		require.NoError(t, err)
		want, err := codec.Marshal(previous)
		require.NoError(t, err)
		got, err := codec.Marshal(stored)
		require.NoError(t, err)
		require.Equal(t, want, got)
	}
	prevHash, err := core.CalculateHash(codec, hasher, previous)
	require.NoError(t, err)
	chain := dc.Blockchain()
	// Existing ordinary chain fixture only; no authentication claim.
	predecessor := &block.BaseExecutionResult{HeaderHash: prevHash, HeaderNonce: 21, HeaderRound: 21, HeaderEpoch: 1, RootHash: before}
	chain.SetLastExecutionInfo(previous, predecessor)
	if installed {
		// Retain the ordinary predecessor through the native header pool.
		// The installed execution manager resolves it when removing pending
		// execution results, just as the normal caller does.
		dc.Datapool().Headers().AddHeader(prevHash, previous)
		require.NoError(t, manager.SetLastNotarizedResult(predecessor))
		pending, err := manager.GetPendingExecutionResults()
		require.NoError(t, err)
		require.Empty(t, pending)
	}
	require.NoError(t, chain.SetCurrentBlockHeaderAndRootHash(previous, before))
	chain.SetCurrentBlockHeaderHash(prevHash)
	raw, err := os.ReadFile("../../integrationTests/vm/wasm/testdata/counter/output/counter_old.wasm")
	require.NoError(t, err)
	txs := []*transaction.Transaction{
		{Nonce: 0, Value: big.NewInt(0), SndAddr: sender, RcvAddr: make([]byte, 32), GasPrice: 1_000_000_000, GasLimit: 20_000_000, Data: []byte(hex.EncodeToString(raw) + "@0500@0102"), Version: 1},
		{Nonce: 1, Value: big.NewInt(7), SndAddr: sender, RcvAddr: receiver, GasPrice: 1_000_000_000, GasLimit: 100_000, Version: 1},
	}
	mb := &block.MiniBlock{Type: block.TxBlock, SenderShardID: coord.SelfId(), ReceiverShardID: coord.SelfId()}
	encodedTxs := make([][]byte, len(txs))
	for i, tx := range txs {
		encodedTxs[i], err = codec.Marshal(tx)
		require.NoError(t, err)
		h, err := core.CalculateHash(codec, hasher, tx)
		require.NoError(t, err)
		mb.TxHashes = append(mb.TxHashes, h)
	}
	bodyRaw, err := codec.Marshal(&block.Body{MiniBlocks: []*block.MiniBlock{mb}})
	require.NoError(t, err)
	header := &block.HeaderV3{Nonce: 22, Round: 22, Epoch: 1, ShardID: coord.SelfId(), PrevHash: prevHash, PrevRandSeed: []byte("local-ordinary-seed"), RandSeed: []byte("local-ordinary-next")}
	headerRaw, err := codec.Marshal(header)
	require.NoError(t, err)
	hash, err := core.CalculateHash(codec, hasher, header)
	require.NoError(t, err)
	checkRoot := func(store state.AccountsAdapter, want []byte) {
		t.Helper()
		root, err := store.RootHash()
		require.NoError(t, err)
		require.Equal(t, want, root)
		require.Zero(t, store.JournalLen())
	}
	if creator {
		// Follow the existing ordinary predecessor notification before the
		// creator selects transactions. This informs the native selection
		// owner through its normal caller, rather than seeding its internals.
		require.NoError(t, bp.OnExecutedBlock(previous, before))
		checkRoot(canonical, before)
		checkRoot(proposal, before)
		checkRoot(peer, peerBefore)
		// Supply only the ordinary local transactions already used in the
		// accepted replay fixture. The production creator selects the body;
		// it is not given the expected miniblock or its hashes.
		for i, tx := range txs {
			dc.Datapool().Transactions().AddData(mb.TxHashes[i], tx, len(encodedTxs[i]), process.ShardCacherIdentifier(coord.SelfId(), coord.SelfId()))
		}
		createdHeader, createdBody, err := bp.CreateBlockProposal(header, func() bool { return true })
		require.NoError(t, err)
		var ok bool
		header, ok = createdHeader.(*block.HeaderV3)
		require.True(t, ok)
		selected, ok := createdBody.(*block.Body)
		require.True(t, ok)
		require.EqualValues(t, len(txs), header.GetTxCount())
		require.Len(t, selected.MiniBlocks, 1)
		require.Equal(t, mb.TxHashes, selected.MiniBlocks[0].TxHashes)
		checkRoot(canonical, before)
		checkRoot(proposal, before)
		checkRoot(peer, peerBefore)
		headerRaw, err = codec.Marshal(header)
		require.NoError(t, err)
		bodyRaw, err = codec.Marshal(selected)
		require.NoError(t, err)
		hash, err = core.CalculateHash(codec, hasher, header)
		require.NoError(t, err)
	}
	// Exact refusal before execution; no invented authorization fixture.
	_, err = bp.ProcessBlockProposal(header, hash, nil)
	require.ErrorIs(t, err, process.ErrNilBlockBody)
	checkRoot(canonical, before)
	checkRoot(peer, peerBefore)
	checkRoot(proposal, before)
	cache := dc.Datapool().PostProcessTransactions()
	_, ok := cache.Get(hash)
	require.False(t, ok)

	type logRecord struct {
		hash string
		raw  []byte
	}
	type observation struct {
		result, body, gas []byte
		intra             [][]byte
		intermediate      map[block.Type]map[string][]byte
		logs              []logRecord
		order             [][]byte
		root              []byte
		contract          []byte
	}
	firstPublication := true
	runIndex := 0
	run := func() observation {
		runIndex++
		var h block.HeaderV3
		var b block.Body
		require.NoError(t, codec.Unmarshal(&h, headerRaw))
		require.NoError(t, codec.Unmarshal(&b, bodyRaw))
		for i, raw := range encodedTxs {
			tx := &transaction.Transaction{}
			require.NoError(t, codec.Unmarshal(tx, raw))
			dc.Datapool().Transactions().AddData(mb.TxHashes[i], tx, len(raw), process.ShardCacherIdentifier(coord.SelfId(), coord.SelfId()))
		}
		var res data.BaseExecutionResultHandler
		if installed {
			if firstPublication {
				// Exercise the ordinary proposal caller on the very processor
				// installed with the scheduler. The native transaction pool
				// receives both predecessor and next-candidate notifications.
				if !creator {
					require.NoError(t, bp.OnExecutedBlock(previous, before))
				}
				checkRoot(canonical, before)
				checkRoot(proposal, before)
				checkRoot(peer, peerBefore)
				require.NoError(t, bp.OnProposedBlock(&b, &h, hash))
				checkRoot(canonical, before)
				checkRoot(proposal, before)
				checkRoot(peer, peerBefore)
				require.EqualValues(t, 1, dc.Datapool().Transactions().GetNumTrackedBlocks())
				firstPublication = false
			}
			require.NoError(t, manager.AddPairForExecution(executionCache.HeaderBodyPair{Header: &h, HeaderHash: hash, Body: &b}))
			select {
			case nonce := <-manager.GetSignalProcessCompletionChan():
				require.Equal(t, h.Nonce, nonce)
			// Match the proposal budget: execution is asynchronous and the
			// instrumented Wasm deployment may take most of it under coverage.
			case <-time.After(90 * time.Second):
				t.Fatal("installed execution caller did not publish completion")
			}
			res = chain.GetLastExecutionResult()
			pending, err := manager.GetPendingExecutionResults()
			require.NoError(t, err)
			require.Len(t, pending, 1)
			require.Equal(t, res, pending[0])
			require.Equal(t, hash, chain.GetLastExecutionResult().GetHeaderHash())
			nonce, executedHash, executedRoot := chain.GetLastExecutedBlockInfo()
			require.Equal(t, h.Nonce, nonce)
			require.Equal(t, hash, executedHash)
			require.Equal(t, res.GetRootHash(), executedRoot)
			require.Equal(t, &h, chain.GetLastExecutedBlockHeader())
		} else {
			res, err = bp.ProcessBlockProposal(&h, hash, &b)
			require.NoError(t, err)
		}
		execution, ok := res.(*block.ExecutionResult)
		require.True(t, ok)
		require.Equal(t, hash, execution.GetHeaderHash())
		require.EqualValues(t, 2, execution.ExecutedTxCount)
		require.Positive(t, execution.GetGasUsed())
		require.Positive(t, execution.AccumulatedFees.Sign())
		require.NotEmpty(t, execution.ReceiptsHash)
		require.NotEqual(t, before, execution.GetRootHash())
		if installed {
			require.Zero(t, canonical.JournalLen(), "completion follows commit by the installed owner")
		} else {
			require.Positive(t, canonical.JournalLen())
		}
		resultRaw, err := codec.Marshal(execution)
		require.NoError(t, err)
		publishedBody, err := common.GetCachedBody(dc.Datapool().ExecutedMiniBlocks(), codec, res)
		require.NoError(t, err)
		published, err := codec.Marshal(publishedBody)
		require.NoError(t, err)
		order, err := common.GetCachedOrderedTxHashes(cache, hash)
		require.NoError(t, err)
		require.Equal(t, mb.TxHashes, order)
		require.Len(t, publishedBody.MiniBlocks, 1)
		require.Equal(t, mb.TxHashes, publishedBody.MiniBlocks[0].TxHashes)
		intra, err := common.GetCachedMbs(dc.Datapool().ExecutedMiniBlocks(), codec, hash)
		require.NoError(t, err)
		all, err := common.GetCachedIntermediateTxs(cache, hash)
		require.NoError(t, err)
		logs, err := common.GetCachedLogs(cache, hash)
		require.NoError(t, err)
		require.NotEmpty(t, logs)
		unexecutable, err := common.GetCachedUnexecutableTxHashes(cache, hash)
		require.NoError(t, err)
		require.Empty(t, unexecutable)
		gas, err := common.GetCacheHeaderGasData(cache, hash)
		require.NoError(t, err)
		require.Equal(t, execution.GetGasUsed(), gas.GasProvided-gas.GasRefunded-gas.GasPenalized)
		gasRaw, err := codec.Marshal(gas)
		require.NoError(t, err)
		got := observation{gas: gasRaw, result: resultRaw, body: published, intermediate: map[block.Type]map[string][]byte{}, order: order, root: bytes.Clone(execution.GetRootHash())}
		receiptHashes := make([][]byte, 0, len(intra))
		for _, m := range intra {
			raw, err := codec.Marshal(m)
			require.NoError(t, err)
			got.intra = append(got.intra, raw)
			receiptHashes = append(receiptHashes, hasher.Compute(string(raw)))
		}
		require.NotEmpty(t, got.intra)
		receiptHash, err := core.CalculateHash(codec, hasher, &batch.Batch{Data: receiptHashes})
		require.NoError(t, err)
		require.Equal(t, execution.ReceiptsHash, receiptHash)
		for kind, items := range all {
			got.intermediate[kind] = map[string][]byte{}
			for key, tx := range items {
				raw, err := codec.Marshal(tx)
				require.NoError(t, err)
				got.intermediate[kind][key] = raw
			}
		}
		require.NotEmpty(t, got.intermediate[block.ReceiptBlock])
		for _, log := range logs {
			raw, err := codec.Marshal(log.GetLogHandler())
			require.NoError(t, err)
			got.logs = append(got.logs, logRecord{log.GetTxHash(), raw})
			if log.GetTxHash() == string(mb.TxHashes[0]) {
				for _, event := range log.GetLogHandler().GetLogEvents() {
					if string(event.GetIdentifier()) == core.SCDeployIdentifier {
						require.Empty(t, got.contract)
						got.contract = bytes.Clone(event.GetAddress())
					}
				}
			}
		}
		if len(got.contract) != 32 {
			t.Logf("missing deployment log: installed=%t creator=%t run=%d expectedTx=%x logs=%d", installed, creator, runIndex, mb.TxHashes[0], len(logs))
			for _, item := range logs {
				ids := make([]string, 0, len(item.GetLogHandler().GetLogEvents()))
				for _, event := range item.GetLogHandler().GetLogEvents() {
					ids = append(ids, string(event.GetIdentifier()))
					t.Logf("event identifier=%q data=%q topics=%q", event.GetIdentifier(), event.GetData(), event.GetTopics())
				}
				t.Logf("log tx=%x identifiers=%q", []byte(item.GetTxHash()), ids)
			}
		}
		require.Len(t, got.contract, 32)
		if !installed {
			require.NoError(t, bp.CommitBlockProposalState(&h, hash))
		}
		checkRoot(canonical, got.root)
		checkRoot(peer, peerBefore)
		checkRoot(proposal, before)
		acct, err := canonical.GetExistingAccount(sender)
		require.NoError(t, err)
		require.EqualValues(t, 2, acct.GetNonce())
		recipient, err := canonical.GetExistingAccount(receiver)
		require.NoError(t, err)
		require.Equal(t, big.NewInt(7), recipient.(state.UserAccountHandler).GetBalance())
		contract, err := canonical.GetExistingAccount(got.contract)
		require.NoError(t, err)
		user := contract.(state.UserAccountHandler)
		require.Equal(t, sender, user.GetOwnerAddress())
		require.Equal(t, raw, canonical.GetCode(user.GetCodeHash()))
		key := make([]byte, 32)
		copy(key, "mycounter")
		counter, _, err := user.RetrieveValue(key)
		require.NoError(t, err)
		require.EqualValues(t, 1, new(big.Int).SetBytes(counter).Uint64())
		return got
	}
	first := run()
	if installed {
		checkRoot(canonical, first.root)
		checkRoot(proposal, before)
		checkRoot(peer, peerBefore)
		notarized, err := manager.GetLastNotarizedExecutionResult()
		require.NoError(t, err)
		require.Equal(t, predecessor, notarized)
		// Use the native caller's removal API, not a replacement execution
		// manager or manually reset chain execution marker.
		require.NoError(t, manager.RemoveAtNonceAndHigher(header.Nonce))
		pending, err := manager.GetPendingExecutionResults()
		require.NoError(t, err)
		require.Empty(t, pending)
		require.Equal(t, predecessor, chain.GetLastExecutionResult())
		nonce, executedHash, executedRoot := chain.GetLastExecutedBlockInfo()
		require.Equal(t, previous.Nonce, nonce)
		require.Equal(t, prevHash, executedHash)
		require.Equal(t, before, executedRoot)
		require.Equal(t, previous, chain.GetLastExecutedBlockHeader())
		notarized, err = manager.GetLastNotarizedExecutionResult()
		require.NoError(t, err)
		require.Equal(t, predecessor, notarized)
		checkRoot(canonical, first.root)
		checkRoot(proposal, before)
		checkRoot(peer, peerBefore)
	}
	require.NoError(t, canonical.RecreateTrie(holders.NewDefaultRootHashesHolder(before)))
	checkRoot(canonical, before)
	// Remove only the first execution's cached publication so replay must
	// actually repopulate it; retain the original serialized inputs.
	cache.Remove(hash)
	cache.Remove(common.PrepareLogEventsKey(hash))
	cache.Remove(common.PrepareOrderedTxHashesKey(hash))
	cache.Remove(common.PrepareHeaderGasDataKey(hash))
	cache.Remove(common.PrepareUnexecutableTxHashesKey(hash))
	dc.Datapool().ExecutedMiniBlocks().Remove(hash)
	var firstResult block.ExecutionResult
	require.NoError(t, codec.Unmarshal(&firstResult, first.result))
	for _, header := range firstResult.GetMiniBlockHeadersHandlers() {
		dc.Datapool().ExecutedMiniBlocks().Remove(header.GetHash())
	}
	_, err = common.GetCachedBody(dc.Datapool().ExecutedMiniBlocks(), codec, &firstResult)
	require.ErrorIs(t, err, common.ErrMissingMiniBlock)
	checkRoot(canonical, before)
	checkRoot(proposal, before)
	checkRoot(peer, peerBefore)
	_, err = common.GetCachedMbs(dc.Datapool().ExecutedMiniBlocks(), codec, hash)
	require.ErrorIs(t, err, common.ErrMissingMiniBlock)
	checkRoot(canonical, before)
	checkRoot(proposal, before)
	checkRoot(peer, peerBefore)
	_, err = common.GetCachedIntermediateTxs(cache, hash)
	require.ErrorIs(t, err, common.ErrMissingCachedTransactions)
	checkRoot(canonical, before)
	checkRoot(proposal, before)
	checkRoot(peer, peerBefore)
	_, err = common.GetCachedLogs(cache, hash)
	require.ErrorIs(t, err, common.ErrMissingCachedLogs)
	checkRoot(canonical, before)
	checkRoot(proposal, before)
	checkRoot(peer, peerBefore)
	_, err = common.GetCachedOrderedTxHashes(cache, hash)
	require.ErrorIs(t, err, common.ErrMissingOrderedTxHashes)
	checkRoot(canonical, before)
	checkRoot(proposal, before)
	checkRoot(peer, peerBefore)
	_, err = common.GetCacheHeaderGasData(cache, hash)
	require.ErrorIs(t, err, common.ErrMissingHeaderGasData)
	checkRoot(canonical, before)
	checkRoot(proposal, before)
	checkRoot(peer, peerBefore)
	_, err = common.GetCachedUnexecutableTxHashes(cache, hash)
	require.ErrorIs(t, err, common.ErrMissingUnexecutableTxHash)
	checkRoot(canonical, before)
	checkRoot(proposal, before)
	checkRoot(peer, peerBefore)
	require.Equal(t, first, run())
	if installed {
		// An absent ordinary transaction record is reported by the installed
		// block processor's real restore caller, through its coordinator and
		// transaction preprocessor. The previously published execution remains
		// readable; no protected record or canonical context is modified.
		missing := hasher.Compute("ordinary local absent transaction record")
		_, storageErr := dc.StorageService().GetAll(dataRetriever.TransactionUnit, [][]byte{missing})
		require.Error(t, storageErr)
		beforeResult, err := codec.Marshal(chain.GetLastExecutionResult())
		require.NoError(t, err)
		require.Equal(t, first.result, beforeResult)
		pendingBefore, err := manager.GetPendingExecutionResults()
		require.NoError(t, err)
		require.Len(t, pendingBefore, 1)
		body := &block.Body{MiniBlocks: []*block.MiniBlock{{Type: block.TxBlock, SenderShardID: coord.SelfId(), ReceiverShardID: coord.SelfId(), TxHashes: [][]byte{missing}}}}
		require.EqualError(t, bp.RestoreBlockBodyIntoPools(body), storageErr.Error())
		checkRoot(canonical, first.root)
		checkRoot(proposal, before)
		checkRoot(peer, peerBefore)
		afterResult, err := codec.Marshal(chain.GetLastExecutionResult())
		require.NoError(t, err)
		require.Equal(t, beforeResult, afterResult)
		pendingAfter, err := manager.GetPendingExecutionResults()
		require.NoError(t, err)
		require.Equal(t, pendingBefore, pendingAfter)
		gas, err := common.GetCacheHeaderGasData(cache, hash)
		require.NoError(t, err)
		gasRaw, err := codec.Marshal(gas)
		require.NoError(t, err)
		require.Equal(t, first.gas, gasRaw)
	}
	// Read the committed native result through the separate proposal store.
	// Native execution notification plus readback through the separate actual
	// proposal adapter. Full consensus tracking of subsequent headers needs
	// authentic chain context; this local ordinary fixture does not claim it.
	require.NoError(t, bp.OnExecutedBlock(header, first.root))
	if installed {
		require.Zero(t, dc.Datapool().Transactions().GetNumTrackedBlocks())
	}
	checkRoot(canonical, first.root)
	checkRoot(proposal, before)
	checkRoot(peer, peerBefore)
	require.NoError(t, proposal.RecreateTrie(holders.NewDefaultRootHashesHolder(first.root)))
	checkRoot(proposal, first.root)
	acct, err := proposal.GetExistingAccount(sender)
	require.NoError(t, err)
	require.EqualValues(t, 2, acct.GetNonce())
	recipient, err := proposal.GetExistingAccount(receiver)
	require.NoError(t, err)
	require.Equal(t, big.NewInt(7), recipient.(state.UserAccountHandler).GetBalance())
	contract, err := proposal.GetExistingAccount(first.contract)
	require.NoError(t, err)
	user := contract.(state.UserAccountHandler)
	require.Equal(t, raw, proposal.GetCode(user.GetCodeHash()))
	require.Equal(t, sender, user.GetOwnerAddress())
	key := make([]byte, 32)
	copy(key, "mycounter")
	counter, _, err := user.RetrieveValue(key)
	require.NoError(t, err)
	require.EqualValues(t, 1, new(big.Int).SetBytes(counter).Uint64())
	checkRoot(canonical, first.root)
	checkRoot(peer, peerBefore)
	if installed {
		// These are the actual logs returned by the scheduler's completed
		// replay, not separately supplied VM log fixtures. The last log for
		// each hash is the native transaction-log store's ordinary value.
		want := make(map[string][]byte)
		for _, entry := range first.logs {
			want[entry.hash] = entry.raw
		}
		require.NotEmpty(t, want)
		logStore, err := dc.StorageService().GetStorer(dataRetriever.TxLogsUnit)
		require.NoError(t, err)
		logger, ok := installedLogs.(process.TransactionLogProcessor)
		require.True(t, ok)
		logger.Clean()
		logStore.ClearCache()
		require.Empty(t, logger.GetAllCurrentLogs())
		for key, expected := range want {
			retained, err := logStore.Get([]byte(key))
			require.NoError(t, err)
			require.Equal(t, expected, retained)
			observed, err := logger.GetLog([]byte(key))
			require.NoError(t, err)
			encoded, err := codec.Marshal(observed)
			require.NoError(t, err)
			require.Equal(t, expected, encoded)
		}
		// Ordinary absent log is not a default observation.
		missing := hasher.Compute("ordinary local missing transaction log")
		require.NotContains(t, want, string(missing))
		observed, err := logger.GetLog(missing)
		require.ErrorIs(t, err, process.ErrLogNotFound)
		require.Nil(t, observed)
		require.Empty(t, logger.GetAllCurrentLogs())
		checkRoot(canonical, first.root)
		checkRoot(proposal, first.root)
		checkRoot(peer, peerBefore)
		require.Zero(t, dc.Datapool().Transactions().GetNumTrackedBlocks())
		closeInstalled()
		require.Zero(t, dc.Datapool().Transactions().GetNumTrackedBlocks())
		checkRoot(canonical, first.root)
		checkRoot(proposal, first.root)
		checkRoot(peer, peerBefore)
	}
}

func TestQualSP221LocalCommitReadback(t *testing.T) {
	qualSP221NativeBlockReconstruction(t, false)
}

func TestQualSP221InstalledOwnerReadback(t *testing.T) {
	qualSP221NativeBlockReconstruction(t, true)
}

func qualSP221NativeBlockReconstruction(t *testing.T, installedSelection bool) {
	t.Helper()
	coord := mock.NewMultiShardsCoordinatorMock(2)
	coreArgs := componentsMock.GetCoreArgs()
	// Keep genesis on the legacy format and configure a coherent local V3
	// activation tuple, as required by the native core factory.
	coreArgs.EpochConfig.EnableEpochs.SupernovaEnableEpoch = 1
	coreArgs.Config.Versions.VersionsByEpochs = []config.VersionByEpochs{{StartEpoch: 0, StartRound: 0, Version: "*"}, {StartEpoch: 1, StartRound: 20, Version: "3"}}
	coreArgs.RoundConfig.RoundActivations["SupernovaEnableRound"] = config.ActivationRoundByName{Round: "20"}
	gs := &coreArgs.Config.GeneralSettings
	cp := gs.ChainParametersByEpoch[0]
	cp.EnableEpoch = 1
	gs.ChainParametersByEpoch = append(gs.ChainParametersByEpoch, cp)
	ecg := gs.EpochChangeGracePeriodByEpoch[0]
	ecg.EnableEpoch = 1
	gs.EpochChangeGracePeriodByEpoch = append(gs.EpochChangeGracePeriodByEpoch, ecg)
	pe := gs.ProcessConfigsByEpoch[0]
	pe.EnableEpoch = 1
	gs.ProcessConfigsByEpoch = append(gs.ProcessConfigsByEpoch, pe)
	es := gs.EpochStartConfigsByEpoch[0]
	es.EnableEpoch = 1
	gs.EpochStartConfigsByEpoch = append(gs.EpochStartConfigsByEpoch, es)
	ce := gs.ConsensusConfigsByEpoch[0]
	ce.EnableEpoch = 1
	gs.ConsensusConfigsByEpoch = append(gs.ConsensusConfigsByEpoch, ce)
	pr := gs.ProcessConfigsByRound[0]
	pr.EnableRound = 20
	// This fixture executes a Wasm creation and a transfer under coverage.
	// Keep the proposal's time budget separate from execution correctness.
	pr.MaxBlockProcessingTimeMs = 30_000
	gs.ProcessConfigsByRound = append(gs.ProcessConfigsByRound, pr)
	er := gs.EpochStartConfigsByRound[0]
	er.EnableRound = 20
	gs.EpochStartConfigsByRound = append(gs.EpochStartConfigsByRound, er)
	cr := gs.ConsensusConfigsByRound[0]
	cr.EnableRound = 20
	gs.ConsensusConfigsByRound = append(gs.ConsensusConfigsByRound, cr)
	af := coreArgs.Config.Antiflood.ConfigsByRound[0]
	af.Round = 20
	coreArgs.Config.Antiflood.ConfigsByRound = []config.AntifloodConfigByRound{coreArgs.Config.Antiflood.ConfigsByRound[0], af}
	gl := coreArgs.EconomicsConfig.FeeSettings.GasLimitSettings[0]
	gl.EnableEpoch = 1
	coreArgs.EconomicsConfig.FeeSettings.GasLimitSettings = append(coreArgs.EconomicsConfig.FeeSettings.GasLimitSettings, gl)
	sr := coreArgs.RatingsConfig.ShardChain.RatingStepsByEpoch[0]
	sr.EnableEpoch = 1
	coreArgs.RatingsConfig.ShardChain.RatingStepsByEpoch = append(coreArgs.RatingsConfig.ShardChain.RatingStepsByEpoch, sr)
	mr := coreArgs.RatingsConfig.MetaChain.RatingStepsByEpoch[0]
	mr.EnableEpoch = 1
	coreArgs.RatingsConfig.MetaChain.RatingStepsByEpoch = append(coreArgs.RatingsConfig.MetaChain.RatingStepsByEpoch, mr)
	cf, err := coreComp.NewCoreComponentsFactory(coreArgs)
	require.NoError(t, err)
	cc, err := coreComp.NewManagedCoreComponents(cf)
	require.NoError(t, err)
	require.NoError(t, cc.Create())
	require.Equal(t, 30*time.Second, cc.ProcessConfigsHandler().GetMaxBlockProcessingTime(22))
	defer cc.Close()
	status := componentsMock.GetStatusCoreComponents()
	stateArgs := componentsMock.GetStateFactoryArgs(cc, status)
	storage := dataRetriever.NewChainStorer()
	storage.AddStorer(dataRetriever.UserAccountsUnit, testscommon.CreateMemUnit())
	storage.AddStorer(dataRetriever.PeerAccountsUnit, testscommon.CreateMemUnit())
	stateArgs.StorageService = storage
	sf, err := stateComp.NewStateComponentsFactory(stateArgs)
	require.NoError(t, err)
	managed, err := stateComp.NewManagedStateComponents(sf)
	require.NoError(t, err)
	require.NoError(t, managed.Create())
	defer managed.Close()
	dc := componentsMock.GetDataComponents(cc, coord)
	crypto := componentsMock.GetCryptoComponents(cc)
	network := componentsMock.GetNetworkComponents(crypto)
	args := componentsMock.GetProcessArgs(coord, cc, dc, crypto, managed, network)
	args.EpochConfig = coreArgs.EpochConfig
	args.Config.Versions.VersionsByEpochs = coreArgs.Config.Versions.VersionsByEpochs
	args.Config.Antiflood = coreArgs.Config.Antiflood
	// Same independent process-factory VM deadline as the reconstruction
	// fixture above: instrumented Wasm must not hit the inherited zero/1 s limit.
	args.Config.VirtualMachine.Execution.TimeOutForSCExecutionInMilliseconds = 60_000
	args.RoundConfig = coreArgs.RoundConfig
	args.TxExecutionOrderHandler = ordering.NewOrderedCollection()
	// Use the shipped gas schedule, including its stock per-transaction limits.
	gasNotifier, err := forking.NewGasScheduleNotifier(forking.ArgsNewGasScheduleNotifier{
		GasScheduleConfig: coreArgs.EpochConfig.GasSchedule,
		ConfigDir:         coreArgs.ConfigPathsHolder.GasScheduleDirectoryName,
		EpochNotifier:     cc.EpochNotifier(), WasmVMChangeLocker: cc.WasmVMChangeLocker(),
	})
	require.NoError(t, err)
	args.GasSchedule = gasNotifier
	pcf, err := processComp.NewProcessComponentsFactory(args)
	require.NoError(t, err)
	_, err = pcf.Create()
	require.NoError(t, err)
	bp, _, err := pcf.NewBlockProcessor(
		&testscommon.RequestHandlerStub{}, &processMocks.ForkDetectorStub{},
		&mock.EpochStartTriggerStub{}, &mock.BoostrapStorerStub{},
		&testscommon.ValidatorStatisticsProcessorStub{}, &mock.HeaderValidatorStub{},
		&mock.BlockTrackerStub{}, &mock.PendingMiniBlocksHandlerStub{}, &sync.RWMutex{},
		&testscommon.ScheduledTxsExecutionStub{}, &testscommon.ProcessedMiniBlocksTrackerStub{},
		&testscommon.ReceiptsRepositoryStub{}, &testscommon.BlockProcessingCutoffStub{},
		&testscommon.MissingTrieNodesNotifierStub{}, &testscommon.SentSignatureTrackerStub{},
		&processMocks.ExecutionManagerMock{},
	)
	require.NoError(t, err)
	codec, hasher := cc.InternalMarshalizer(), cc.Hasher()
	canonical, proposal := managed.AccountsAdapter(), managed.AccountsAdapterProposal()
	peer := managed.PeerAccounts()
	require.NotSame(t, canonical, proposal)
	require.NotSame(t, canonical, peer)
	require.NotSame(t, proposal, peer)
	initialProposalRoot, err := proposal.RootHash()
	require.NoError(t, err)
	initialProposalRoot = bytes.Clone(initialProposalRoot)
	sender, receiver := bytes.Repeat([]byte{0x22}, 32), bytes.Repeat([]byte{0x44}, 32)
	require.Equal(t, coord.SelfId(), coord.ComputeId(sender))
	require.Equal(t, coord.SelfId(), coord.ComputeId(receiver))
	a, err := canonical.LoadAccount(sender)
	require.NoError(t, err)
	money := new(big.Int).Exp(big.NewInt(10), big.NewInt(23), nil)
	require.NoError(t, a.(state.UserAccountHandler).AddToBalance(money))
	require.NoError(t, canonical.SaveAccount(a))
	before, err := canonical.Commit()
	require.NoError(t, err)
	before = bytes.Clone(before)
	peerBefore, err := peer.RootHash()
	require.NoError(t, err)
	peerBefore = bytes.Clone(peerBefore)
	require.NoError(t, proposal.RecreateTrie(holders.NewDefaultRootHashesHolder(before)))
	previous := &block.Header{Nonce: 21, Round: 21, Epoch: 1, ShardID: coord.SelfId(), RootHash: before}
	prevHash, err := core.CalculateHash(codec, hasher, previous)
	require.NoError(t, err)
	chain := dc.Blockchain()
	// Existing ordinary chain fixture only; no authentication claim.
	chain.SetLastExecutionInfo(previous, &block.BaseExecutionResult{HeaderHash: prevHash, HeaderNonce: 21, HeaderRound: 21, HeaderEpoch: 1, RootHash: before})
	require.NoError(t, chain.SetCurrentBlockHeaderAndRootHash(previous, before))
	chain.SetCurrentBlockHeaderHash(prevHash)
	raw, err := os.ReadFile("../../integrationTests/vm/wasm/testdata/counter/output/counter_old.wasm")
	require.NoError(t, err)
	txs := []*transaction.Transaction{
		{Nonce: 0, Value: big.NewInt(0), SndAddr: sender, RcvAddr: make([]byte, 32), GasPrice: 1_000_000_000, GasLimit: 20_000_000, Data: []byte(hex.EncodeToString(raw) + "@0500@0102"), Version: 1},
		{Nonce: 1, Value: big.NewInt(7), SndAddr: sender, RcvAddr: receiver, GasPrice: 1_000_000_000, GasLimit: 100_000, Version: 1},
	}
	mb := &block.MiniBlock{Type: block.TxBlock, SenderShardID: coord.SelfId(), ReceiverShardID: coord.SelfId()}
	encodedTxs := make([][]byte, len(txs))
	for i, tx := range txs {
		encodedTxs[i], err = codec.Marshal(tx)
		require.NoError(t, err)
		h, err := core.CalculateHash(codec, hasher, tx)
		require.NoError(t, err)
		mb.TxHashes = append(mb.TxHashes, h)
	}
	bodyRaw, err := codec.Marshal(&block.Body{MiniBlocks: []*block.MiniBlock{mb}})
	require.NoError(t, err)
	header := &block.HeaderV3{Nonce: 22, Round: 22, Epoch: 1, ShardID: coord.SelfId(), PrevHash: prevHash, PrevRandSeed: []byte("local-ordinary-seed"), RandSeed: []byte("local-ordinary-next")}
	headerRaw, err := codec.Marshal(header)
	require.NoError(t, err)
	hash, err := core.CalculateHash(codec, hasher, header)
	require.NoError(t, err)
	checkRoot := func(store state.AccountsAdapter, want []byte) {
		t.Helper()
		root, err := store.RootHash()
		require.NoError(t, err)
		require.Equal(t, want, root)
		require.Zero(t, store.JournalLen())
	}
	// Exact refusal before execution; no invented authorization fixture.
	_, err = bp.ProcessBlockProposal(header, hash, nil)
	require.ErrorIs(t, err, process.ErrNilBlockBody)
	checkRoot(canonical, before)
	checkRoot(peer, peerBefore)
	checkRoot(proposal, before)
	cache := dc.Datapool().PostProcessTransactions()
	_, ok := cache.Get(hash)
	require.False(t, ok)

	type logRecord struct {
		hash string
		raw  []byte
	}
	type observation struct {
		result, body, gas []byte
		intra             [][]byte
		intermediate      map[block.Type]map[string][]byte
		logs              []logRecord
		order             [][]byte
		root              []byte
		contract          []byte
	}
	run := func() observation {
		var h block.HeaderV3
		var b block.Body
		require.NoError(t, codec.Unmarshal(&h, headerRaw))
		require.NoError(t, codec.Unmarshal(&b, bodyRaw))
		for i, raw := range encodedTxs {
			tx := &transaction.Transaction{}
			require.NoError(t, codec.Unmarshal(tx, raw))
			dc.Datapool().Transactions().AddData(mb.TxHashes[i], tx, len(raw), process.ShardCacherIdentifier(coord.SelfId(), coord.SelfId()))
		}
		res, err := bp.ProcessBlockProposal(&h, hash, &b)
		require.NoError(t, err)
		execution, ok := res.(*block.ExecutionResult)
		require.True(t, ok)
		require.Equal(t, hash, execution.GetHeaderHash())
		require.EqualValues(t, 2, execution.ExecutedTxCount)
		require.Positive(t, execution.GetGasUsed())
		require.Positive(t, execution.AccumulatedFees.Sign())
		require.NotEmpty(t, execution.ReceiptsHash)
		require.NotEqual(t, before, execution.GetRootHash())
		require.Positive(t, canonical.JournalLen())
		stagedRoot, err := canonical.RootHash()
		require.NoError(t, err)
		require.Equal(t, execution.GetRootHash(), stagedRoot)
		checkRoot(proposal, before)
		checkRoot(peer, peerBefore)
		resultRaw, err := codec.Marshal(execution)
		require.NoError(t, err)
		publishedBody, err := common.GetCachedBody(dc.Datapool().ExecutedMiniBlocks(), codec, res)
		require.NoError(t, err)
		published, err := codec.Marshal(publishedBody)
		require.NoError(t, err)
		order, err := common.GetCachedOrderedTxHashes(cache, hash)
		require.NoError(t, err)
		require.Equal(t, mb.TxHashes, order)
		require.Len(t, publishedBody.MiniBlocks, 1)
		require.Equal(t, mb.TxHashes, publishedBody.MiniBlocks[0].TxHashes)
		intra, err := common.GetCachedMbs(dc.Datapool().ExecutedMiniBlocks(), codec, hash)
		require.NoError(t, err)
		all, err := common.GetCachedIntermediateTxs(cache, hash)
		require.NoError(t, err)
		logs, err := common.GetCachedLogs(cache, hash)
		require.NoError(t, err)
		require.NotEmpty(t, logs)
		unexecutable, err := common.GetCachedUnexecutableTxHashes(cache, hash)
		require.NoError(t, err)
		require.Empty(t, unexecutable)
		gas, err := common.GetCacheHeaderGasData(cache, hash)
		require.NoError(t, err)
		require.Equal(t, execution.GetGasUsed(), gas.GasProvided-gas.GasRefunded-gas.GasPenalized)
		gasRaw, err := codec.Marshal(gas)
		require.NoError(t, err)
		got := observation{gas: gasRaw, result: resultRaw, body: published, intermediate: map[block.Type]map[string][]byte{}, order: order, root: bytes.Clone(execution.GetRootHash())}
		receiptHashes := make([][]byte, 0, len(intra))
		for _, m := range intra {
			raw, err := codec.Marshal(m)
			require.NoError(t, err)
			got.intra = append(got.intra, raw)
			receiptHashes = append(receiptHashes, hasher.Compute(string(raw)))
		}
		require.NotEmpty(t, got.intra)
		receiptHash, err := core.CalculateHash(codec, hasher, &batch.Batch{Data: receiptHashes})
		require.NoError(t, err)
		require.Equal(t, execution.ReceiptsHash, receiptHash)
		for kind, items := range all {
			got.intermediate[kind] = map[string][]byte{}
			for key, tx := range items {
				raw, err := codec.Marshal(tx)
				require.NoError(t, err)
				got.intermediate[kind][key] = raw
			}
		}
		require.NotEmpty(t, got.intermediate[block.ReceiptBlock])
		for _, log := range logs {
			raw, err := codec.Marshal(log.GetLogHandler())
			require.NoError(t, err)
			got.logs = append(got.logs, logRecord{log.GetTxHash(), raw})
			if log.GetTxHash() == string(mb.TxHashes[0]) {
				for _, event := range log.GetLogHandler().GetLogEvents() {
					if string(event.GetIdentifier()) == core.SCDeployIdentifier {
						require.Empty(t, got.contract)
						got.contract = bytes.Clone(event.GetAddress())
					}
				}
			}
		}
		require.Len(t, got.contract, 32)
		require.NoError(t, bp.CommitBlockProposalState(&h, hash))
		checkRoot(canonical, got.root)
		checkRoot(peer, peerBefore)
		checkRoot(proposal, before)
		acct, err := canonical.GetExistingAccount(sender)
		require.NoError(t, err)
		require.EqualValues(t, 2, acct.GetNonce())
		recipient, err := canonical.GetExistingAccount(receiver)
		require.NoError(t, err)
		require.Equal(t, big.NewInt(7), recipient.(state.UserAccountHandler).GetBalance())
		contract, err := canonical.GetExistingAccount(got.contract)
		require.NoError(t, err)
		user := contract.(state.UserAccountHandler)
		require.Equal(t, sender, user.GetOwnerAddress())
		require.Equal(t, raw, canonical.GetCode(user.GetCodeHash()))
		key := make([]byte, 32)
		copy(key, "mycounter")
		counter, _, err := user.RetrieveValue(key)
		require.NoError(t, err)
		require.EqualValues(t, 1, new(big.Int).SetBytes(counter).Uint64())
		return got
	}
	if installedSelection {
		// The ordinary previous header and its committed root are already
		// installed in the native chain fixture. The proposal store starts
		// at its original empty root, not the selected execution root.
		require.NotEqual(t, before, initialProposalRoot)
		require.NoError(t, proposal.RecreateTrie(holders.NewDefaultRootHashesHolder(initialProposalRoot)))
		checkRoot(proposal, initialProposalRoot)
		require.NoError(t, bp.OnExecutedBlock(previous, before))
		require.Zero(t, dc.Datapool().Transactions().GetNumTrackedBlocks())
		var h block.HeaderV3
		var b block.Body
		require.NoError(t, codec.Unmarshal(&h, headerRaw))
		require.NoError(t, codec.Unmarshal(&b, bodyRaw))
		for i, raw := range encodedTxs {
			tx := &transaction.Transaction{}
			require.NoError(t, codec.Unmarshal(tx, raw))
			dc.Datapool().Transactions().AddData(mb.TxHashes[i], tx, len(raw), process.ShardCacherIdentifier(coord.SelfId(), coord.SelfId()))
		}
		require.NoError(t, bp.OnProposedBlock(&b, &h, hash))
		require.EqualValues(t, 1, dc.Datapool().Transactions().GetNumTrackedBlocks())
		checkRoot(proposal, before)
		checkRoot(canonical, before)
		checkRoot(peer, peerBefore)
	}
	first := run()
	require.NoError(t, canonical.RecreateTrie(holders.NewDefaultRootHashesHolder(before)))
	checkRoot(canonical, before)
	// Remove only the first execution's cached publication so replay must
	// actually repopulate it; retain the original serialized inputs.
	cache.Remove(hash)
	cache.Remove(common.PrepareLogEventsKey(hash))
	cache.Remove(common.PrepareOrderedTxHashesKey(hash))
	cache.Remove(common.PrepareHeaderGasDataKey(hash))
	cache.Remove(common.PrepareUnexecutableTxHashesKey(hash))
	dc.Datapool().ExecutedMiniBlocks().Remove(hash)
	var firstResult block.ExecutionResult
	require.NoError(t, codec.Unmarshal(&firstResult, first.result))
	for _, header := range firstResult.GetMiniBlockHeadersHandlers() {
		dc.Datapool().ExecutedMiniBlocks().Remove(header.GetHash())
	}
	_, err = common.GetCachedBody(dc.Datapool().ExecutedMiniBlocks(), codec, &firstResult)
	require.ErrorIs(t, err, common.ErrMissingMiniBlock)
	checkRoot(canonical, before)
	checkRoot(proposal, before)
	_, err = common.GetCachedMbs(dc.Datapool().ExecutedMiniBlocks(), codec, hash)
	require.ErrorIs(t, err, common.ErrMissingMiniBlock)
	checkRoot(canonical, before)
	checkRoot(proposal, before)
	_, err = common.GetCachedIntermediateTxs(cache, hash)
	require.ErrorIs(t, err, common.ErrMissingCachedTransactions)
	checkRoot(canonical, before)
	checkRoot(proposal, before)
	_, err = common.GetCachedLogs(cache, hash)
	require.ErrorIs(t, err, common.ErrMissingCachedLogs)
	checkRoot(canonical, before)
	checkRoot(proposal, before)
	_, err = common.GetCachedOrderedTxHashes(cache, hash)
	require.ErrorIs(t, err, common.ErrMissingOrderedTxHashes)
	checkRoot(canonical, before)
	checkRoot(proposal, before)
	_, err = common.GetCacheHeaderGasData(cache, hash)
	require.ErrorIs(t, err, common.ErrMissingHeaderGasData)
	checkRoot(canonical, before)
	checkRoot(proposal, before)
	_, err = common.GetCachedUnexecutableTxHashes(cache, hash)
	require.ErrorIs(t, err, common.ErrMissingUnexecutableTxHash)
	checkRoot(canonical, before)
	checkRoot(proposal, before)
	checkRoot(peer, peerBefore)
	require.Equal(t, first, run())
	// Read the committed native result through the separate proposal store.
	// Native execution notification plus readback through the separate actual
	// proposal adapter. Full consensus tracking of subsequent headers needs
	// authentic chain context; this local ordinary fixture does not claim it.
	if installedSelection {
		require.EqualValues(t, 1, dc.Datapool().Transactions().GetNumTrackedBlocks())
	}
	require.NoError(t, bp.OnExecutedBlock(header, first.root))
	if installedSelection {
		require.Zero(t, dc.Datapool().Transactions().GetNumTrackedBlocks())
	}
	require.NoError(t, proposal.RecreateTrie(holders.NewDefaultRootHashesHolder(first.root)))
	checkRoot(proposal, first.root)
	acct, err := proposal.GetExistingAccount(sender)
	require.NoError(t, err)
	require.EqualValues(t, 2, acct.GetNonce())
	recipient, err := proposal.GetExistingAccount(receiver)
	require.NoError(t, err)
	require.Equal(t, big.NewInt(7), recipient.(state.UserAccountHandler).GetBalance())
	contract, err := proposal.GetExistingAccount(first.contract)
	require.NoError(t, err)
	user := contract.(state.UserAccountHandler)
	require.Equal(t, raw, proposal.GetCode(user.GetCodeHash()))
	require.Equal(t, sender, user.GetOwnerAddress())
	key := make([]byte, 32)
	copy(key, "mycounter")
	counter, _, err := user.RetrieveValue(key)
	require.NoError(t, err)
	require.EqualValues(t, 1, new(big.Int).SetBytes(counter).Uint64())
	checkRoot(canonical, first.root)
	checkRoot(peer, peerBefore)
	// Recreated data, not the runtime account objects, must have identical
	// encoded account records at the committed execution root.
	for _, address := range [][]byte{sender, receiver, first.contract} {
		committed, err := canonical.GetExistingAccount(address)
		require.NoError(t, err)
		reconstructed, err := proposal.GetExistingAccount(address)
		require.NoError(t, err)
		require.NotSame(t, committed, reconstructed)
		committedBytes, err := codec.Marshal(committed)
		require.NoError(t, err)
		reconstructedBytes, err := codec.Marshal(reconstructed)
		require.NoError(t, err)
		require.Equal(t, bytes.Clone(committedBytes), bytes.Clone(reconstructedBytes))
	}
	checkRoot(canonical, first.root)
	checkRoot(proposal, first.root)
	checkRoot(peer, peerBefore)
}
