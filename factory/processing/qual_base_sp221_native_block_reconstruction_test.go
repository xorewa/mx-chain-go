package processing_test

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"os"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/common/ordering"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	coreComp "github.com/multiversx/mx-chain-go/factory/core"
	"github.com/multiversx/mx-chain-go/factory/mock"
	processComp "github.com/multiversx/mx-chain-go/factory/processing"
	stateComp "github.com/multiversx/mx-chain-go/factory/state"
	"github.com/multiversx/mx-chain-go/process"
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
	require.NoError(t, bp.OnExecutedBlock(header, first.root))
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
}
