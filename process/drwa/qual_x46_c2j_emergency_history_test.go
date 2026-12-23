package drwa

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/multiversx/mx-chain-vm-go/vmhost/contexts"
	"github.com/stretchr/testify/require"
)

// TEST ONLY execution fixture. X52's independently admitted Programme-2
// logical class/head option A is pinned by SHA256SUMS
// 1a346092240f9dfd870a54fc1841848a8520cec326f13913365a4386b40548bd.
// The current CEB/head and physical emergency profile remain native-unbound;
// this fixture supplies neither. The source and callbacks run through
// processorV2, with each SCR applied by the installed shard built-in and
// checked against canonical source evidence.
func TestC2JEmergencyHeadReplicationHistory(t *testing.T) {
	closingLeaseHeaderEpochOverride = 4
	t.Cleanup(func() { closingLeaseHeaderEpochOverride = 0 })
	p := sp238SProcessorNew(t, &sp238SProcessor{names: true})
	w := p.r.w
	// TEST-ONLY original uses the stock node minimum gas price.
	setupFixtureGasPrice := w.tx.GasPrice
	w.tx.GasPrice = 1_000_000_000
	meta := f1EmergencyNewOnStore(t, core.MetachainShardId, nil, qualSP227Rosters(t), w.store.qualNativeStore, w.store)
	meta.p.context.CEBHash = bytes.Clone(p.ceb.hash)
	// The joined callback carries the destination's unused work. A TEST-ONLY
	// completion allowance keeps its real native refund inside the upstream
	// overprovision rule; the separate R2 measurement will set final bounds.
	meta.funding.args.Prices = &x46EmergencyTestPrice{source: 41_284_050, destination: 114_500_000,
		completion: 23_000_000, zeroOutcome: true}
	selectedPrice, err := meta.funding.args.Prices.CarrierPrice(emergencyHeadCarrierClass)
	require.NoError(t, err)
	r := &emergencyReplication{owner: meta.o, funding: meta.funding, reader: &x46CoverageReplicaReader{}}
	require.NoError(t, r.bindHistory())
	s := EmergencyHeadSubject{Token: bytes.Clone(p.token), Subject: bytes.Clone(p.token), Scope: EmergencyTokenScope}
	proposal := meta.proposal(s, EmergencyInitialize, 0)
	p.data = []byte(EmergencyStageFunctionName + "@" + hexEncode(proposal.Token) + "@" + hexEncode([]byte(proposal.Operation)) +
		"@" + hexEncode(binary.BigEndian.AppendUint64(nil, proposal.PreviousVersion)) + "@" + hexEncode(proposal.PreviousID) +
		"@" + hexEncode(proposal.AuthorityVersion) + "@" + hexEncode(proposal.Authorization) +
		"@" + hexEncode(binary.BigEndian.AppendUint64(nil, proposal.Mask)))
	// SYNTHETIC option A (X65 ADMIT): generate an ephemeral Ed25519 original
	// and derive this two-version fixture's payer from its checked signer.
	// The separate source-shard fee/nonce debit assertion remains pending.
	validation := w.candidate.native.source
	private, public := validation.KeyGen.GeneratePair()
	payer, err := public.ToByteArray()
	require.NoError(t, err)
	signOriginal := func(tx *nativeTx.Transaction) {
		message, signErr := tx.GetDataForSigning(validation.Converter, validation.SignMarshalizer, validation.TxSignHasher)
		require.NoError(t, signErr)
		tx.Signature, signErr = validation.Signer.Sign(private, message)
		require.NoError(t, signErr)
		selected, selectErr := SelectEmergencySyntheticSignedPayer(validation, tx)
		require.NoError(t, selectErr)
		require.Equal(t, payer, selected)
	}
	economicOriginal := &nativeTx.Transaction{Nonce: w.tx.Nonce + 1, Value: big.NewInt(0),
		RcvAddr: bytes.Clone(core.ESDTSCAddress), SndAddr: bytes.Clone(payer),
		GasPrice: w.tx.GasPrice, GasLimit: 600_000_000, Data: bytes.Clone(p.data),
		ChainID: bytes.Clone(w.tx.ChainID), Version: w.tx.Version}
	signOriginal(economicOriginal)
	// The lease world's exact native candidate is the processor's classifier.
	// Attach the selected route through the product's registration method.
	classification := &MetaClassification{stores: []state.AccountsAdapter{w.store}, current: w.candidate,
		extensions: w.candidate.extensions}
	replicaProof := &x46EmergencyReplicaProof{}
	selectedRoute, err := BindEmergencySyntheticSignedPayer(&EmergencyRouteSelection{Price: selectedPrice,
		SourceWork:      EmergencyIngressWork{Base: 1, PerByte: 1, MaxInput: 515},
		DestinationWork: EmergencyIngressWork{Base: 114_491_808, PerByte: 1, MaxInput: 194, MaxEvidence: 4096},
		CallbackWork:    EmergencyIngressWork{Base: 1, PerByte: 1, MaxInput: 369, MaxEvidence: 6003},
		ReplicaProof:    replicaProof}, validation, economicOriginal)
	require.NoError(t, err)
	require.Equal(t, payer, selectedRoute.Payer)
	_, err = BindEmergencySyntheticSignedPayer(nil, validation, economicOriginal)
	require.ErrorIs(t, err, ErrEmergencyHead)
	conflicting := CloneEmergencyRouteSelection(selectedRoute)
	conflicting.Payer = bytes.Repeat([]byte{0x5d}, len(payer))
	_, err = BindEmergencySyntheticSignedPayer(conflicting, validation, economicOriginal)
	require.ErrorIs(t, err, ErrEmergencyHead)
	callbackReady, err := (&SetupOperations{nativeEmergencyHistory: r}).InstallNativeEmergencyRoute(
		w.builtIns, classification, nil)
	require.ErrorIs(t, err, ErrEmergencyHead, "an unselected route cannot register")
	badSource := CloneEmergencyRouteSelection(selectedRoute)
	badSource.SourceWork.MaxInput = 0
	_, err = (&SetupOperations{nativeEmergencyHistory: r}).InstallNativeEmergencyRoute(
		w.builtIns, classification, badSource)
	require.ErrorIs(t, err, ErrEmergencyHead, "source work must be selected before registration")
	badCallback := CloneEmergencyRouteSelection(selectedRoute)
	badCallback.CallbackWork.MaxInput = 0
	_, err = (&SetupOperations{nativeEmergencyHistory: r}).InstallNativeEmergencyRoute(
		w.builtIns, classification, badCallback)
	require.ErrorIs(t, err, ErrEmergencyHead, "callback work must be selected before registration")
	badPrice := CloneEmergencyRouteSelection(selectedRoute)
	badPrice.Price.Destination++
	_, err = (&SetupOperations{nativeEmergencyHistory: r}).InstallNativeEmergencyRoute(
		w.builtIns, classification, badPrice)
	require.ErrorIs(t, err, ErrEmergencyHead, "the selected price must match the active funded price")
	blockedClassification := &MetaClassification{stores: []state.AccountsAdapter{w.store}}
	blockedClassification.extend().outcomes[emergencyHeadCarrierFunction] = func(*vmcommon.ContractCallInput) (uint64, error) {
		return 0, ErrEmergencyHead
	}
	blockedBuiltIns := nativeBuiltins.NewBuiltInFunctionContainer()
	require.NoError(t, InstallMetachainCarrierNames(blockedBuiltIns))
	_, err = (&SetupOperations{nativeEmergencyHistory: r}).InstallNativeEmergencyRoute(
		blockedBuiltIns, blockedClassification, selectedRoute)
	require.ErrorIs(t, err, ErrInvalidRegistryRegistration,
		"a preexisting outcome cannot be replaced by the selected source route")
	callbackReady, err = (&SetupOperations{nativeEmergencyHistory: r}).InstallNativeEmergencyRoute(
		w.builtIns, classification, selectedRoute)
	require.NoError(t, err)
	_, err = (&SetupOperations{nativeEmergencyHistory: r}).InstallNativeEmergencyRoute(
		w.builtIns, classification, selectedRoute)
	require.Error(t, err, "a selected source route is registered once")
	sourceBlock := meta.n.next(false)
	// Check the exact source form against both the fixture and the shipped
	// node's native economics owner at the execution epoch.
	fee := w.candidate.native.source.FeeHandler
	stockFee := x46StockEmergencyFees(t, sourceBlock.GetEpoch())
	priceNativeWork := x46StockEmergencyWorkPricer(t, sourceBlock.GetEpoch())
	legBudget, err := carrierLegGas(selectedPrice)
	require.NoError(t, err)
	require.Zero(t, selectedPrice.Success, "the shard's measured destination work includes its outcome emission")
	require.Zero(t, selectedPrice.Refund, "the measured callback includes native payer refund creation")
	require.LessOrEqual(t, legBudget, stockFee.MaxGasLimitPerMiniBlock(core.MetachainShardId))
	require.LessOrEqual(t, selectedPrice.Source+3*legBudget, stockFee.MaxGasLimitPerTxInEpoch(sourceBlock.GetEpoch()))
	t.Logf("R2 STOCK selected source=%d destination=%d success=%d refund=%d completion=%d leg=%d full-reserve=%d native-mini-block=%d",
		selectedPrice.Source, selectedPrice.Destination, selectedPrice.Success, selectedPrice.Refund,
		selectedPrice.Completion, legBudget, selectedPrice.Source+3*legBudget,
		stockFee.MaxGasLimitPerMiniBlock(core.MetachainShardId))
	for name, mutate := range map[string]func(*nativeTx.Transaction){
		"forged signature": func(tx *nativeTx.Transaction) {
			tx.Signature = bytes.Clone(tx.Signature)
			tx.Signature[0] ^= 1
		},
		"different sender": func(tx *nativeTx.Transaction) { tx.SndAddr = bytes.Repeat([]byte{0x5d}, len(payer)) },
		"relayed":          func(tx *nativeTx.Transaction) { tx.RelayerAddr = bytes.Repeat([]byte{0x4a}, len(payer)) },
		"nonzero value":    func(tx *nativeTx.Transaction) { tx.Value = big.NewInt(1) },
		"wrong receiver":   func(tx *nativeTx.Transaction) { tx.RcvAddr = bytes.Repeat([]byte{0x4b}, len(payer)) },
		"wrong function":   func(tx *nativeTx.Transaction) { tx.Data = []byte("ordinaryRead") },
	} {
		t.Run("signed-payer-refusal/"+name, func(t *testing.T) {
			changed := *economicOriginal
			mutate(&changed)
			selected, selectErr := SelectEmergencySyntheticSignedPayer(validation, &changed)
			require.Nil(t, selected)
			require.ErrorIs(t, selectErr, ErrEmergencyHead)
		})
	}
	require.NoError(t, fee.CheckValidityTxValues(economicOriginal))
	require.NoError(t, stockFee.CheckValidityTxValues(economicOriginal))
	require.GreaterOrEqual(t, economicOriginal.GasPrice, stockFee.MinGasPrice())
	require.LessOrEqual(t, economicOriginal.GasLimit, stockFee.MaxGasLimitPerTxInEpoch(sourceBlock.GetEpoch()))
	t.Logf("R2 STOCK economics gas-price=%d min-gas-price=%d gas-limit=%d intrinsic-gas=%d max-tx-gas=%d max-meta-block-gas=%d gas-per-data-byte=%d",
		economicOriginal.GasPrice, stockFee.MinGasPrice(), economicOriginal.GasLimit, stockFee.ComputeGasLimit(economicOriginal),
		stockFee.MaxGasLimitPerTxInEpoch(sourceBlock.GetEpoch()), stockFee.MaxGasLimitPerBlockInEpoch(core.MetachainShardId, sourceBlock.GetEpoch()), stockFee.GasPerDataByte())
	t.Logf("R2 TEST-ONLY fixture-fee gas-price=%d min-gas-price=%d gas-limit=%d intrinsic-gas=%d max-tx-gas=%d max-meta-block-gas=%d",
		economicOriginal.GasPrice, fee.MinGasPrice(), economicOriginal.GasLimit, fee.ComputeGasLimit(economicOriginal),
		fee.MaxGasLimitPerTxInEpoch(sourceBlock.GetEpoch()), fee.MaxGasLimitPerBlockInEpoch(core.MetachainShardId, sourceBlock.GetEpoch()))
	require.Equal(t, w.header.Epoch, sourceBlock.GetEpoch(), "the joined native owners execute against one epoch")
	require.NoError(t, meta.n.begin(sourceBlock))
	// The metachain receives a source-shard-paid original. Passing a local
	// sender here would debit on the wrong shard and falsely credit P7 payment.
	// Its signed source-shard payment remains a separate pending assertion.
	prepaid := fee.ComputeTxFee(economicOriginal)
	require.Positive(t, prepaid.Sign())
	sourceJournalBefore := meta.n.store.JournalLen()
	sourceMeter, stopSourceMeter := sp238Metered(w.store.qualNativeStore)
	w.confirmEpoch()
	code, err := w.processor.ExecuteSmartContractTransaction(economicOriginal, nil, w.target(t))
	sourceNativeWork := sourceMeter.work
	stopSourceMeter()
	require.NoError(t, err)
	require.EqualValues(t, 0, code)
	t.Logf("R2 STOCK computed-original-fee=%s; source-shard debit not demonstrated by this metachain fixture", prepaid)
	t.Logf("R2 STOCK source-native-work loads=%d saves=%d reads=%d read-bytes=%d writes=%d written-bytes=%d",
		sourceNativeWork.Loads, sourceNativeWork.Saves, sourceNativeWork.Reads, sourceNativeWork.ReadBytes, sourceNativeWork.Writes, sourceNativeWork.WrittenBytes)
	require.LessOrEqual(t, priceNativeWork(sourceNativeWork), selectedPrice.Source)
	t.Logf("R2 STOCK source-priced-gas=%d selected=%d", priceNativeWork(sourceNativeWork), selectedPrice.Source)
	sourceInputBytes := 3 * len(core.ESDTSCAddress)
	for _, encoded := range bytes.Split(p.data, []byte{'@'})[1:] {
		sourceInputBytes += hex.DecodedLen(len(encoded))
	}
	t.Logf("R2 TEST-ONLY source input-bytes=%d pre-stage-gas=%d journal-entries=%d",
		sourceInputBytes, 1+sourceInputBytes, meta.n.store.JournalLen()-sourceJournalBefore)
	p.requireProcessorV2()
	var legs []*smartContractResult.SmartContractResult
	for _, result := range w.results() {
		scr, ok := result.(*smartContractResult.SmartContractResult)
		if ok && bytes.HasPrefix(scr.Data, []byte(emergencyHeadCarrierFunction+"@")) {
			legs = append(legs, scr)
		}
	}
	require.Len(t, legs, 3)
	for _, leg := range legs {
		require.Equal(t, core.ESDTSCAddress, leg.SndAddr)
		require.Positive(t, leg.GasLimit)
		require.Equal(t, w.tx.GasPrice, leg.GasPrice)
		require.Equal(t, big.NewInt(0), leg.Value)
	}
	meta.finalize(sourceBlock)
	beforeRedrive, beforeRedriveJournal := meta.n.root(), meta.n.store.JournalLen()
	_, err = r.dispatch(s, 600_000_000)
	require.ErrorIs(t, err, ErrEmergencyHead, "a later caller cannot replace the original prepaid gas")
	require.Equal(t, beforeRedrive, meta.n.root())
	require.Equal(t, beforeRedriveJournal, meta.n.store.JournalLen())
	key, err := meta.o.key(s)
	require.NoError(t, err)
	physical, err := meta.o.heads.key("final", key)
	require.NoError(t, err)
	type shardResult struct {
		node       *f1EmergencyNode
		output     *vmcommon.VMOutput
		leg        *smartContractResult.SmartContractResult
		pricedWork uint64
	}
	shards := make([]shardResult, 3)
	for shard := uint32(0); shard < 3; shard++ {
		var leg *smartContractResult.SmartContractResult
		for _, candidate := range legs {
			if bytes.Equal(candidate.RcvAddr, registryDeltaSystemAddress(shard)) {
				leg = candidate
			}
		}
		require.NotNil(t, leg)
		fixture, evidence := f1EmergencyCanonicalProof(t, meta, shard, physical)
		fixture, evidence = x46MaxWitnessFixture(t, fixture, evidence)
		t.Logf("R2 WITNESS initial-shard=%d bytes=%d", shard, len(evidence))
		local := f1EmergencyNew(t, shard, nil, qualSP227Rosters(t))
		local.p.context = meta.p.context
		require.NoError(t, local.o.BindReplicaHistory(sp223Ample()))
		tip := fixture.hash(fixture.w.MetaHeaders[len(fixture.w.MetaHeaders)-1])
		lb := local.n.next(false, tip)
		require.NoError(t, local.n.begin(lb))
		raw, err := local.n.mar.Marshal(lb)
		require.NoError(t, err)
		host, err := NewConvergenceHost(ArgsConvergenceHost{Accounts: local.n.faults, Records: local.o.codec,
			Reader: fixture.reader, Block: &sp223Block{hash: local.n.hash(lb), header: raw, epoch: lb.GetEpoch()},
			Limits: sp223Ample(), EvidenceBytes: 1 << 20})
		require.NoError(t, err)
		local.o.args.ReplicaAuthority = &emergencyCanonicalSource{owner: local.o, host: host}
		proof := &x46EmergencySourceProof{evidence: evidence}
		container := nativeBuiltins.NewBuiltInFunctionContainer()
		route := &EmergencyRouteSelection{Price: selectedPrice, SourceProof: proof,
			DestinationSCRMaxData: len(leg.Data), DestinationWork: EmergencyIngressWork{
				Base: 114_491_808, PerByte: 1, MaxInput: 194, MaxEvidence: 4096}}
		withoutEncodedCap := *route
		withoutEncodedCap.DestinationSCRMaxData = 0
		_, err = local.n.imp.InstallNativeEmergencyDestination(container, &withoutEncodedCap)
		require.ErrorIs(t, err, ErrEmergencyHead, "encoded SCR cap must be separately selected")
		class := local.n.imp.args.Classes[EmergencyHeadKeyPrefix]
		local.n.imp.args.Classes[EmergencyHeadKeyPrefix] = nil
		_, err = local.n.imp.InstallNativeEmergencyDestination(container, route)
		require.ErrorIs(t, err, ErrEmergencyHead, "an absent native finality class cannot register the route")
		local.n.imp.args.Classes[EmergencyHeadKeyPrefix] = class
		withoutWitnessCap := *route
		withoutWitnessCap.DestinationWork.MaxEvidence = 0
		_, err = local.n.imp.InstallNativeEmergencyDestination(container, &withoutWitnessCap)
		require.ErrorIs(t, err, ErrEmergencyHead, "a missing canonical witness cap cannot register the route")
		authority := local.o.args.ReplicaAuthority
		local.o.args.ReplicaAuthority = nil
		_, err = local.n.imp.InstallNativeEmergencyDestination(container, route)
		require.ErrorIs(t, err, ErrEmergencyHead, "a missing replica authority cannot register the route")
		local.o.args.ReplicaAuthority = authority
		t.Logf("R2 STOCK initial-shard=%d encoded-scr-bytes=%d", shard, len(leg.Data))
		ready, err := local.n.imp.InstallNativeEmergencyDestination(container, route)
		require.NoError(t, err)
		_, err = local.n.imp.InstallNativeEmergencyDestination(container, route)
		require.Error(t, err, "the route cannot replace an already registered built-in")
		selected, available, err := ready.Ready(leg)
		require.NoError(t, err)
		require.True(t, selected)
		require.False(t, available)
		proof.available = true
		tightEvidence, err := NewEmergencySCRReadinessWithLimits(local.o, proof, len(leg.Data), len(evidence)-1)
		require.NoError(t, err)
		_, _, err = tightEvidence.Ready(leg)
		require.ErrorIs(t, err, ErrEmergencyHead, "canonical witness has its own cap")
		selected, available, err = ready.Ready(leg)
		require.NoError(t, err)
		require.True(t, selected)
		require.True(t, available)
		installed, err := container.Get(emergencyHeadCarrierFunction)
		require.NoError(t, err)
		parts := bytes.Split(leg.Data, []byte{'@'})
		require.Len(t, parts, 6)
		body, err := hex.DecodeString(string(parts[1]))
		require.NoError(t, err)
		work, err := hex.DecodeString(string(parts[2]))
		require.NoError(t, err)
		input := &vmcommon.ContractCallInput{Function: emergencyHeadCarrierFunction, RecipientAddr: bytes.Clone(leg.RcvAddr),
			VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(leg.SndAddr), CallValue: big.NewInt(0),
				CallType: vmData.AsynchronousCall, GasPrice: leg.GasPrice, GasProvided: leg.GasLimit,
				OriginalTxHash: bytes.Clone(leg.OriginalTxHash), Arguments: [][]byte{body, work}}}
		shardJournalBefore := local.n.store.JournalLen()
		shardMeter, stopShardMeter := sp238Metered(local.n.store)
		output, err := installed.ProcessBuiltinFunction(nil, nil, input)
		shardNativeWork := shardMeter.work
		stopShardMeter()
		require.NoError(t, err)
		t.Logf("R2 STOCK initial-shard=%d native-work loads=%d saves=%d reads=%d read-bytes=%d writes=%d written-bytes=%d",
			shard, shardNativeWork.Loads, shardNativeWork.Saves, shardNativeWork.Reads, shardNativeWork.ReadBytes, shardNativeWork.Writes, shardNativeWork.WrittenBytes)
		require.LessOrEqual(t, priceNativeWork(shardNativeWork), selectedPrice.Destination)
		require.GreaterOrEqual(t, leg.GasLimit-output.GasRemaining, priceNativeWork(shardNativeWork))
		t.Logf("R2 STOCK initial-shard=%d priced-gas=%d selected=%d", shard, priceNativeWork(shardNativeWork), selectedPrice.Destination)
		t.Logf("R2 TEST-ONLY initial-shard=%d input-bytes=%d witness-bytes=%d used-gas=%d journal-entries=%d",
			shard, len(body)+len(work), len(evidence), leg.GasLimit-output.GasRemaining,
			local.n.store.JournalLen()-shardJournalBefore)
		_, err = local.o.ReadReplicaHistory(s, 1)
		require.ErrorIs(t, err, ErrEmergencyHead)
		local.finalize(lb)
		final, err := local.o.ReadReplicaHistory(s, 1)
		require.NoError(t, err)
		require.False(t, final.Active)
		shards[shard] = shardResult{node: local, output: output, leg: leg, pricedWork: priceNativeWork(shardNativeWork)}
	}
	for shard, result := range shards {
		ackFixture, _ := f1EmergencyCanonicalProof(t, result.node, core.MetachainShardId, physical)
		first := meta.n.next(false).(*block.MetaBlockV3)
		first.ShardInfoProposal, first.ShardInfo = ackFixture.metas[0].ShardInfoProposal, ackFixture.metas[0].ShardInfo
		meta.n.run(first)
		second := meta.n.run(meta.n.next(false)).(*block.MetaBlockV3)
		third := meta.n.run(meta.n.next(false)).(*block.MetaBlockV3)
		ackFixture.metas = []*block.MetaBlockV3{first, second, third}
		ackFixture.rechain(t)
		ab := meta.n.next(false)
		require.NoError(t, meta.n.begin(ab))
		r.reader, err = NewConvergenceHost(ArgsConvergenceHost{Accounts: w.store, Records: meta.o.codec,
			Reader: ackFixture.reader, Block: meta.n.imp, Limits: sp223Ample(), EvidenceBytes: 1 << 20})
		require.NoError(t, err)
		replicaProof.evidence, replicaProof.available = sp223Evidence(t, ackFixture.w), false
		parts := bytes.Split(result.leg.Data, []byte{'@'})
		require.Len(t, parts, 6)
		callID, err := hex.DecodeString(string(parts[3]))
		require.NoError(t, err)
		callerCallID, err := hex.DecodeString(string(parts[4]))
		require.NoError(t, err)
		data := []byte("@00")
		for _, item := range result.output.ReturnData {
			data = append(data, []byte("@"+hexEncode(item))...)
		}
		callbackData, err := contexts.AppendAsyncArgumentsToCallbackCallData(hooks.NewVMCryptoHook(), data,
			&vmcommon.AsyncArguments{CallID: callID, CallerCallID: callerCallID}, parsers.NewCallArgsParser().ParseArguments)
		require.NoError(t, err)
		answerDataBudget := stockFee.MinGasLimit() + uint64(len(callbackData))*stockFee.GasPerDataByte()
		require.GreaterOrEqual(t, result.leg.GasLimit-result.output.GasRemaining, result.pricedWork+answerDataBudget)
		t.Logf("R2 STOCK initial-shard=%d answer-data-bytes=%d native-answer-budget=%d charged-gas=%d",
			shard, len(callbackData), answerDataBudget, result.leg.GasLimit-result.output.GasRemaining)
		callback := &smartContractResult.SmartContractResult{Value: big.NewInt(0), SndAddr: registryDeltaSystemAddress(uint32(shard)),
			RcvAddr: bytes.Clone(core.ESDTSCAddress), CallType: vmData.AsynchronousCallBack, GasPrice: result.leg.GasPrice,
			GasLimit: result.output.GasRemaining, OriginalTxHash: bytes.Clone(result.leg.OriginalTxHash),
			OriginalSender: bytes.Clone(payer), Data: callbackData}
		selected, available, err := callbackReady.Ready(callback)
		require.NoError(t, err)
		require.True(t, selected)
		require.False(t, available)
		replicaProof.available = true
		selected, available, err = callbackReady.Ready(callback)
		require.NoError(t, err)
		require.True(t, selected)
		require.True(t, available)
		beforeRefund := len(w.results())
		ackJournalBefore := meta.n.store.JournalLen()
		t.Logf("emergency callback inbound gas=%d price=%d shard output gas=%d", callback.GasLimit, callback.GasPrice, result.output.GasRemaining)
		ackMeter, stopAckMeter := sp238Metered(w.store.qualNativeStore)
		code, err := w.processor.ProcessSmartContractResult(callback)
		ackNativeWork := ackMeter.work
		stopAckMeter()
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, code)
		t.Logf("R2 STOCK initial-ACK-shard=%d native-work loads=%d saves=%d reads=%d read-bytes=%d writes=%d written-bytes=%d",
			shard, ackNativeWork.Loads, ackNativeWork.Saves, ackNativeWork.Reads, ackNativeWork.ReadBytes, ackNativeWork.Writes, ackNativeWork.WrittenBytes)
		require.LessOrEqual(t, priceNativeWork(ackNativeWork), selectedPrice.Completion)
		t.Logf("R2 STOCK initial-ACK-shard=%d priced-gas=%d selected=%d", shard, priceNativeWork(ackNativeWork), selectedPrice.Completion)
		t.Logf("R2 TEST-ONLY initial-ACK-shard=%d callback-bytes=%d witness-bytes=%d journal-entries=%d",
			shard, len(callbackData), len(replicaProof.evidence), meta.n.store.JournalLen()-ackJournalBefore)
		t.Logf("emergency callback forwarded=%d", len(w.results())-beforeRefund)
		refunded := false
		for _, result := range w.results()[beforeRefund:] {
			scr, ok := result.(*smartContractResult.SmartContractResult)
			if ok {
				t.Logf("emergency callback result to=%x value=%s data=%q gas=%d", scr.RcvAddr, scr.Value, scr.Data, scr.GasLimit)
			}
			if ok && bytes.Equal(scr.RcvAddr, payer) && scr.Value != nil && scr.Value.Sign() > 0 {
				refundGas, remainder := new(big.Int).QuoRem(scr.Value, new(big.Int).SetUint64(callback.GasPrice), new(big.Int))
				require.Zero(t, remainder.Sign())
				require.True(t, refundGas.IsUint64())
				charged := callback.GasLimit - refundGas.Uint64()
				require.Equal(t, selectedPrice.Completion, charged)
				require.GreaterOrEqual(t, charged, priceNativeWork(ackNativeWork))
				refunded = true
			}
		}
		require.True(t, refunded, "unused callback gas must be economically returned to the original payer")
		meta.n.commit(ab)
	}
	effect := shards[0].output.ReturnData[3]
	custody, err := meta.funding.ReadEmergencyReserve(effect)
	require.NoError(t, err)
	require.Equal(t, byte(0x07), custody.Settled[0])
	reserveKey, err := meta.funding.emergencyReserveKey(effect)
	require.NoError(t, err)
	reserveRaw, err := meta.funding.encodeEmergencyReserve(custody)
	require.NoError(t, err)
	_, fundingKey, _, fundingRaw, err := meta.funding.load(emergencyHeadCarrierClass, effect)
	require.NoError(t, err)
	historyKey, err := r.historyKey(s, 1)
	require.NoError(t, err)
	historyRaw, err := meta.o.heads.read(historyKey)
	require.NoError(t, err)
	t.Logf("R2 TEST-ONLY retained key+value bytes reserve=%d funding=%d history=%d record-ceiling=%d retained-ceiling=%d",
		len(reserveKey)+len(reserveRaw), len(fundingKey)+len(fundingRaw), len(historyKey)+len(historyRaw),
		meta.funding.args.RecordBytes, meta.funding.args.Limits.RetainedBytes)
	require.LessOrEqual(t, len(reserveKey)+len(reserveRaw), meta.funding.args.RecordBytes)
	require.LessOrEqual(t, len(fundingKey)+len(fundingRaw), meta.funding.args.RecordBytes)
	require.LessOrEqual(t, len(historyKey)+len(historyRaw), meta.funding.args.RecordBytes)
	require.LessOrEqual(t, uint64(len(reserveKey)+len(reserveRaw)+len(fundingKey)+len(fundingRaw)+len(historyKey)+len(historyRaw)),
		meta.funding.args.Limits.RetainedBytes)
	require.Equal(t, selectedPrice.Source+3*legBudget, custody.Total)
	t.Logf("R2 TEST-ONLY initial-reserve total-gas=%d per-leg-gas=%d settled=%x",
		custody.Total, custody.LegGas, custody.Settled[0])
	// The head and its complete shard outcome are final before the genuine
	// native setup seal advances the lifecycle. Both owners use epoch 4 on
	// this shared store; a future-epoch budget is never projected backward.
	// The separate setup-seal fixture was funded at its original test price.
	w.tx.GasPrice = setupFixtureGasPrice
	sealBlock := meta.n.next(false)
	require.NoError(t, meta.n.begin(sealBlock))
	beforeSeal := len(w.results())
	beforeSealOutput := w.lastOutput()
	sealOperation := w.candidate.operations.run[vm.DRWASetupSealFunction]
	w.candidate.operations.run[vm.DRWASetupSealFunction] = func(call LeaseOperationCall) (*vmcommon.VMOutput, error) {
		output, operationErr := sealOperation(call)
		if operationErr != nil {
			t.Logf("joined setup seal operation refused: %v", operationErr)
		}
		return output, operationErr
	}
	code, err = p.r.run()
	if err != nil || code != vmcommon.Ok {
		t.Logf("joined setup seal code=%v err=%v lifecycle=%x results=%d", code, err, p.lifecycle(), len(w.results())-beforeSeal)
		if output := w.lastOutput(); output != nil {
			t.Logf("joined setup seal VM code=%v message=%q gas=%d new=%t", output.ReturnCode, output.ReturnMessage, output.GasRemaining, output != beforeSealOutput)
		}
	}
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	meta.n.commit(sealBlock)
	_, err = r.ReadPreOpenEffectInventory(s.Token, meta.p.context.CEBEpoch, meta.p.context.CEBHash)
	require.NoError(t, err)
	meta.p.context.Lifecycle = "SETUP_SEALED"
	reader := &setupNativeEmergencyReader{origin: p.origin, history: r}
	current, err := reader.CurrentTokenEmergencyHead(s.Token)
	require.NoError(t, err)
	require.False(t, current.Active)
	openFence, err := NewSetupTokenEmergencyVerifier(reader)
	require.NoError(t, err)
	require.NoError(t, openFence.VerifyTokenRestrictionInactive(s.Token))
	currentProposal := meta.proposal(s, EmergencyAdd, 1)
	currentData := []byte(EmergencyStageFunctionName + "@" + hexEncode(currentProposal.Token) + "@" + hexEncode([]byte(currentProposal.Operation)) +
		"@" + hexEncode(binary.BigEndian.AppendUint64(nil, currentProposal.PreviousVersion)) + "@" + hexEncode(currentProposal.PreviousID) +
		"@" + hexEncode(currentProposal.AuthorityVersion) + "@" + hexEncode(currentProposal.Authorization) +
		"@" + hexEncode(binary.BigEndian.AppendUint64(nil, currentProposal.Mask)))
	currentSourceInputBytes := 3 * len(core.ESDTSCAddress)
	for _, encoded := range bytes.Split(currentData, []byte{'@'})[1:] {
		currentSourceInputBytes += hex.DecodedLen(len(encoded))
	}
	t.Logf("R2 STOCK current-source input-bytes=%d", currentSourceInputBytes)
	currentBlock := meta.n.next(false)
	currentOriginal := &nativeTx.Transaction{Nonce: w.tx.Nonce + 2, Value: big.NewInt(0),
		RcvAddr: bytes.Clone(core.ESDTSCAddress), SndAddr: bytes.Clone(payer),
		GasPrice: 1_000_000_000, GasLimit: 600_000_000, Data: currentData,
		ChainID: bytes.Clone(w.tx.ChainID), Version: w.tx.Version}
	signOriginal(currentOriginal)
	require.NoError(t, stockFee.CheckValidityTxValues(currentOriginal))
	require.LessOrEqual(t, currentOriginal.GasLimit, stockFee.MaxGasLimitPerTxInEpoch(currentBlock.GetEpoch()))
	before := len(w.results())
	require.NoError(t, meta.n.begin(currentBlock))
	currentSourceMeter, stopCurrentSourceMeter := sp238Metered(w.store.qualNativeStore)
	code, err = w.processor.ExecuteSmartContractTransaction(currentOriginal, nil, w.target(t))
	currentSourceNativeWork := currentSourceMeter.work
	stopCurrentSourceMeter()
	if err != nil || code != vmcommon.Ok {
		if output := w.lastOutput(); output != nil {
			t.Logf("R2 STOCK current-source failure code=%v err=%v vm-code=%v vm-message=%q", code, err, output.ReturnCode, output.ReturnMessage)
		}
	}
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	t.Logf("R2 STOCK current-source-native-work loads=%d saves=%d reads=%d read-bytes=%d writes=%d written-bytes=%d",
		currentSourceNativeWork.Loads, currentSourceNativeWork.Saves, currentSourceNativeWork.Reads,
		currentSourceNativeWork.ReadBytes, currentSourceNativeWork.Writes, currentSourceNativeWork.WrittenBytes)
	// Entry 254 R2: pin the independently recomputed native-work measurement
	// before checking that the selected price still covers it.
	require.Equal(t, uint64(41_284_050), priceNativeWork(currentSourceNativeWork))
	require.LessOrEqual(t, priceNativeWork(currentSourceNativeWork), selectedPrice.Source)
	t.Logf("R2 STOCK current-source-priced-gas=%d selected=%d", priceNativeWork(currentSourceNativeWork), selectedPrice.Source)
	var currentLegs []*smartContractResult.SmartContractResult
	for _, result := range w.results()[before:] {
		scr, ok := result.(*smartContractResult.SmartContractResult)
		if ok && bytes.HasPrefix(scr.Data, []byte(emergencyHeadCarrierFunction+"@")) {
			currentLegs = append(currentLegs, scr)
		}
	}
	require.Len(t, currentLegs, 3)
	meta.finalize(currentBlock)
	current, err = reader.CurrentTokenEmergencyHead(s.Token)
	require.NoError(t, err)
	require.True(t, current.Active)
	require.Error(t, openFence.VerifyTokenRestrictionInactive(s.Token))
	currentShards := make([]shardResult, 3)
	for shard := uint32(0); shard < 3; shard++ {
		var leg *smartContractResult.SmartContractResult
		for _, candidate := range currentLegs {
			if bytes.Equal(candidate.RcvAddr, registryDeltaSystemAddress(shard)) {
				leg = candidate
			}
		}
		require.NotNil(t, leg)
		local := shards[shard].node
		local.p.context = meta.p.context
		fixture, evidence := f1EmergencyCanonicalProof(t, meta, shard, physical)
		fixture, evidence = x46MaxWitnessFixture(t, fixture, evidence)
		t.Logf("R2 WITNESS current-shard=%d bytes=%d", shard, len(evidence))
		tip := fixture.hash(fixture.w.MetaHeaders[len(fixture.w.MetaHeaders)-1])
		lb := local.n.next(false, tip)
		require.NoError(t, local.n.begin(lb))
		raw, err := local.n.mar.Marshal(lb)
		require.NoError(t, err)
		host, err := NewConvergenceHost(ArgsConvergenceHost{Accounts: local.n.faults, Records: local.o.codec,
			Reader: fixture.reader, Block: &sp223Block{hash: local.n.hash(lb), header: raw, epoch: lb.GetEpoch()},
			Limits: sp223Ample(), EvidenceBytes: 1 << 20})
		require.NoError(t, err)
		local.o.args.ReplicaAuthority = &emergencyCanonicalSource{owner: local.o, host: host}
		proof := &x46EmergencySourceProof{evidence: evidence, available: true}
		t.Logf("R2 STOCK current-shard=%d encoded-scr-bytes=%d", shard, len(leg.Data))
		ready, err := NewEmergencySCRReadinessWithLimits(local.o, proof, len(leg.Data), len(evidence))
		require.NoError(t, err)
		selected, available, err := ready.Ready(leg)
		require.NoError(t, err)
		require.True(t, selected)
		require.True(t, available)
		function, err := NewEmergencyHeadFunction(local.o, proof, EmergencyIngressWork{Base: 114_491_808, PerByte: 1,
			MaxInput: 194, MaxEvidence: 4096})
		require.NoError(t, err)
		container := nativeBuiltins.NewBuiltInFunctionContainer()
		require.NoError(t, InstallEmergencyDestination(container, function, ready))
		installed, err := container.Get(emergencyHeadCarrierFunction)
		require.NoError(t, err)
		parts := bytes.Split(leg.Data, []byte{'@'})
		require.Len(t, parts, 6)
		body, err := hex.DecodeString(string(parts[1]))
		require.NoError(t, err)
		work, err := hex.DecodeString(string(parts[2]))
		require.NoError(t, err)
		input := &vmcommon.ContractCallInput{Function: emergencyHeadCarrierFunction, RecipientAddr: bytes.Clone(leg.RcvAddr),
			VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(leg.SndAddr), CallValue: big.NewInt(0),
				CallType: vmData.AsynchronousCall, GasPrice: leg.GasPrice, GasProvided: leg.GasLimit,
				OriginalTxHash: bytes.Clone(leg.OriginalTxHash), Arguments: [][]byte{body, work}}}
		shardJournalBefore := local.n.store.JournalLen()
		shardMeter, stopShardMeter := sp238Metered(local.n.store)
		currentOutput, err := installed.ProcessBuiltinFunction(nil, nil, input)
		shardNativeWork := shardMeter.work
		stopShardMeter()
		require.NoError(t, err)
		t.Logf("R2 STOCK current-shard=%d native-work loads=%d saves=%d reads=%d read-bytes=%d writes=%d written-bytes=%d",
			shard, shardNativeWork.Loads, shardNativeWork.Saves, shardNativeWork.Reads, shardNativeWork.ReadBytes, shardNativeWork.Writes, shardNativeWork.WrittenBytes)
		require.LessOrEqual(t, priceNativeWork(shardNativeWork), selectedPrice.Destination)
		require.GreaterOrEqual(t, leg.GasLimit-currentOutput.GasRemaining, priceNativeWork(shardNativeWork))
		t.Logf("R2 STOCK current-shard=%d priced-gas=%d selected=%d", shard, priceNativeWork(shardNativeWork), selectedPrice.Destination)
		t.Logf("R2 TEST-ONLY current-shard=%d input-bytes=%d witness-bytes=%d used-gas=%d journal-entries=%d",
			shard, len(body)+len(work), len(evidence), leg.GasLimit-currentOutput.GasRemaining,
			local.n.store.JournalLen()-shardJournalBefore)
		_, err = local.o.ReadReplicaHistory(s, 2)
		require.ErrorIs(t, err, ErrEmergencyHead)
		local.finalize(lb)
		old, err := local.o.ReadReplicaHistory(s, 1)
		require.NoError(t, err)
		require.False(t, old.Active)
		newHead, err := local.o.ReadReplicaHistory(s, 2)
		require.NoError(t, err)
		require.True(t, newHead.Active)
		currentShards[shard] = shardResult{node: local, output: currentOutput, leg: leg, pricedWork: priceNativeWork(shardNativeWork)}
	}
	_, err = r.ReadPreOpenEffectInventory(s.Token, meta.p.context.CEBEpoch, meta.p.context.CEBHash)
	require.Error(t, err, "the current head has not received terminal shard ACKs")
	for shard, result := range currentShards {
		ackFixture, _ := f1EmergencyCanonicalProof(t, result.node, core.MetachainShardId, physical)
		first := meta.n.next(false).(*block.MetaBlockV3)
		first.ShardInfoProposal, first.ShardInfo = ackFixture.metas[0].ShardInfoProposal, ackFixture.metas[0].ShardInfo
		meta.n.run(first)
		second := meta.n.run(meta.n.next(false)).(*block.MetaBlockV3)
		third := meta.n.run(meta.n.next(false)).(*block.MetaBlockV3)
		ackFixture.metas = []*block.MetaBlockV3{first, second, third}
		ackFixture.rechain(t)
		ab := meta.n.next(false)
		require.NoError(t, meta.n.begin(ab))
		r.reader, err = NewConvergenceHost(ArgsConvergenceHost{Accounts: w.store, Records: meta.o.codec,
			Reader: ackFixture.reader, Block: meta.n.imp, Limits: sp223Ample(), EvidenceBytes: 1 << 20})
		require.NoError(t, err)
		replicaProof.evidence, replicaProof.available = sp223Evidence(t, ackFixture.w), false
		parts := bytes.Split(result.leg.Data, []byte{'@'})
		require.Len(t, parts, 6)
		callID, err := hex.DecodeString(string(parts[3]))
		require.NoError(t, err)
		callerCallID, err := hex.DecodeString(string(parts[4]))
		require.NoError(t, err)
		data := []byte("@00")
		for _, item := range result.output.ReturnData {
			data = append(data, []byte("@"+hexEncode(item))...)
		}
		callbackData, err := contexts.AppendAsyncArgumentsToCallbackCallData(hooks.NewVMCryptoHook(), data,
			&vmcommon.AsyncArguments{CallID: callID, CallerCallID: callerCallID}, parsers.NewCallArgsParser().ParseArguments)
		require.NoError(t, err)
		answerDataBudget := stockFee.MinGasLimit() + uint64(len(callbackData))*stockFee.GasPerDataByte()
		require.GreaterOrEqual(t, result.leg.GasLimit-result.output.GasRemaining, result.pricedWork+answerDataBudget)
		t.Logf("R2 STOCK current-shard=%d answer-data-bytes=%d native-answer-budget=%d charged-gas=%d",
			shard, len(callbackData), answerDataBudget, result.leg.GasLimit-result.output.GasRemaining)
		callback := &smartContractResult.SmartContractResult{Value: big.NewInt(0), SndAddr: registryDeltaSystemAddress(uint32(shard)),
			RcvAddr: bytes.Clone(core.ESDTSCAddress), CallType: vmData.AsynchronousCallBack, GasPrice: result.leg.GasPrice,
			GasLimit: result.output.GasRemaining, OriginalTxHash: bytes.Clone(result.leg.OriginalTxHash),
			OriginalSender: bytes.Clone(payer), Data: callbackData}
		selected, available, err := callbackReady.Ready(callback)
		require.NoError(t, err)
		require.True(t, selected)
		require.False(t, available)
		replicaProof.available = true
		selected, available, err = callbackReady.Ready(callback)
		require.NoError(t, err)
		require.True(t, selected)
		require.True(t, available)
		beforeRefund := len(w.results())
		ackJournalBefore := meta.n.store.JournalLen()
		ackMeter, stopAckMeter := sp238Metered(w.store.qualNativeStore)
		code, err := w.processor.ProcessSmartContractResult(callback)
		ackNativeWork := ackMeter.work
		stopAckMeter()
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, code)
		t.Logf("R2 STOCK current-ACK-shard=%d native-work loads=%d saves=%d reads=%d read-bytes=%d writes=%d written-bytes=%d",
			shard, ackNativeWork.Loads, ackNativeWork.Saves, ackNativeWork.Reads, ackNativeWork.ReadBytes, ackNativeWork.Writes, ackNativeWork.WrittenBytes)
		require.LessOrEqual(t, priceNativeWork(ackNativeWork), selectedPrice.Completion)
		t.Logf("R2 STOCK current-ACK-shard=%d priced-gas=%d selected=%d", shard, priceNativeWork(ackNativeWork), selectedPrice.Completion)
		t.Logf("R2 TEST-ONLY current-ACK-shard=%d callback-bytes=%d witness-bytes=%d journal-entries=%d",
			shard, len(callbackData), len(replicaProof.evidence), meta.n.store.JournalLen()-ackJournalBefore)
		refunded := false
		for _, forwarded := range w.results()[beforeRefund:] {
			scr, ok := forwarded.(*smartContractResult.SmartContractResult)
			if ok && bytes.Equal(scr.RcvAddr, payer) && scr.Value != nil && scr.Value.Sign() > 0 {
				refundGas, remainder := new(big.Int).QuoRem(scr.Value, new(big.Int).SetUint64(callback.GasPrice), new(big.Int))
				require.Zero(t, remainder.Sign())
				require.True(t, refundGas.IsUint64())
				charged := callback.GasLimit - refundGas.Uint64()
				require.Equal(t, selectedPrice.Completion, charged)
				require.GreaterOrEqual(t, charged, priceNativeWork(ackNativeWork))
				refunded = true
			}
		}
		require.True(t, refunded, "current-head callback refund must reach the original payer")
		meta.n.commit(ab)
	}
	full, err := r.ReadPreOpenEffectInventory(s.Token, meta.p.context.CEBEpoch, meta.p.context.CEBHash)
	require.NoError(t, err)
	require.Len(t, full.Effects, 2)
}

// TEST ONLY: add bounded native V3 miniblock-header entries and rehash the
// canonical chain. The account trie proof and final head remain unchanged;
// the installed test source verifier must still authenticate the chain.
// This controls proof-envelope size without padding or altering proof bytes.
func x46MaxWitnessFixture(t *testing.T, f *canonicalTestFixture, evidence []byte) (*canonicalTestFixture, []byte) {
	t.Helper()
	if os.Getenv("X46_R2_MAX_WITNESS") != "1" {
		return f, evidence
	}
	require.Less(t, len(evidence), 4096)
	for count := 0; count <= 80; count++ {
		headers := make([]block.MiniBlockHeader, count)
		for i := range headers {
			identity := binary.BigEndian.AppendUint64([]byte("X46 TEST-ONLY miniblock "), uint64(i))
			headers[i] = block.MiniBlockHeader{Hash: qualA38Hash(identity), SenderShardID: 0,
				ReceiverShardID: core.MetachainShardId, TxCount: 1, Type: block.TxBlock}
		}
		f.metas[1].MiniBlockHeaders = headers
		for metachainSenders := 0; metachainSenders <= count; metachainSenders++ {
			if metachainSenders > 0 {
				headers[metachainSenders-1].SenderShardID = core.MetachainShardId
			}
			f.rechain(t)
			candidate := sp223Evidence(t, f.w)
			missing := 4096 - len(candidate)
			if missing < 0 {
				break
			}
			if missing > count {
				continue
			}
			for i := 0; i < missing; i++ {
				headers[i].TxCount = 128 // one extra native varint byte
			}
			f.rechain(t)
			candidate = sp223Evidence(t, f.w)
			require.Len(t, candidate, 4096)
			return f, candidate
		}
	}
	t.Fatal("cannot construct a 4096-byte authenticated native witness")
	return nil, nil
}
