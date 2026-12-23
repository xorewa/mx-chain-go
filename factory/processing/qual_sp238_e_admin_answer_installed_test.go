package processing

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/big"
	"path/filepath"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/block/postprocess"
	"github.com/multiversx/mx-chain-go/process/coordinator"
	"github.com/multiversx/mx-chain-go/process/drwa"
	processFactory "github.com/multiversx/mx-chain-go/process/factory"
	"github.com/multiversx/mx-chain-go/process/factory/containers"
	processMock "github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/process/smartContract/processorV2"
	"github.com/multiversx/mx-chain-go/process/smartContract/scrCommon"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/guardianMocks"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/txcache"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
)

// DEFECTS 67, remedy (1), on the INSTALLED path. Lane S's measurement
// (3b750645c4, factory/processing/qual_lead67_s_admin_answer_test.go,
// TestQualLEAD67TheAdminLegsNativeAnswerMeasured) found every admin leg's
// native answer ending at the ESDT contract's "invalid method to call", its
// whole gas burned. This test is that world - Lane S's processing layers and
// its copy of Lane H's path, copied here under this file's names (Lane S's
// file untouched; it is not on this line) - with the measurement INVERTED:
//   - each of the six answers is read: Ok, no signalError, not the fatal class;
//   - it applies no outcome and sets no bit (owner decision 29.1 A);
//   - only the answer work is used, the rest of the callback's gas refunded;
//   - the outcome, and the readiness, only by the driver's Acknowledge with
//     evidence (29.2 A).

type qualSP238EAnswerLayer struct {
	txs     process.TransactionProcessor
	scrs    process.SmartContractResultProcessor
	results []data.TransactionHandler
	logs    []*vmcommon.LogEntry
	fees    process.TransactionFeeHandler
}

func qualSP238EAnswerFees() *economicsmocks.EconomicsHandlerMock {
	return &economicsmocks.EconomicsHandlerMock{
		ComputeTxFeeCalled: func(tx data.TransactionWithFeeHandler) *big.Int {
			return core.SafeMul(tx.GetGasLimit(), tx.GetGasPrice())
		},
		ComputeFeeForProcessingCalled: func(tx data.TransactionWithFeeHandler, gas uint64) *big.Int {
			return core.SafeMul(tx.GetGasPrice(), gas)
		},
		ComputeGasLimitCalled:     func(data.TransactionWithFeeHandler) uint64 { return 1 },
		MaxGasLimitPerBlockCalled: func(uint32) uint64 { return 1 << 40 },
		MaxGasLimitPerTxCalled:    func() uint64 { return 1 << 40 },
	}
}

// qualSP238EAnswerNewLayer builds a processor V2 (and, on the metachain, its
// transaction processor) over a node's accounts, hook and REAL built-ins.
func qualSP238EAnswerNewLayer(t *testing.T, accounts state.AccountsAdapter, hook process.BlockChainHookHandler,
	builtIns vmcommon.BuiltInFunctionContainer, shards sharding.Coordinator, system vmcommon.VMExecutionHandler, meta bool) *qualSP238EAnswerLayer {
	t.Helper()
	l := &qualSP238EAnswerLayer{fees: postprocess.NewFeeAccumulator()}
	converter := testscommon.NewPubkeyConverterMock(32)
	flags := qualSP225Flags()
	fees := qualSP238EAnswerFees()
	vms := containers.NewVirtualMachinesContainer()
	if system != nil {
		require.NoError(t, vms.Add(processFactory.SystemVirtualMachine, system))
	}
	esdtParser, err := parsers.NewESDTTransferParser(&marshal.GogoProtoMarshalizer{})
	require.NoError(t, err)
	nativeKinds, err := coordinator.NewTxTypeHandler(coordinator.ArgNewTxTypeHandler{
		PubkeyConverter: converter, ShardCoordinator: shards, BuiltInFunctions: builtIns,
		ArgumentParser: parsers.NewCallArgsParser(), ESDTTransferParser: esdtParser, EnableEpochsHandler: flags,
	})
	require.NoError(t, err)
	var kinds process.TxTypeHandler = nativeKinds
	if !meta {
		// As newShardBlockProcessor builds a DRWA execution shard (owner entry
		// 331 option C): the native carrier delivery keeps its built-in call
		// type through the native-carrier classifier.
		kinds, err = drwa.NewNativeCarrierTxTypes(nativeKinds, builtIns)
		require.NoError(t, err)
	}
	forwarder := &processMock.IntermediateTransactionHandlerMock{AddIntermediateTransactionsCalled: func(txs []data.TransactionHandler, _ []byte) error {
		l.results = append(l.results, txs...)
		return nil
	}}
	logs := &processMock.TxLogsProcessorStub{SaveLogCalled: func(_ []byte, _ data.TransactionHandler, entries []*vmcommon.LogEntry) error {
		l.logs = append(l.logs, entries...)
		return nil
	}}
	contracts, err := processorV2.NewSmartContractProcessorV2(scrCommon.ArgsNewSmartContractProcessor{
		VmContainer: vms, ArgsParser: smartContract.NewArgumentParser(), Hasher: integrationtests.TestHasher, Marshalizer: &marshal.GogoProtoMarshalizer{},
		AccountsDB: accounts, BlockChainHook: hook, BuiltInFunctions: builtIns,
		PubkeyConv: converter, ShardCoordinator: shards, ScrForwarder: forwarder, BadTxForwarder: forwarder,
		TxFeeHandler: l.fees, TxLogsProcessor: logs, EconomicsFee: fees,
		TxTypeHandler: kinds, GasHandler: &testscommon.GasHandlerStub{}, EnableEpochsHandler: flags,
		EnableRoundsHandler: &testscommon.EnableRoundsHandlerStub{},
		GasSchedule:         testscommon.NewGasScheduleNotifierMock(qualSP238HSchedule()), WasmVMChangeLocker: &sync.RWMutex{},
		VMOutputCacher: txcache.NewDisabledCache(),
	})
	require.NoError(t, err)
	l.scrs = contracts
	if meta {
		l.txs, err = nativeValidation.NewMetaTxProcessor(nativeValidation.ArgsNewMetaTxProcessor{
			Hasher: integrationtests.TestHasher, Marshalizer: &marshal.GogoProtoMarshalizer{}, Accounts: accounts, PubkeyConv: converter,
			ShardCoordinator: shards, ScProcessor: contracts, TxTypeHandler: kinds, EconomicsFee: fees, EnableEpochsHandler: flags,
			GuardianChecker: &guardianMocks.GuardedAccountHandlerStub{}, TxVersionChecker: &testscommon.TxVersionCheckerStub{},
		})
		require.NoError(t, err)
	}
	return l
}

func (l *qualSP238EAnswerLayer) take() ([]*smartContractResult.SmartContractResult, []*vmcommon.LogEntry) {
	var scrs []*smartContractResult.SmartContractResult
	for _, r := range l.results {
		if scr, ok := r.(*smartContractResult.SmartContractResult); ok {
			scrs = append(scrs, scr)
		}
	}
	logs := l.logs
	l.results, l.logs = nil, nil
	return scrs, logs
}

func qualSP238EAnswerLogs(logs []*vmcommon.LogEntry) []string {
	out := make([]string, 0, len(logs))
	for _, entry := range logs {
		topics := make([]string, 0, len(entry.Topics))
		for _, topic := range entry.Topics {
			topics = append(topics, string(topic))
		}
		out = append(out, string(entry.Identifier)+"|"+hex.EncodeToString(entry.Address)+"|"+hex.EncodeToString(bytes.Join(entry.Topics, []byte{'|'}))+
			"|"+hex.EncodeToString(bytes.Join(entry.Data, []byte{'|'})))
	}
	return out
}

func TestQualSP238TheAdminLegsNativeAnswerIsReadAndItsGasRefunded(t *testing.T) {
	const token = "FRESH-abcdef"
	family := qualSP238HFamilyOf(nil)
	// ---- Copied from qualSP238HPathTo (Lane H), up to the member acknowledged. ----
	genesis, _ := qualSP238HGenesis(t)
	contractAccount, err := genesis.LoadAccount(core.ESDTSCAddress)
	require.NoError(t, err)
	record, err := (&marshal.GogoProtoMarshalizer{}).Marshal(&systemSmartContracts.ESDTDataV2{OwnerAddress: drwa.ReservedManagerAddress(),
		TokenName: []byte("FreshToken"), TickerName: []byte("FRESH"), TokenType: []byte(family)})
	require.NoError(t, err)
	require.NoError(t, contractAccount.(state.UserAccountHandler).SaveKeyValue([]byte(token), record))
	require.NoError(t, genesis.SaveAccount(contractAccount))
	_, err = genesis.Commit()
	require.NoError(t, err)
	lease := qualSP238HLeaseNewWithFactory(t, genesis, qualSP238HClassifiedR1(t))
	meta, owners := lease.node, lease.owners
	shards := []*qualSP222Shard{qualSP238HShardOf(t, 0), qualSP238HShardOf(t, 1), qualSP238HShardOf(t, 2)}
	for _, s := range shards {
		require.NoError(t, s.handler.BeginExecution())
	}
	identity := qualA77Identity(t)
	for _, pcf := range []*processComponentsFactory{meta.pcf, shards[0].pcf, shards[1].pcf, shards[2].pcf} {
		unit, openErr := pcf.drwaIdentityOwner.open(filepath.Join(t.TempDir(), "chain-specific"), qualA77IdentityParameters(),
			identity, qualA77IdentityFresh(identity))
		require.NoError(t, openErr)
		t.Cleanup(func() { _ = unit.Close() })
	}
	marshaller, hasher := meta.pcf.coreData.InternalMarshalizer(), meta.pcf.coreData.Hasher()
	qualSP238HPlantBeforeDrivers(t, meta.user, marshaller, func(raw []byte) []byte { return hasher.Compute(string(raw)) }, identity.Domain(), []byte(token), family)
	header := &block.MetaBlockV3{Nonce: 29, Round: 459, Epoch: 12, ChainID: []byte("unit-chain"),
		PrevHash: hasher.Compute("synthetic prior metachain block")}
	raw, err := marshaller.Marshal(header)
	require.NoError(t, err)
	require.NoError(t, owners.BeginBlock(header, hasher.Compute(string(raw))))
	member := binary.BigEndian.AppendUint64([]byte(token), 0)
	_, err = owners.DRWACarrierFunding().Accept(drwa.RegistryDeltaCarrierClass, member, 3, 4000+3*60000)
	require.NoError(t, err)
	require.NoError(t, owners.DRWARegistrationEffects().Withhold(meta.user, []byte(token), 0, nil))
	require.NoError(t, owners.DRWAOpenEffects().Initialize([]byte(token)))
	run := func(input *vmcommon.ContractCallInput) *vmcommon.VMOutput {
		t.Helper()
		output, runErr := meta.system.RunSmartContractCall(input)
		require.NoError(t, runErr)
		return output
	}
	for shard := uint32(0); shard < 3; shard++ {
		sent := run(qualSP225ESDTCall(drwa.RegistryDeltaRedriveFunctionName, []byte(token), binary.BigEndian.AppendUint32(nil, shard)))
		require.Equal(t, vmcommon.Ok, sent.ReturnCode, sent.ReturnMessage)
		calls := qualSP222Released(t, sent, uint8(shard))
		require.Len(t, calls, 1)
		calls[0].CurrentTxHash = []byte("delta")
		result, callErr := shards[shard].hook.ProcessBuiltInFunction(calls[0])
		require.NoError(t, callErr)
		require.Equal(t, vmcommon.Ok, result.ReturnCode)
		require.Equal(t, vmcommon.Ok, run(qualSP238Callback(token, 0, uint8(shard), 60000)).ReturnCode)
	}
	registryFinal := qualSP238HCreditCopiedRegistry(t, meta, owners, shards, header, map[string]uint64{token: 0})
	acknowledged, err := owners.DRWARegistrationEffects().MemberAcknowledged([]byte(token))
	require.NoError(t, err)
	require.True(t, acknowledged)
	// ---- End of the copy. ----

	// The metachain's processing layer over its REAL built-ins.
	metaBuiltIns := qualSP225BuiltIns(t, meta.pcf, meta.user).BuiltInFunctionContainer()
	require.NoError(t, drwa.InstallMetachainCarrierNames(metaBuiltIns))
	metaLayer := qualSP238EAnswerNewLayer(t, meta.user, meta.hook, metaBuiltIns, lease.shards, meta.system, true)

	// 1. The driver's readiness opening, as a transaction from a shard-0 sender.
	driver := bytes.Repeat([]byte{7}, 32)
	driver[31] = 0
	open := &transaction.Transaction{Nonce: 0, Value: big.NewInt(0), SndAddr: driver, RcvAddr: bytes.Clone(core.ESDTSCAddress),
		GasPrice: 1, GasLimit: 1 << 30, Data: []byte(drwa.RegistrationReadinessFunctionName + "@" + hex.EncodeToString([]byte(token)))}
	openFeeBefore := new(big.Int).Set(metaLayer.fees.GetAccumulatedFees())
	code, err := metaLayer.txs.ProcessTransaction(open)
	openFee := new(big.Int).Sub(metaLayer.fees.GetAccumulatedFees(), openFeeBefore)
	t.Logf("R22_NATIVE_ORIGIN_MEASURE provided=%d fee=%s price=%d", open.GasLimit, openFee, open.GasPrice)
	t.Logf("LEAD67 open: code=%v err=%v", code, err)
	opened, openLogs := metaLayer.take()
	t.Logf("LEAD67 open: %d results, logs %q", len(opened), qualSP238EAnswerLogs(openLogs))
	var legs []*smartContractResult.SmartContractResult
	for _, scr := range opened {
		t.Logf("LEAD67 open result: rcv=%s calltype=%d gas=%d value=%s data=%.160q", hex.EncodeToString(scr.RcvAddr), scr.CallType, scr.GasLimit, scr.Value, scr.Data)
		if bytes.Equal(scr.RcvAddr, func() []byte { a := bytes.Clone(core.SystemAccountAddress); a[31] = 0; return a }()) &&
			bytes.HasPrefix(scr.Data, []byte(drwa.AdminEffectFunctionName+"@")) {
			legs = append(legs, scr)
		}
	}
	ids, err := owners.DRWABurnForAllReadiness().Effects([]byte(token))
	t.Logf("LEAD67 effects: %d err=%v", len(ids), err)
	require.NotEmpty(t, legs, "shard 0's admin legs among the metachain's results")

	require.Len(t, ids, 2, "the type effect and the burn-normalisation effect")
	require.Len(t, opened, 6, "two legs per shard")
	for _, leg := range opened {
		require.Equal(t, vmData.AsynchronousCall, leg.CallType, "a native asynchronous call")
		require.EqualValues(t, 60000+9000, leg.GasLimit, "Destination + max(Success, Refund); no Completion (DEFECTS 78)")
	}

	// 2. Each shard processes its legs as the results they are, through its
	// processor V2; 3. the metachain processes what each shard sent it.
	// The origin's registry reservation is a different class and cannot
	// supply work to the admin source continuation.
	registryBefore, err := owners.DRWACarrierFunding().Read(drwa.RegistryDeltaCarrierClass, member)
	require.NoError(t, err)
	require.NotNil(t, registryBefore)
	answered := 0
	var late *smartContractResult.SmartContractResult
	for shard := uint32(0); shard < 3; shard++ {
		s := shards[shard]
		shardLayer := qualSP238EAnswerNewLayer(t, s.store, s.hook, s.builtIns, s.pcf.bootstrapComponents.ShardCoordinator(), nil, false)
		system := bytes.Clone(core.SystemAccountAddress)
		system[31] = byte(shard)
		for i, leg := range opened {
			if !bytes.Equal(leg.RcvAddr, system) {
				continue
			}
			shardFeeBefore := new(big.Int).Set(shardLayer.fees.GetAccumulatedFees())
			legCode, legErr := shardLayer.scrs.ProcessSmartContractResult(leg)
			produced, legLogs := shardLayer.take()
			shardFee := new(big.Int).Sub(shardLayer.fees.GetAccumulatedFees(), shardFeeBefore)
			t.Logf("LEAD67 shard %d leg %d: code=%v err=%v produced=%d logs=%q", shard, i, legCode, legErr, len(produced), qualSP238EAnswerLogs(legLogs))
			require.NoError(t, legErr)
			require.Equal(t, vmcommon.Ok, legCode, "the shard applies the leg")
			require.Len(t, produced, 1, "the leg produces exactly one result")
			answer := produced[0]
			t.Logf("LEAD67 shard %d leg %d answer: rcv=%s calltype=%d gas=%d value=%s data=%.200q", shard, i, hex.EncodeToString(answer.RcvAddr),
				answer.CallType, answer.GasLimit, answer.Value, answer.Data)
			require.Equal(t, core.ESDTSCAddress, answer.RcvAddr, "to the metachain ESDT system contract")
			require.Equal(t, vmData.AsynchronousCallBack, answer.CallType, "the native async callback")
			require.EqualValues(t, 9000, answer.GasLimit, "what the carrier brought less the destination work: the answer's gas")
			require.True(t, bytes.HasPrefix(answer.Data, []byte("@00@"+hex.EncodeToString([]byte(drwa.AdminEffectFunctionName))+"@")), "return code Ok, the carrier's name, then the identifiers")

			// Actual native serialization, not an invented handoff envelope.
			// The sole callback is already present while the shard writes are
			// uncommitted. No independently settled result is available yet.
			require.Positive(t, s.store.JournalLen())
			legRaw, marshalErr := marshaller.Marshal(leg)
			require.NoError(t, marshalErr)
			answerRaw, marshalErr := marshaller.Marshal(answer)
			require.NoError(t, marshalErr)
			// The fixture's fee accumulator and gas remaining are separate
			// observations: the processor can account a native fee differently
			// from the retained destination allocation. Do not equate them.
			t.Logf("R22_NATIVE_LEG_MEASURE shard=%d index=%d legData=%d legSCR=%d answerData=%d answerSCR=%d legGas=%d destinationAllocation=%d destinationFee=%s answerGas=%d precommitJournal=%d",
				shard, i, len(leg.Data), len(legRaw), len(answer.Data), len(answerRaw), leg.GasLimit, leg.GasLimit-answer.GasLimit, shardFee, answer.GasLimit, s.store.JournalLen())
			fundingBefore := make([]*drwa.CarrierFundingState, 0, len(ids))
			openBefore := make([]*drwa.OpenAdminEffect, 0, len(ids))
			for _, id := range ids {
				funded, readErr := owners.DRWACarrierFunding().Read(drwa.AdminEffectCarrierClass, id)
				require.NoError(t, readErr)
				require.NotNil(t, funded)
				require.Equal(t, funded.Price.Destination, leg.GasLimit-answer.GasLimit)
				fundingBefore = append(fundingBefore, funded)
				o, readErr := owners.DRWAAdminEffects().Read(id)
				require.NoError(t, readErr)
				require.NotNil(t, o)
				require.False(t, o.HasAcknowledged(shard), "delivery before answer provides no credit")
				openBefore = append(openBefore, o)
			}

			before := new(big.Int).Set(metaLayer.fees.GetAccumulatedFees())
			answerCode, answerErr := metaLayer.scrs.ProcessSmartContractResult(answer)
			results, answerLogs := metaLayer.take()
			consumed := new(big.Int).Sub(metaLayer.fees.GetAccumulatedFees(), before)
			t.Logf("LEAD67 meta answer (shard %d leg %d): code=%v err=%v fatal=%v consumed=%s results=%d logs=%q", shard, i, answerCode, answerErr,
				answerErr != nil && errors.Is(answerErr, vm.ErrDRWAExecution), consumed, len(results), qualSP238EAnswerLogs(answerLogs))
			require.NoError(t, answerErr, "not the fatal class")
			require.Equal(t, vmcommon.Ok, answerCode, "the answer is read (AdminEffects.Answer)")
			// The callback carries the answer's gas only (DEFECTS 78) and the
			// reader uses exactly it: the native completion ("@ok", then
			// completedTxEvent), no signalError, no too-much-gas penalty and
			// nothing left to refund. (Before DEFECTS 78 the leg carried
			// Completion too, which this world's small price kept under the
			// too-much-gas rule and refunded - 51,000 - to the ESDT system
			// contract.)
			retained, readErr := owners.DRWACarrierFunding().Read(drwa.AdminEffectCarrierClass, ids[0])
			require.NoError(t, readErr)
			require.EqualValues(t, 9000, retained.Price.Success, "the world's schedule")
			require.Len(t, answerLogs, 2)
			require.Equal(t, "writeLog", string(answerLogs[0].Identifier))
			require.Equal(t, [][]byte{[]byte("@6f6b")}, answerLogs[0].Data, "@ok")
			require.NotContains(t, string(bytes.Join(answerLogs[0].Topics, nil)), "too much gas")
			require.Equal(t, "completedTxEvent", string(answerLogs[1].Identifier), "the native completion of the callback, no signalError")
			require.Zero(t, consumed.Cmp(new(big.Int).SetUint64(retained.Price.Success)), "only the answer work consumed as fee")
			require.Empty(t, results, "nothing left to refund")
			for n, id := range ids {
				funded, readErr := owners.DRWACarrierFunding().Read(drwa.AdminEffectCarrierClass, id)
				require.NoError(t, readErr)
				require.Equal(t, fundingBefore[n], funded, "no retained continuation or outcome")
				o, readErr := owners.DRWAAdminEffects().Read(id)
				require.NoError(t, readErr)
				require.Equal(t, openBefore[n], o)
			}
			registryAfter, readErr := owners.DRWACarrierFunding().Read(drwa.RegistryDeltaCarrierClass, member)
			require.NoError(t, readErr)
			require.Equal(t, registryBefore, registryAfter)
			t.Logf("R22_NATIVE_ANSWER_MEASURE shard=%d index=%d consumed=%s carryAfter=%d results=%d", shard, i, consumed, answer.GasLimit-consumed.Uint64(), len(results))
			answered++
			if late == nil {
				late = answer
			}
		}
	}
	require.Equal(t, 6, answered)
	funding := func(label string) []*drwa.CarrierFundingState {
		states := make([]*drwa.CarrierFundingState, 0, len(ids))
		for _, id := range ids {
			funded, readErr := owners.DRWACarrierFunding().Read(drwa.AdminEffectCarrierClass, id)
			require.NoError(t, readErr)
			t.Logf("LEAD67 funding %s, effect %x: price=%+v legs=%d phase=%d outcomes=%x redrives=%d", label, id, funded.Price, funded.Legs, funded.Phase, funded.Outcomes, funded.Redrives)
			states = append(states, funded)
		}
		return states
	}
	for _, state := range funding("after the six callbacks") {
		for leg := uint32(0); leg < 3; leg++ {
			require.False(t, state.HasOutcome(leg), "the callback applies no outcome (owner decision 29.1 A)")
		}
	}
	require.Error(t, owners.DRWABurnForAllReadiness().Verify([]byte(token)), "the readiness is not established by the callbacks")

	// 4. The driver's Acknowledge on the same effects, from the canonical
	// evidence of each shard's applied item (Lane H's path, its finalisation
	// helper).
	final := qualSP238HContinueFinal(t, meta, owners, shards, registryFinal)
	for _, id := range ids {
		for shard := uint32(0); shard < 3; shard++ {
			key, value, appliedErr := drwaAdminEffectFunctionOf(shards[shard].builtIns).AppliedLeg(id)
			require.NoError(t, appliedErr)
			evidence := final.evidence(int(shard), shards[shard].store, key)
			t.Logf("R22_NATIVE_APPLIED_MEASURE shard=%d keyBytes=%d valueBytes=%d fixtureEvidenceBytes=%d", shard, len(key), len(value), len(evidence))
			acknowledge := qualSP225ESDTCall(drwa.AdminEffectAcknowledgeFunctionName, id, binary.BigEndian.AppendUint32(nil, shard), evidence)
			acknowledge.CurrentTxHash, acknowledge.GasProvided = hasher.Compute("acknowledge"), 1<<30
			credited := run(acknowledge)
			t.Logf("LEAD67 Acknowledge effect %x shard %d: code=%v msg=%q gas used=%d", id[:4], shard, credited.ReturnCode, credited.ReturnMessage,
				uint64(1<<30)-credited.GasRemaining)
			require.Equal(t, vmcommon.Ok, credited.ReturnCode, credited.ReturnMessage)
		}
	}
	for _, state := range funding("after the driver's Acknowledge") {
		for leg := uint32(0); leg < 3; leg++ {
			require.True(t, state.HasOutcome(leg), "the outcome is applied by the driver's Acknowledge")
		}
	}
	require.NoError(t, owners.DRWABurnForAllReadiness().Verify([]byte(token)), "the readiness established by the Acknowledges")

	// An answer that arrives after its effect closed is no answer of an open
	// effect: refused by the reader, the contract's own answer - an ordinary
	// denial, never the fatal class.
	lateCode, lateErr := metaLayer.scrs.ProcessSmartContractResult(late)
	_, lateLogs := metaLayer.take()
	require.NoError(t, lateErr, "not the fatal class")
	require.Equal(t, vmcommon.UserError, lateCode)
	require.Len(t, lateLogs, 1)
	require.Equal(t, "signalError", string(lateLogs[0].Identifier))
}

// The factory installs the reader with the registration owners, once, under
// the admin carrier's name; on a node without DRWA nothing is installed.
func TestQualSP238TheAdminAnswerReaderIsInstalledWithTheRegistrationOwners(t *testing.T) {
	read := func(*vmcommon.ContractCallInput) (uint64, error) { return 0, nil }
	enabled := qualSP225MetaNode(t, true, qualSP225GenesisStore(t, qualSP225Regulated))
	owners := qualSP238Owners(t, enabled)
	require.NoError(t, installDRWARegistrationOwners(enabled.owner, nil), "no metachain import owner: nothing installed")
	require.NoError(t, enabled.owner.SetCarrierOutcome(drwa.AdminEffectFunctionName, read), "control: the name is free before")

	other := qualSP225MetaNode(t, true, qualSP225GenesisStore(t, qualSP225Regulated))
	otherOwners := qualSP238Owners(t, other)
	require.NoError(t, installDRWARegistrationOwners(other.owner, otherOwners))
	require.ErrorIs(t, other.owner.SetCarrierOutcome(drwa.AdminEffectFunctionName, read), drwa.ErrInvalidRegistryRegistration, "the admin answer has its reader")
	// The control node, whose name was taken before the installation, is
	// refused the installation as a whole.
	require.ErrorIs(t, installDRWARegistrationOwners(enabled.owner, owners), drwa.ErrInvalidRegistryRegistration)
}
