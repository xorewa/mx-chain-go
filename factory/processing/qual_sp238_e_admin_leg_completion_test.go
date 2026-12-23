package processing

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/big"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// DEFECTS 78 (Lane E's finding; Claude A's decision (A), on owner decisions
// 29.2 A and 115 and Part A L5500): an admin leg reserves Destination +
// max(Success, Refund) and carries NO Completion; the driver's Acknowledge
// alone pays Completion. Before, the leg carried Completion too: its answer's
// callback then brought Success + Completion back, the reader used Success,
// and at a real price (Completion more than nine times Success) processor
// V2's upstream too-much-gas rule consumed the callback's whole gas as fee -
// the prepaid Completion burned - while the Acknowledge paid Completion again.
//
// qualSP238EAdminFlow is the installed path (this lane's copy of Lane S's
// world, qual_sp238_e_admin_answer_installed_test.go) through processor V2
// on both sides, under a given AdminEffect price SET in the node's schedule,
// for a given token and family: the driver's opening transaction (its unused
// gas the native refund), the six legs applied on the three shards, each
// answer read with no penalty, and the readiness established by the driver's
// Acknowledges, each paying Completion once.

func qualSP238EAdminFlow(t *testing.T, token, familyName string, price drwa.CarrierPrice) {
	t.Helper()
	family := familyName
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
	schedule := qualSP238HSchedule()
	for field, value := range map[string]uint64{"Source": price.Source, "Destination": price.Destination, "Success": price.Success,
		"Refund": price.Refund, "Completion": price.Completion} {
		schedule[drwa.CarrierCostSection][drwa.AdminEffectCarrierClass+field] = value
	}
	lease := qualSP238ELeaseWithSchedule(t, genesis, schedule)
	require.Len(t, qualA77Identity(t).Domain(), 32, "the real network domain's size")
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
	// Model the atomic registration records before the first carrier driver.
	qualSP238HRegisterFamily(t, meta.user, marshaller, func(raw []byte) []byte { return hasher.Compute(string(raw)) }, identity.Domain(), []byte(token), family)
	_, err = meta.user.Commit()
	require.NoError(t, err)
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
	code, err := metaLayer.txs.ProcessTransaction(open)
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
	// The six legs; at these prices the driver's transaction also gets the
	// native refund of the gas it did not use.
	var refunds []*smartContractResult.SmartContractResult
	allLegs := opened[:0:0]
	for _, scr := range opened {
		if bytes.HasPrefix(scr.Data, []byte(drwa.AdminEffectFunctionName+"@")) {
			allLegs = append(allLegs, scr)
			continue
		}
		refunds = append(refunds, scr)
	}
	require.Len(t, refunds, 1, "the driver's unused gas: the native refund")
	for _, refund := range refunds {
		require.Equal(t, driver, refund.RcvAddr, "the only other result: the driver's refund")
		require.Equal(t, vmData.DirectCall, refund.CallType)
	}
	opened = allLegs
	require.Len(t, opened, 6, "two legs per shard")
	for _, leg := range opened {
		require.Equal(t, vmData.AsynchronousCall, leg.CallType, "a native asynchronous call")
		require.EqualValues(t, price.Destination+max(price.Success, price.Refund), leg.GasLimit, "Destination + max(Success, Refund): no Completion (DEFECTS 78)")
	}

	// 2. Each shard processes its legs as the results they are, through its
	// processor V2; 3. the metachain processes what each shard sent it.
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
			legCode, legErr := shardLayer.scrs.ProcessSmartContractResult(leg)
			produced, legLogs := shardLayer.take()
			t.Logf("LEAD67 shard %d leg %d: code=%v err=%v produced=%d logs=%q", shard, i, legCode, legErr, len(produced), qualSP238EAnswerLogs(legLogs))
			require.NoError(t, legErr)
			require.Equal(t, vmcommon.Ok, legCode, "the shard applies the leg")
			require.Len(t, produced, 1, "the leg produces exactly one result")
			answer := produced[0]
			t.Logf("LEAD67 shard %d leg %d answer: rcv=%s calltype=%d gas=%d value=%s data=%.200q", shard, i, hex.EncodeToString(answer.RcvAddr),
				answer.CallType, answer.GasLimit, answer.Value, answer.Data)
			require.Equal(t, core.ESDTSCAddress, answer.RcvAddr, "to the metachain ESDT system contract")
			require.Equal(t, vmData.AsynchronousCallBack, answer.CallType, "the native async callback")
			require.EqualValues(t, max(price.Success, price.Refund), answer.GasLimit, "what the carrier brought less the destination work: the answer's gas only")
			require.True(t, bytes.HasPrefix(answer.Data, []byte("@00@"+hex.EncodeToString([]byte(drwa.AdminEffectFunctionName))+"@")), "return code Ok, the carrier's name, then the identifiers")

			before := new(big.Int).Set(metaLayer.fees.GetAccumulatedFees())
			answerCode, answerErr := metaLayer.scrs.ProcessSmartContractResult(answer)
			results, answerLogs := metaLayer.take()
			consumed := new(big.Int).Sub(metaLayer.fees.GetAccumulatedFees(), before)
			t.Logf("LEAD67 meta answer (shard %d leg %d): code=%v err=%v fatal=%v consumed=%s results=%d logs=%q", shard, i, answerCode, answerErr,
				answerErr != nil && errors.Is(answerErr, vm.ErrDRWAExecution), consumed, len(results), qualSP238EAnswerLogs(answerLogs))
			require.NoError(t, answerErr, "not the fatal class")
			require.Equal(t, vmcommon.Ok, answerCode, "the answer is read (AdminEffects.Answer)")
			// The callback carries the answer's gas only: the reader uses
			// Success, nothing is penalised, and what it does not use (a
			// larger Refund entry) is the native refund.
			retained, readErr := owners.DRWACarrierFunding().Read(drwa.AdminEffectCarrierClass, ids[0])
			require.NoError(t, readErr)
			require.Equal(t, price, retained.Price, "the price under test")
			require.Len(t, answerLogs, 2)
			require.Equal(t, "writeLog", string(answerLogs[0].Identifier))
			require.Equal(t, [][]byte{[]byte("@6f6b")}, answerLogs[0].Data, "@ok")
			require.NotContains(t, string(bytes.Join(answerLogs[0].Topics, nil)), "too much gas", "no too-much-gas penalty")
			require.Equal(t, "completedTxEvent", string(answerLogs[1].Identifier))
			require.Zero(t, consumed.Cmp(new(big.Int).SetUint64(retained.Price.Success)), "only the answer work consumed as fee")
			if unused := answer.GasLimit - retained.Price.Success; unused > 0 {
				require.Len(t, results, 1, "the native refund")
				require.Zero(t, results[0].Value.Cmp(new(big.Int).SetUint64(unused)))
			} else {
				require.Empty(t, results, "nothing unused")
			}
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
			key, _, appliedErr := drwaAdminEffectFunctionOf(shards[shard].builtIns).AppliedLeg(id)
			require.NoError(t, appliedErr)
			evidence := final.evidence(int(shard), shards[shard].store, key)
			acknowledge := qualSP225ESDTCall(drwa.AdminEffectAcknowledgeFunctionName, id, binary.BigEndian.AppendUint32(nil, shard), evidence)
			acknowledge.CurrentTxHash, acknowledge.GasProvided = hasher.Compute("acknowledge"), 1<<30
			credited := run(acknowledge)
			t.Logf("LEAD67 Acknowledge effect %x shard %d: code=%v msg=%q gas used=%d", id[:4], shard, credited.ReturnCode, credited.ReturnMessage,
				uint64(1<<30)-credited.GasRemaining)
			require.Equal(t, vmcommon.Ok, credited.ReturnCode, credited.ReturnMessage)
			require.Equal(t, price.Completion, uint64(1<<30)-credited.GasRemaining, "the Acknowledge pays Completion, once")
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

// At a REAL price - the one measured for the class (529c70b6af) - on the
// installed world's own token and family.
func TestQualSP238TheAdminLegsAnswerAtARealPriceCarriesTheAnswerGasOnly(t *testing.T) {
	qualSP238EAdminFlow(t, "FRESH-abcdef", qualSP238HFamilyOf(nil),
		drwa.CarrierPrice{Source: 33863650, Destination: 8818550, Success: 533350, Refund: 0, Completion: 10675750})
}
