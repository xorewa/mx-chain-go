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
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
)

// DEFECTS 72 / LEAD 73 evidence (measured for DEFECTS 67's Q2, Claude A, 30
// November 2026; run q2m-113517): a canonically REFUSED admin leg, through
// processor V2 on both sides, on the installed path (this lane's copy of Lane
// S's world, qual_sp238_e_admin_answer_installed_test.go). Asserted as
// measured; no price is pinned (the leg's gas is the world's schedule and is
// compared only with itself):
//   - at the shard: an ordinary user error, the leg's WHOLE gas consumed as
//     fee, one signalError with the destination's text, and one native
//     callback to the metachain ESDT system contract carrying NO gas;
//   - at the metachain: the callback IS executed; no DRWA reader takes it (its
//     second argument is the refusal text, not a carrier name); the ESDT
//     contract's own "invalid method to call" - an ordinary user error, not
//     the fatal class; no fee, no result, the root unchanged;
//   - no DRWA record changes: the effects' funding and OpenEffect bitmaps are
//     as before - a canonical rejection leaves the metachain as a leg in
//     flight or lost leaves it (Part A AR-13; LEAD 73).
func TestQualSP238ARefusedAdminLegsCallbackLeavesTheMetachainAsBefore(t *testing.T) {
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
	qualSP238HCreditCopiedRegistry(t, meta, owners, shards, header, map[string]uint64{token: 0})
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
	require.Len(t, opened, 6, "two legs per shard")
	for _, leg := range opened {
		require.Equal(t, vmData.AsynchronousCall, leg.CallType, "a native asynchronous call")
		require.EqualValues(t, 60000+9000, leg.GasLimit, "Destination + max(Success, Refund); no Completion (DEFECTS 78)")
	}

	// Shard 0 holds the token's global item with ANOTHER family's type; its
	// burn-normalisation leg (guarded by the type) is refused there.
	s := shards[0]
	itemKey := append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), token...)
	account, err := s.store.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	previous, _, _ := account.(state.UserAccountHandler).RetrieveValue(itemKey)
	t.Logf("Q2 shard 0 item before: %x", previous)
	require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(itemKey, []byte{0, 3}))
	require.NoError(t, s.store.SaveAccount(account))
	shardLayer := qualSP238EAnswerNewLayer(t, s.store, s.hook, s.builtIns, s.pcf.bootstrapComponents.ShardCoordinator(), nil, false)
	system := bytes.Clone(core.SystemAccountAddress)
	system[31] = 0
	var burnLeg *smartContractResult.SmartContractResult
	for _, leg := range opened {
		if bytes.Equal(leg.RcvAddr, system) {
			burnLeg = leg // the second leg to shard 0 is the burn-normalisation effect's
		}
	}
	require.NotNil(t, burnLeg)
	shardFeeBefore := new(big.Int).Set(shardLayer.fees.GetAccumulatedFees())
	legCode, legErr := shardLayer.scrs.ProcessSmartContractResult(burnLeg)
	produced, legLogs := shardLayer.take()
	shardFee := new(big.Int).Sub(shardLayer.fees.GetAccumulatedFees(), shardFeeBefore)
	t.Logf("Q2 shard leg: gas=%d code=%v err=%v shard fee=%s produced=%d logs=%q", burnLeg.GasLimit, legCode, legErr, shardFee, len(produced), qualSP238EAnswerLogs(legLogs))
	for i, r := range produced {
		t.Logf("Q2 produced %d: rcv=%s calltype=%d gas=%d value=%s data=%q", i, hex.EncodeToString(r.RcvAddr), r.CallType, r.GasLimit, r.Value, r.Data)
	}
	// The route's reviewed public text is stable; the underlying typed
	// materialization error remains internal to the destination.
	const refusal = "invalid DRWA admin effect"
	const internalRefusal = "DRWA token type is not materialized on this shard"
	require.NoError(t, legErr)
	require.Equal(t, vmcommon.UserError, legCode, "the destination refuses: an ordinary user error")
	require.Zero(t, shardFee.Cmp(new(big.Int).SetUint64(burnLeg.GasLimit)), "the leg's whole gas consumed at the shard")
	require.Len(t, legLogs, 1)
	require.Equal(t, "signalError", string(legLogs[0].Identifier))
	require.Contains(t, string(bytes.Join(legLogs[0].Topics, nil)), refusal)
	require.NotContains(t, string(bytes.Join(legLogs[0].Topics, nil)), internalRefusal)
	require.Len(t, produced, 1, "one native callback leaves for the metachain")
	answer := produced[0]
	require.Equal(t, core.ESDTSCAddress, answer.RcvAddr)
	require.Equal(t, vmData.AsynchronousCallBack, answer.CallType)
	require.Zero(t, answer.GasLimit, "the refusal answer carries no gas")
	require.Zero(t, answer.Value.Sign())
	require.True(t, bytes.HasPrefix(answer.Data, []byte("@04@"+hex.EncodeToString([]byte(refusal))+"@")), "the return code, then the refusal text")
	require.NotContains(t, string(answer.Data), hex.EncodeToString([]byte(internalRefusal)), "internal detail must not be returned to the caller")

	fundingBefore := make([]*drwa.CarrierFundingState, 0, len(ids))
	for _, id := range ids {
		funded, readErr := owners.DRWACarrierFunding().Read(drwa.AdminEffectCarrierClass, id)
		require.NoError(t, readErr)
		fundingBefore = append(fundingBefore, funded)
	}
	openBefore := make([]*drwa.OpenAdminEffect, 0, len(ids))
	for _, id := range ids {
		o, readErr := owners.DRWAAdminEffects().Read(id)
		require.NoError(t, readErr)
		openBefore = append(openBefore, o)
	}
	rootBefore, err := meta.user.RootHash()
	require.NoError(t, err)
	journalBefore := meta.user.JournalLen()
	metaFeeBefore := new(big.Int).Set(metaLayer.fees.GetAccumulatedFees())
	answerCode, answerErr := metaLayer.scrs.ProcessSmartContractResult(answer)
	results, answerLogs := metaLayer.take()
	metaFee := new(big.Int).Sub(metaLayer.fees.GetAccumulatedFees(), metaFeeBefore)
	rootAfter, err := meta.user.RootHash()
	require.NoError(t, err)
	t.Logf("Q2 meta callback: code=%v err=%v fatal=%v meta fee=%s results=%d logs=%q journal %d->%d root changed=%v",
		answerCode, answerErr, answerErr != nil && errors.Is(answerErr, vm.ErrDRWAExecution), metaFee, len(results),
		qualSP238EAnswerLogs(answerLogs), journalBefore, meta.user.JournalLen(), !bytes.Equal(rootBefore, rootAfter))
	for i, r := range results {
		t.Logf("Q2 meta result %d: rcv=%s calltype=%d gas=%d value=%s data=%q", i, hex.EncodeToString(r.RcvAddr), r.CallType, r.GasLimit, r.Value, r.Data)
	}
	require.NoError(t, answerErr, "not the fatal class")
	require.Equal(t, vmcommon.UserError, answerCode)
	require.Zero(t, metaFee.Sign(), "no gas: no fee at the metachain")
	require.Empty(t, results, "nothing refunded")
	require.Len(t, answerLogs, 1)
	require.Equal(t, "signalError", string(answerLogs[0].Identifier))
	require.Contains(t, string(bytes.Join(answerLogs[0].Topics, nil)), "invalid method to call", "the ESDT contract's own answer: no DRWA reader takes it")
	require.Equal(t, rootBefore, rootAfter, "nothing written")
	for i, id := range ids {
		funded, readErr := owners.DRWACarrierFunding().Read(drwa.AdminEffectCarrierClass, id)
		require.NoError(t, readErr)
		o, readErr := owners.DRWAAdminEffects().Read(id)
		require.NoError(t, readErr)
		require.Equal(t, fundingBefore[i], funded, "the funding record unchanged")
		require.Equal(t, openBefore[i], o, "the OpenEffect unchanged: open, no bit")
		require.NotNil(t, o)
		require.Equal(t, []byte{0}, o.Acknowledged)
	}
}
