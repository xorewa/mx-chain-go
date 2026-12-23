package processing

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"path/filepath"
	"strings"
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
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
)

// DEFECTS 76, RegistryDelta, end to end through processor V2 on both sides:
// the member of a token of the MAXIMUM configuration - 17 characters,
// DynamicSemiFungibleESDT, with the real creator's nine withheld results - is
// funded at the class's maximum price with exactly its reservation (one unit
// less refused), and each shard's delta, sent by the redrive driver's
// TRANSACTION (the same retained leg at the same gas as the registration's
// emission), is applied through the shard's processor V2 and its answer read
// through the metachain's: the delta carries Destination + Completion
// (Success 0: the reader consumes Completion only) and its retained limit;
// the shard charges exactly Destination (DEFECTS 80); the answer carries
// Completion, but the callback is only an arrival trigger and refunds its
// gas. The canonical four-argument receiving driver spends Completion and
// acknowledges the member.
// The world is this lane's installed one with the RegistryDelta price SET in
// the node's schedule.
func TestQualSP238AMaximumRegistryDeltaIsFundedAndAppliesUnderTheMaximumPrice(t *testing.T) {
	qualSP238ERegistryDeltaFlow(t, drwa.CarrierPrice{Source: 20286600, Destination: 2018000, Success: 0, Refund: 0, Completion: 4185600})
}

// Under 042955814c's price (226eb80c27's measurement, Success 81,500) the
// same member is NOT refused and does not fail: its Destination, below the
// maximum's work, is consumed whatever the work (under-pricing is silent);
// its Success, which no reader spends, comes back as the native refund.
func TestQualSP238AMaximumRegistryDeltaUnderThePreviousPrice(t *testing.T) {
	qualSP238ERegistryDeltaFlow(t, drwa.CarrierPrice{Source: 20748600, Destination: 1908000, Success: 81500, Refund: 0, Completion: 4188450})
}

func qualSP238ERegistryDeltaFlow(t *testing.T, price drwa.CarrierPrice) {
	t.Helper()
	const token = "ABCDEFGHIJ-0a1b2c"
	family := core.DynamicSFTESDT
	genesis, _ := qualSP238HGenesis(t)
	contractAccount, err := genesis.LoadAccount(core.ESDTSCAddress)
	require.NoError(t, err)
	record, err := (&marshal.GogoProtoMarshalizer{}).Marshal(&systemSmartContracts.ESDTDataV2{OwnerAddress: drwa.ReservedManagerAddress(),
		TokenName: []byte("MaximumToken"), TickerName: []byte("ABCDEFGHIJ"), TokenType: []byte(family)})
	require.NoError(t, err)
	require.NoError(t, contractAccount.(state.UserAccountHandler).SaveKeyValue([]byte(token), record))
	require.NoError(t, genesis.SaveAccount(contractAccount))
	_, err = genesis.Commit()
	require.NoError(t, err)
	schedule := qualSP238HSchedule()
	for field, value := range map[string]uint64{"Source": price.Source, "Destination": price.Destination, "Success": price.Success,
		"Refund": price.Refund, "Completion": price.Completion} {
		schedule[drwa.CarrierCostSection][drwa.RegistryDeltaCarrierClass+field] = value
	}
	lease := qualSP238ELeaseWithSchedule(t, genesis, schedule)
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
	qualSP238HPlantBeforeDrivers(t, meta.user, marshaller, func(raw []byte) []byte { return hasher.Compute(string(raw)) }, identity.Domain(), []byte(token), qualSP238HFamilyOf(nil))
	header := &block.MetaBlockV3{Nonce: 29, Round: 459, Epoch: 12, ChainID: []byte("unit-chain"),
		PrevHash: hasher.Compute("synthetic prior metachain block")}
	raw, err := marshaller.Marshal(header)
	require.NoError(t, err)
	require.NoError(t, owners.BeginBlock(header, hasher.Compute(string(raw))))

	// The member, funded as a registration funds it: the source and one delta
	// per shard, exactly; with the real creator's nine withheld results.
	leg := price.Destination + max(price.Success, price.Refund) + price.Completion
	exact := price.Source + 3*leg
	member := binary.BigEndian.AppendUint64([]byte(token), 0)
	quoted, err := owners.DRWACarrierFunding().Quote(drwa.RegistryDeltaCarrierClass, 3)
	require.NoError(t, err)
	require.Equal(t, exact, quoted)
	_, err = owners.DRWACarrierFunding().Accept(drwa.RegistryDeltaCarrierClass, member, 3, exact-1)
	require.Error(t, err, "one unit less than the reservation")
	reservation, err := owners.DRWACarrierFunding().Accept(drwa.RegistryDeltaCarrierClass, member, 3, exact)
	require.NoError(t, err)
	require.Zero(t, reservation.Remaining)
	require.Equal(t, leg, reservation.LegGas)
	var withheld []drwa.WithheldEffect
	index := uint32(0)
	for _, data := range []string{vmcommon.BuiltInFunctionESDTSetBurnRoleForAll + "@" + hex.EncodeToString([]byte(token)),
		core.ESDTSetTokenType + "@" + hex.EncodeToString([]byte(token)) + "@" + hex.EncodeToString([]byte(family)),
		vmcommon.BuiltInFunctionESDTUnSetBurnRoleForAll + "@" + hex.EncodeToString([]byte(token))} {
		for shard := byte(0); shard < 3; shard++ {
			index++
			destination := bytes.Clone(core.SystemAccountAddress)
			destination[31] = shard
			withheld = append(withheld, drwa.WithheldEffect{Destination: destination,
				Transfer: vmcommon.OutputTransfer{Index: index, Value: big.NewInt(0), Data: []byte(data)}})
		}
	}
	require.NoError(t, owners.DRWARegistrationEffects().Withhold(meta.user, []byte(token), 0, withheld))
	require.NoError(t, owners.DRWAOpenEffects().Initialize([]byte(token)))

	metaBuiltIns := qualSP225BuiltIns(t, meta.pcf, meta.user).BuiltInFunctionContainer()
	require.NoError(t, drwa.InstallMetachainCarrierNames(metaBuiltIns))
	metaLayer := qualSP238EAnswerNewLayer(t, meta.user, meta.hook, metaBuiltIns, lease.shards, meta.system, true)
	driver := bytes.Repeat([]byte{7}, 32)
	driver[31] = 0
	for shard := uint32(0); shard < 3; shard++ {
		// The redrive driver's transaction: the source and one delta.
		redrive := &transaction.Transaction{Nonce: uint64(shard), Value: big.NewInt(0), SndAddr: driver, RcvAddr: bytes.Clone(core.ESDTSCAddress),
			GasPrice: 1, GasLimit: 1 << 30, Data: []byte(drwa.RegistryDeltaRedriveFunctionName + "@" + hex.EncodeToString([]byte(token)) + "@" +
				hex.EncodeToString(binary.BigEndian.AppendUint32(nil, shard)))}
		code, processErr := metaLayer.txs.ProcessTransaction(redrive)
		require.NoError(t, processErr)
		require.Equal(t, vmcommon.Ok, code)
		sent, _ := metaLayer.take()
		var delta *smartContractResult.SmartContractResult
		for _, scr := range sent {
			if bytes.HasPrefix(scr.Data, []byte(drwa.RegistryDeltaFunctionName+"@")) {
				require.Nil(t, delta, "one delta")
				delta = scr
			}
		}
		require.NotNil(t, delta, "shard %d's delta", shard)
		require.Equal(t, vmData.AsynchronousCall, delta.CallType)
		require.Equal(t, leg, delta.GasLimit, "Destination + max(Success, Refund) + Completion")
		require.Equal(t, []string{drwa.RegistryDeltaFunctionName, hex.EncodeToString([]byte(token)), hex.EncodeToString(make([]byte, 8)),
			hex.EncodeToString(binary.BigEndian.AppendUint64(nil, price.Destination)),
			hex.EncodeToString(append(binary.BigEndian.AppendUint64([]byte(token), 0), byte(shard))), hex.EncodeToString(member), ""},
			strings.Split(string(delta.Data), "@"), "token, ordinal, the retained limit, the two async arguments, the empty locked gas")

		s := shards[shard]
		shardLayer := qualSP238EAnswerNewLayer(t, s.store, s.hook, s.builtIns, s.pcf.bootstrapComponents.ShardCoordinator(), nil, false)
		before := new(big.Int).Set(shardLayer.fees.GetAccumulatedFees())
		code, processErr = shardLayer.scrs.ProcessSmartContractResult(delta)
		require.NoError(t, processErr)
		require.Equal(t, vmcommon.Ok, code, "the shard applies the member")
		produced, _ := shardLayer.take()
		charged := new(big.Int).Sub(shardLayer.fees.GetAccumulatedFees(), before)
		require.Len(t, produced, 1)
		answer := produced[0]
		// The shard consumes exactly its retained Destination: the delta's
		// gas less what its answer carries back (DEFECTS 80). The shard
		// processor's fee accumulator records nothing for a successful
		// built-in result (measured, rd80e; on a refusal it records the
		// whole leg - TestQualSP238ARefusedAdminLegsCallbackLeavesTheMetachainAsBefore).
		require.Equal(t, price.Destination, delta.GasLimit-answer.GasLimit, "the shard consumes exactly its retained Destination")
		require.Zero(t, charged.Sign(), "no destination fee recorded for a successful built-in result")
		require.Equal(t, vmData.AsynchronousCallBack, answer.CallType)
		require.Equal(t, max(price.Success, price.Refund)+price.Completion, answer.GasLimit, "the answer carries Success and Completion")

		before = new(big.Int).Set(metaLayer.fees.GetAccumulatedFees())
		code, processErr = metaLayer.scrs.ProcessSmartContractResult(answer)
		require.NoError(t, processErr)
		require.Equal(t, vmcommon.Ok, code, "the member's acknowledgement")
		results, logs := metaLayer.take()
		consumed := new(big.Int).Sub(metaLayer.fees.GetAccumulatedFees(), before)
		require.Zero(t, consumed.Sign(), "the callback only triggers receiving and spends no completion")
		for _, entry := range logs {
			require.NotContains(t, string(bytes.Join(entry.Topics, nil)), "too much gas", "no too-much-gas penalty")
		}
		if unused := answer.GasLimit; unused > 0 {
			require.Len(t, results, 1, "the unused remainder, the native refund")
			require.Zero(t, results[0].Value.Cmp(new(big.Int).SetUint64(unused)))
		} else {
			require.Empty(t, results, "nothing unused, nothing refunded")
		}
	}
	creditCosts := make(map[uint32]uint64)
	qualSP238HCreditCopiedRegistry(t, meta, owners, shards, header, map[string]uint64{token: 0}, creditCosts)
	for shard := uint32(0); shard < 3; shard++ {
		consumed := new(big.Int).SetUint64(creditCosts[shard])
		require.Zero(t, consumed.Cmp(new(big.Int).SetUint64(price.Completion)), "the canonical receiver uses Completion")
	}
	acknowledged, err := owners.DRWARegistrationEffects().MemberAcknowledged([]byte(token))
	require.NoError(t, err)
	require.True(t, acknowledged, "the member acknowledged by every shard")
}
