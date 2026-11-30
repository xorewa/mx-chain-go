package drwa

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
)

// DEFECTS 76, RegistryDelta: the class's work grows with the token identifier
// (the member, its entry, the deltas and the answers carry it) and with the
// record of the native creator's withheld results (the source writes it). The
// class carries no network domain. The real native creator returns, for
// every family, nine results - ESDTSetBurnRoleForAll@token,
// ESDTSetTokenType@token@family and ESDTUnSetBurnRoleForAll@token, one per
// execution shard, in that order, with no sender, no asynchronous data and
// call type 0 (measured on the factory-built metachain, run wh1-124117:
// factory/processing TestQualSP238EWithheldRecordSurvey); the record is
// largest, 1,108 bytes, for DynamicSemiFungibleESDT with a 17-character
// token. The creator below returns exactly those results.

// sp238ERealCreatorResults is the native creator's output for a token of a
// family, as the real creator returns it.
func sp238ERealCreatorResults(token, family string, shards uint32, gasRemaining uint64) *vmcommon.VMOutput {
	output := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: gasRemaining, OutputAccounts: map[string]*vmcommon.OutputAccount{}}
	index := uint32(0)
	for _, data := range []string{vmcommon.BuiltInFunctionESDTSetBurnRoleForAll + "@" + hexEncode([]byte(token)),
		core.ESDTSetTokenType + "@" + hexEncode([]byte(token)) + "@" + hexEncode([]byte(family)),
		vmcommon.BuiltInFunctionESDTUnSetBurnRoleForAll + "@" + hexEncode([]byte(token))} {
		for shard := uint32(0); shard < shards; shard++ {
			address := registryDeltaSystemAddress(shard)
			account := output.OutputAccounts[string(address)]
			if account == nil {
				account = &vmcommon.OutputAccount{Address: address, BalanceDelta: big.NewInt(0)}
				output.OutputAccounts[string(address)] = account
			}
			index++
			account.OutputTransfers = append(account.OutputTransfers, vmcommon.OutputTransfer{Index: index, Value: big.NewInt(0), Data: []byte(data)})
		}
	}
	return output
}

// sp238ERegistryDeltaWork is the measured work of every entry.
type sp238ERegistryDeltaWork struct {
	source, destination, completion sp238Work
	carried, withheld               int
}

// sp238ERegistryDeltaMeasure measures the class's steps, as
// TestQualSP238RegistryDeltaCarrierWorkMeasured measures them, for a token
// and a family, with the real creator's results.
func sp238ERegistryDeltaMeasure(t *testing.T, token, family string) sp238ERegistryDeltaWork {
	t.Helper()
	const shards = uint32(3)
	base := sp279NewRegistry(t, shards)
	meta := &sp238Meter{AccountsAdapter: base.store}
	funding, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: meta, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: base.hasher,
		Block: base.block, Prices: &sp238Prices{}, Limits: base.limits, RecordBytes: 4096})
	require.NoError(t, err)
	effects, err := NewRegistrationEffectsOwner(ArgsRegistrationEffects{Accounts: meta, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: base.hasher, Block: base.block, Funding: funding, Gas: func() uint64 { return 0 }, Shards: shards, Limits: base.limits,
		RecordBytes: 4096})
	require.NoError(t, err)
	registration, boundary, err := NewRegistryRegistration(meta,
		&testscommon.ShardsCoordinatorMock{NoShards: shards, CurrentShard: core.MetachainShardId}, 8)
	require.NoError(t, err)
	require.NoError(t, registration.SetCarrierFunding(funding))
	require.NoError(t, registration.SetRegistrationEffects(effects))

	var m sp238ERegistryDeltaWork
	creator := func(state.AccountsAdapter) ([]byte, *vmcommon.VMOutput, error) {
		return []byte(token), sp238ERealCreatorResults(token, family, shards, sp279Total(sp279Delta, shards)), nil
	}
	m.source = meta.measure(t, func() error { return registration.RegisterToken(creator) })
	_, outputs, err := boundary.Commit()
	require.NoError(t, err)
	require.Len(t, outputs, 1)
	deltas := sp279Deltas(t, outputs[0])
	require.Len(t, deltas, int(shards))
	key, err := effects.key([]byte(token))
	require.NoError(t, err)
	account, err := effects.codec.state.systemAccount()
	require.NoError(t, err)
	record, _, err := account.RetrieveValue(key)
	require.NoError(t, err)
	m.withheld = len(record)

	shardStore := &sp238Meter{AccountsAdapter: qualContainmentStore(t)}
	registry, err := NewShardRegistry(shardStore, 1)
	require.NoError(t, err)
	require.NoError(t, registry.BeginExecution())
	delta := sp222Delta(token, 0)
	delta.RecipientAddr, delta.GasProvided = registryDeltaSystemAddress(1), deltas[1].GasLimit
	var answer *vmcommon.VMOutput
	m.destination = shardStore.measure(t, func() error {
		var e error
		answer, e = registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, delta)
		return e
	})
	require.Equal(t, vmcommon.Ok, answer.ReturnCode)
	m.carried = 1
	for _, argument := range answer.ReturnData {
		m.carried += len(argument)
	}
	m.completion = meta.measure(t, func() error {
		_, _, e := effects.Acknowledge(sp279Callback(token, 0, 1, sp279Delta.Success+sp279Delta.Completion))
		return e
	})
	return m
}

// sp238ERegistryDeltaPrice applies the rule of
// TestQualSP238RegistryDeltaCarrierWorkMeasured, with Success 0: the class's
// answer reader consumes Completion only, so Success is never spent and, like
// Refund, is 0 (Claude A's decision on DEFECTS 80, run rd76g). The answer's
// carried bytes stay measured (sp238ERegistryDeltaWork.carried).
func sp238ERegistryDeltaPrice(m sp238ERegistryDeltaWork) CarrierPrice {
	const (
		saveKeyValue, persistPerByte, storePerByte = 100000, 1000, 10000
		trieLoadPerNode, dataCopyPerByte           = 100000, 50
	)
	gas := func(w sp238Work) uint64 {
		return uint64(w.Writes)*saveKeyValue + uint64(w.WrittenBytes)*(persistPerByte+storePerByte) +
			uint64(w.Reads)*trieLoadPerNode + uint64(w.ReadBytes)*dataCopyPerByte
	}
	return CarrierPrice{Source: gas(m.source), Destination: gas(m.destination), Success: 0, Completion: gas(m.completion)}
}

// sp238ERegistryDeltaMaximum is the RegistryDelta carrier's PROVISIONAL,
// SYNTHETIC price (owner decision entry 50 B1) at the maximum of its inputs
// jointly - a 17-character token and DynamicSemiFungibleESDT, the creator's
// largest withheld record - measured with the real creator's results. It
// supersedes 042955814c's numbers (226eb80c27's measurement: a 12-character
// token and a synthetic creator without the family argument and with the ESDT
// contract as sender).
var sp238ERegistryDeltaMaximum = CarrierPrice{Source: 20286600, Destination: 2018000, Success: 0, Refund: 0, Completion: 4185600}

func TestQualSP238TheRegistryDeltaPriceIsTheMaximumOfEveryInput(t *testing.T) {
	families := []string{core.FungibleESDT, core.NonFungibleESDTv2, core.SemiFungibleESDT, core.MetaESDT,
		core.DynamicNFTESDT, core.DynamicSFTESDT, core.DynamicMetaESDT}
	tokens := []string{"ABC-0a1b2c", "TOKEN-abcdef", "ABCDEFGHIJ-0a1b2c"}
	measured := map[string]CarrierPrice{}
	for _, token := range tokens {
		for _, family := range families {
			m := sp238ERegistryDeltaMeasure(t, token, family)
			p := sp238ERegistryDeltaPrice(m)
			measured[token+"|"+family] = p
			label := []any{"token %s family %s", token, family}
			require.LessOrEqual(t, p.Source, sp238ERegistryDeltaMaximum.Source, label...)
			require.LessOrEqual(t, p.Destination, sp238ERegistryDeltaMaximum.Destination, label...)
			require.LessOrEqual(t, p.Success, sp238ERegistryDeltaMaximum.Success, label...)
			require.LessOrEqual(t, p.Completion, sp238ERegistryDeltaMaximum.Completion, label...)
			if token == "ABCDEFGHIJ-0a1b2c" && family == core.DynamicSFTESDT {
				// The real creator's record for this configuration, measured on
				// the factory-built metachain (TestQualSP238EWithheldRecordSurvey).
				require.Equal(t, 1108, m.withheld, "the withheld record equals the real creator's")
				require.Equal(t, 26, m.carried, "return code, token and ordinal")
			}
		}
	}
	at := func(token, family string) CarrierPrice { return measured[token+"|"+family] }
	require.Equal(t, sp238ERegistryDeltaMaximum, at("ABCDEFGHIJ-0a1b2c", core.DynamicSFTESDT), "the maximum configuration's work is the price")
	diff := func(a, b CarrierPrice) [4]uint64 {
		return [4]uint64{b.Source - a.Source, b.Destination - a.Destination, b.Success - a.Success, b.Completion - a.Completion}
	}
	// The token, 12 to 17 characters (DynamicSemiFungibleESDT): per byte
	// 231,000 / 22,000 / - / 900 (Success 0; the answer it would price grows
	// 1,500 per byte - 26 bytes carried at the maximum).
	require.Equal(t, [4]uint64{1155000, 110000, 0, 4500}, diff(at("TOKEN-abcdef", core.DynamicSFTESDT), at("ABCDEFGHIJ-0a1b2c", core.DynamicSFTESDT)))
	// The family, SemiFungibleESDT to DynamicSemiFungibleESDT (17 characters):
	// only the source's withheld record and the completion's read of it grow;
	// the record's framing makes the growth not a whole number per byte.
	require.Equal(t, [4]uint64{462000, 0, 0, 2100}, diff(at("ABCDEFGHIJ-0a1b2c", core.SemiFungibleESDT), at("ABCDEFGHIJ-0a1b2c", core.DynamicSFTESDT)))
	// 042955814c's price against the maximum: over-measured Source and
	// Completion (the synthetic creator's 9 x 32-byte sender), under-measured
	// Destination (a 12-character token); its Success, 81,500, is now 0.
	previous := CarrierPrice{Source: 20748600, Destination: 1908000, Success: 81500, Refund: 0, Completion: 4188450}
	require.Greater(t, previous.Source, sp238ERegistryDeltaMaximum.Source)
	require.Greater(t, previous.Completion, sp238ERegistryDeltaMaximum.Completion)
	require.Less(t, previous.Destination, sp238ERegistryDeltaMaximum.Destination)

	// The reservation under the maximum price: a delta carries its destination
	// work, its answer and its completion (its callback applies the outcome).
	legGas, err := carrierLegGas(carrierLegPrice(RegistryDeltaCarrierClass, sp238ERegistryDeltaMaximum))
	require.NoError(t, err)
	require.Equal(t, uint64(2018000+4185600), legGas)
	_, total, _, err := carrierReserve(^uint64(0), sp238ERegistryDeltaMaximum.Source, 3, carrierLegPrice(RegistryDeltaCarrierClass, sp238ERegistryDeltaMaximum))
	require.NoError(t, err)
	require.Equal(t, uint64(20286600)+3*legGas, total)
	t.Logf("SP2-38_REGISTRY_DELTA_PRICE [DRWACarrierCost] RegistryDeltaSource = %d, RegistryDeltaDestination = %d, RegistryDeltaSuccess = %d, RegistryDeltaRefund = 0, RegistryDeltaCompletion = %d (PROVISIONAL, SYNTHETIC; the maximum of every input)",
		sp238ERegistryDeltaMaximum.Source, sp238ERegistryDeltaMaximum.Destination, sp238ERegistryDeltaMaximum.Success, sp238ERegistryDeltaMaximum.Completion)
}
