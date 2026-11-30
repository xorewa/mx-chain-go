package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// DEFECTS 76 (Lane H's pre-check of 529c70b6af; Claude A's method): the
// AdminEffect carrier's work grows with the variable-length inputs its
// records, envelopes and answers carry - for the readiness's legs, the token
// identifier (at most 17: a ticker of 10, "-", 6), the token type (the
// family's name, at most 23: core.DynamicSFTESDT) and the network domain (32
// on a real node: common/drwaNetworkDomain.go). Everything else the legs
// carry is fixed-size or constant. The work is measured here exactly as
// TestQualSP238AdminEffectCarrierProvisionalPrice measures it, in the same
// drivers world built for a given token, family and domain.

// sp238EAdminWork is the measured work of every entry for one configuration.
type sp238EAdminWork struct {
	opening, typeLeg, burnLeg, typeBinding, burnBinding sp238Work
	first, second, last                                 sp238Work
	typeCarried, burnCarried                            int
	typeRead, burnRead                                  sp238Work
}

// sp238EAdminConfigured builds the drivers world for a token, a family and a
// domain, which stay SET for the rest of the test, and puts the world's
// fixtures back when the test ends (t.Cleanup). Never call it from a parallel
// test.
func sp238EAdminConfigured(t *testing.T, token, family string, domain []byte) *sp238Drivers {
	t.Helper()
	savedToken, savedDomain := sp232Token, sp232Domain
	t.Cleanup(func() { sp232Token, sp232Domain = savedToken, savedDomain })
	sp232Token, sp232Domain = token, bytes.Clone(domain)
	w := sp238DriversNew(t)
	w.families.family = family
	return w
}

// sp238EAdminMeasure measures, in one world, every step the price is made of.
func sp238EAdminMeasure(t *testing.T, token, family string, domain []byte) sp238EAdminWork {
	t.Helper()
	savedToken, savedDomain := sp232Token, sp232Domain
	sp232Token, sp232Domain = token, bytes.Clone(domain)
	defer func() { sp232Token, sp232Domain = savedToken, savedDomain }()
	w := sp238DriversNew(t)
	w.families.family = family
	tokenID := []byte(token)
	w.acknowledgeMember(0, 1, 2)
	ample := uint64(1 << 20)
	var m sp238EAdminWork

	meta, restore := sp238AdminMeter(w.meta.store)
	var legs []vmcommon.OutputTransfer
	m.opening = meta.measure(t, func() error {
		output, _, err := w.drivers.Drive(sp238Call(RegistrationReadinessFunctionName, tokenID), ample)
		if err == nil {
			legs = sp232Transfers(output)
		}
		return err
	})
	restore()
	require.Len(t, legs, 6)
	ids, err := w.readiness.Effects(tokenID)
	require.NoError(t, err)
	require.Len(t, ids, 2)

	var typeAnswer, burnAnswer *vmcommon.VMOutput
	applied := func(leg vmcommon.OutputTransfer, answer **vmcommon.VMOutput) func() error {
		return func() error {
			out, e := w.shards[0].deliver(leg)
			if e != nil {
				return e
			}
			*answer = out
			w.shards[0].settle()
			return nil
		}
	}
	shard, restoreShard := sp238AdminMeter(w.shards[0].store)
	m.typeLeg = shard.measure(t, applied(legs[0], &typeAnswer))
	m.burnLeg = shard.measure(t, applied(legs[3], &burnAnswer))
	restoreShard()
	w.apply(1, legs[1])
	w.apply(2, legs[2])

	answered := func(output *vmcommon.VMOutput) (int, sp238Work) {
		callback := sp238EAnswer(0, output.GasRemaining, output.ReturnData...)
		carried := 0
		for _, argument := range callback.Arguments {
			carried += len(argument)
		}
		c, done := sp238AdminMeter(w.meta.store)
		defer done()
		return carried, c.measure(t, func() error { _, e := w.effects.Answer(callback); return e })
	}
	m.typeCarried, m.typeRead = answered(typeAnswer)
	m.burnCarried, m.burnRead = answered(burnAnswer)

	s := w.shards[0]
	bindingMeter := &sp238Meter{AccountsAdapter: s.store}
	binding, err := NewRegistrationBindingSource(bindingMeter, &marshal.GogoProtoMarshalizer{}, s.f.reader.accounts.args.Hasher, 4096)
	require.NoError(t, err)
	verify := func(function string, arguments [][]byte) sp238Work {
		return bindingMeter.measure(t, func() error {
			return binding.VerifyAdminEffect(AdminEffect{Operation: "DRWAApplyTokenAdmin", Binding: "PREPARED_CEB", Epoch: 1, TokenID: tokenID,
				TokenType: []byte(family), Function: function, Arguments: arguments, Target: core.SystemAccountAddress})
		})
	}
	m.typeBinding = verify(core.ESDTSetTokenType, [][]byte{tokenID, []byte(family)})
	m.burnBinding = verify(vmcommon.BuiltInFunctionESDTUnSetBurnRoleForAll, [][]byte{tokenID})

	present := func(id uint32) sp238Work {
		evidence := w.evidence(w.shards[id], ids[0], id)
		c, done := sp238AdminMeter(w.meta.store)
		defer done()
		return c.measure(t, func() error {
			_, _, e := w.drivers.Drive(sp238Call(AdminEffectAcknowledgeFunctionName, ids[0], sp238Index(id), evidence), ample)
			return e
		})
	}
	m.first, m.second, m.last = present(0), present(1), present(2)
	return m
}

// sp238EAdminPrice applies Lane H's rule, as TestQualSP238AdminEffectCarrierProvisionalPrice
// applies it, to one configuration's work.
func sp238EAdminPrice(m sp238EAdminWork) CarrierPrice {
	const (
		saveKeyValue, persistPerByte, storePerByte = 100000, 1000, 10000
		trieLoadPerNode, dataCopyPerByte           = 100000, 50
		minGasLimit, gasPerDataByte                = 50000, 1500
	)
	priced := func(w sp238Work) uint64 {
		return uint64(w.Writes)*saveKeyValue + uint64(w.WrittenBytes)*(persistPerByte+storePerByte) +
			uint64(w.Reads)*trieLoadPerNode + uint64(w.ReadBytes)*dataCopyPerByte
	}
	answer := func(carried int, read sp238Work) uint64 {
		return minGasLimit + gasPerDataByte*uint64(carried) + priced(read)
	}
	return CarrierPrice{Source: priced(m.opening) / 2,
		Destination: max(priced(m.typeLeg)+priced(m.typeBinding), priced(m.burnLeg)+priced(m.burnBinding)),
		Success:     max(answer(m.typeCarried, m.typeRead), answer(m.burnCarried, m.burnRead)),
		Completion:  max(priced(m.first), priced(m.second), priced(m.last))}
}

// sp238EAdminMaximum is the AdminEffect carrier's PROVISIONAL, SYNTHETIC
// price (owner decision entry 50 B1), at the maximum of every variable-length
// input jointly: a 32-byte network domain, a 17-character token and the
// longest family, DynamicSemiFungibleESDT (23 bytes; core/constants.go
// L264-270). It supersedes 529c70b6af's numbers, which were those of the
// world's own configuration (DEFECTS 76).
var sp238EAdminMaximum = CarrierPrice{Source: 35442150, Destination: 9406350, Success: 536350, Refund: 0, Completion: 10810750}

// Measured over every configuration of the three inputs - two domains (the
// world's 20 bytes, the real 32), three token lengths (10, 12, 17), every
// family - in the drivers world, by the rule of
// TestQualSP238AdminEffectCarrierProvisionalPrice:
//   - the world's own configuration reproduces 529c70b6af's price;
//   - each entry is linear in each input's length, with the slope pinned;
//   - every configuration's work is at most the maximum price, entry by entry,
//     and the maximum configuration's work IS the maximum price;
//   - 529c70b6af's price is below the maximum configuration's work in every
//     entry but Refund: a leg of the maximum inputs under it is under-priced
//     (and, the destination charging its retained work limit, not refused -
//     TestQualSP238AMaximumAdminReadinessUnderThePreviousPrice).
func TestQualSP238TheAdminEffectPriceIsTheMaximumOfEveryInput(t *testing.T) {
	previous := CarrierPrice{Source: 33863650, Destination: 8818550, Success: 533350, Refund: 0, Completion: 10675750}
	require.Equal(t, previous, sp238EAdminPrice(sp238EAdminMeasure(t, sp232Token, core.SemiFungibleESDT, sp232Domain)),
		"the world's own configuration reproduces 529c70b6af's price")

	domain32 := bytes.Repeat([]byte{0xd0}, 32)
	families := []string{core.FungibleESDT, core.NonFungibleESDTv2, core.SemiFungibleESDT, core.MetaESDT,
		core.DynamicNFTESDT, core.DynamicSFTESDT, core.DynamicMetaESDT}
	tokens := []string{"ABC-0a1b2c", "REGUL-0a1b2c", "ABCDEFGHIJ-0a1b2c"}
	measured := map[string]CarrierPrice{}
	for _, domain := range [][]byte{sp232Domain, domain32} {
		for _, token := range tokens {
			for _, family := range families {
				p := sp238EAdminPrice(sp238EAdminMeasure(t, token, family, domain))
				measured[string(rune(len(domain)))+token+"|"+family] = p
				label := []any{"domain %d token %s family %s", len(domain), token, family}
				require.LessOrEqual(t, p.Source, sp238EAdminMaximum.Source, label...)
				require.LessOrEqual(t, p.Destination, sp238EAdminMaximum.Destination, label...)
				require.LessOrEqual(t, p.Success, sp238EAdminMaximum.Success, label...)
				require.LessOrEqual(t, p.Completion, sp238EAdminMaximum.Completion, label...)
			}
		}
	}
	at := func(domain []byte, token, family string) CarrierPrice {
		return measured[string(rune(len(domain)))+token+"|"+family]
	}
	require.Equal(t, sp238EAdminMaximum, at(domain32, "ABCDEFGHIJ-0a1b2c", core.DynamicSFTESDT), "the maximum configuration's work is the price")
	slope := func(a, b CarrierPrice, bytes uint64) [4]uint64 {
		return [4]uint64{(b.Source - a.Source) / bytes, (b.Destination - a.Destination) / bytes, (b.Success - a.Success) / bytes,
			(b.Completion - a.Completion) / bytes}
	}
	// Per byte of the token (12 to 17), of the family's name (16 to 23) and of
	// the domain (20 to 32): Source, Destination, Success, Completion.
	require.Equal(t, [4]uint64{121000, 44300, 200, 11200}, slope(at(sp232Domain, "REGUL-0a1b2c", core.SemiFungibleESDT),
		at(sp232Domain, "ABCDEFGHIJ-0a1b2c", core.SemiFungibleESDT), 5), "per token byte")
	require.Equal(t, [4]uint64{121000, 44300, 200, 11200}, slope(at(sp232Domain, "ABC-0a1b2c", core.SemiFungibleESDT),
		at(sp232Domain, "REGUL-0a1b2c", core.SemiFungibleESDT), 2), "per token byte, linear")
	require.Equal(t, [4]uint64{82500, 33300, 200, 11200}, slope(at(sp232Domain, "REGUL-0a1b2c", core.SemiFungibleESDT),
		at(sp232Domain, "REGUL-0a1b2c", core.DynamicSFTESDT), 7), "per family byte")
	require.Equal(t, [4]uint64{33000, 11100, 50, 50}, slope(at(sp232Domain, "REGUL-0a1b2c", core.SemiFungibleESDT),
		at(domain32, "REGUL-0a1b2c", core.SemiFungibleESDT), 12), "per domain byte")

	require.Less(t, previous.Source, sp238EAdminMaximum.Source)
	require.Less(t, previous.Destination, sp238EAdminMaximum.Destination)
	require.Less(t, previous.Success, sp238EAdminMaximum.Success)
	require.Less(t, previous.Completion, sp238EAdminMaximum.Completion)

	// The maximum price is one the product accepts: a readiness of the maximum
	// inputs opens under it with exactly its reservation (DEFECTS 78: a leg is
	// Destination + max(Success, Refund)).
	w := sp238EAdminConfigured(t, "ABCDEFGHIJ-0a1b2c", core.DynamicSFTESDT, domain32)
	w.prices.price = sp238EAdminMaximum
	w.acknowledgeMember(0, 1, 2)
	leg := sp238EAdminMaximum.Destination + sp238EAdminMaximum.Success
	exact := 2 * (sp238EAdminMaximum.Source + 3*leg)
	output, remaining, err := w.drivers.Drive(sp238Call(RegistrationReadinessFunctionName, []byte("ABCDEFGHIJ-0a1b2c")), exact)
	require.NoError(t, err)
	require.Zero(t, remaining)
	for _, transfer := range sp232Transfers(output) {
		require.Equal(t, leg, transfer.GasLimit)
	}
	t.Logf("SP2-38_ADMIN_PRICE [DRWACarrierCost] AdminEffectSource = %d, AdminEffectDestination = %d, AdminEffectSuccess = %d, AdminEffectRefund = 0, AdminEffectCompletion = %d (PROVISIONAL, SYNTHETIC; the maximum of every input)",
		sp238EAdminMaximum.Source, sp238EAdminMaximum.Destination, sp238EAdminMaximum.Success, sp238EAdminMaximum.Completion)
}
