package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/testscommon/drwaBuilders"
)

// qualFixtureDomain is the network domain of the scoped-admission fixtures the
// chain worlds are built over (qualScopedNew, qualScopedHash). It is exactly
// "fixture-domain" for every test but the BootstrapState maximum, which sets
// the product's 32-byte length, never in parallel, and restores it with
// t.Cleanup (Claude A, 30 November 2026, option (A)).
var qualFixtureDomain = "fixture-domain"

// sp238MaximumWorld sets, for the rest of the test, every fixed-length input
// of the BootstrapState chain world at its real size (DEFECTS item 76): the
// product's 32-byte network domain (common.ComputeDRWANetworkDomain) for the
// scoped fixtures and the drivers' world, the longest token (17 characters)
// and the longest family name (DynamicSemiFungibleESDT, 23 bytes), with the
// intent edited by edit and the world priced at price. Everything is put back
// when the test ends (t.Cleanup). Never call it from a parallel test.
func sp238MaximumWorld(t *testing.T, edit func(t *testing.T, intent [][]byte), price CarrierPrice) {
	t.Helper()
	domain, err := common.ComputeDRWANetworkDomain([]byte("1"), bytes.Repeat([]byte{0x47}, 32), blake2b.NewBlake2b())
	require.NoError(t, err)
	require.Len(t, domain, 32, "the product's network domain")
	savedFixture, savedToken, savedDomain := qualFixtureDomain, sp232Token, sp232Domain
	savedFamily, savedEdit, savedPrice := sp238ChainFamily, sp238ChainEdit, sp238ChainPrice
	t.Cleanup(func() {
		qualFixtureDomain, sp232Token, sp232Domain = savedFixture, savedToken, savedDomain
		sp238ChainFamily, sp238ChainEdit, sp238ChainPrice = savedFamily, savedEdit, savedPrice
	})
	qualFixtureDomain, sp232Domain = string(domain), bytes.Clone(domain)
	sp232Token = "REGULATEDX-0a1b2c"
	require.Len(t, sp232Token, 17, "the longest token")
	sp238ChainFamily = core.DynamicSFTESDT
	require.Len(t, sp238ChainFamily, 23, "the longest family name")
	sp238ChainEdit, sp238ChainPrice = edit, price
}

// sp238MaximumIntent pads the intent's authority sets: the first set's
// identifier by first bytes and its role by role bytes (the Program
// Administration set's role is fixed), the second set's identifier by second
// bytes. It reports the intent record's length.
func sp238MaximumIntent(first, second, role int, length *int) func(t *testing.T, intent [][]byte) {
	return func(t *testing.T, intent [][]byte) {
		hasher := blake2b.NewBlake2b()
		codec, err := newRegistrationRecords(qualRegistrationStore(t, 0), &marshal.GogoProtoMarshalizer{}, hasher, 4096)
		require.NoError(t, err)
		decoder, err := newAuthorityBodyCodec(codec, authorityBodyBounds{4096, 2048, 64, 8})
		require.NoError(t, err)
		pads := []int{first, second}
		var bodies, hashes [][]byte
		for i, raw := range qualA38Split(intent[11]) {
			b, decodeErr := decoder.decode(raw)
			require.NoError(t, decodeErr)
			id, setRole := bytes.Clone(b.id), bytes.Clone(b.role)
			if i < len(pads) {
				id = append(id, bytes.Repeat([]byte{'I'}, pads[i])...)
			}
			if i == 0 && string(setRole) != registrationPARole {
				setRole = append(setRole, bytes.Repeat([]byte{'R'}, role)...)
			}
			body := drwaBuilders.SetBody(id, 1, b.threshold, b.members, setRole, b.owner, b.programme)
			bodies, hashes = append(bodies, body), append(hashes, drwaBuilders.SetHash(func(raw []byte) []byte { return hasher.Compute(string(raw)) }, body))
		}
		intent[11], intent[12] = drwaBuilders.Frame(bodies...), drwaBuilders.Frame(hashes...)
		*length = len(qualRecordFrame(intent...))
	}
}

// sp238MaximumChain is the BootstrapState chain world at the maximum of
// every input (sp238MaximumWorld), priced at price: the two authority sets'
// identifiers padded to 2,048 and 652 bytes and the first set's role to 64,
// so that the intent record is 3,972 bytes; the origin bound by the product's
// retention limits (the SP2-13 package's genesis input: Records 100,
// RetainedBytes 65,536, NewRecordsPerEpoch 100); the phase created and the
// shards' native state ready. It returns the world and the intent's length.
func sp238MaximumChain(t *testing.T, price CarrierPrice) (*sp238Chain, int) {
	t.Helper()
	var length int
	sp238MaximumWorld(t, sp238MaximumIntent(2016, 620, 47, &length), price)
	c := sp238ChainNew(t)
	require.NoError(t, c.origin.SetDependencyLimits(RegistrationResourceLimits{Records: 100, RetainedBytes: 65536, NewRecordsPerEpoch: 100}))
	require.NoError(t, c.records.create(c.tr))
	c.ready()
	return c, length
}

// sp238BootstrapMaximumPrice is the BootstrapState price at the maximum, by
// SP2-37's rule on the work TestQualSP238BootstrapStateCarrierAtTheMaximum
// pins; Success and Refund 0 (runs cbm_1/cbm_2 and refuse_m2). PROVISIONAL,
// synthetic qualification only (owner decision entry 50, B1); not a
// production price.
var sp238BootstrapMaximumPrice = CarrierPrice{Source: 78613350, Destination: 73273450, Success: 0, Refund: 0, Completion: 5707950}

// DEFECTS item 76: the BootstrapState carrier measured at the maximum of every
// input, each fixed-length input at its real size. The intent of 3,972 bytes
// is the largest: its association record (token, intent identifier, digest,
// the intent, the manager) is then exactly the record bound of 4,096 bytes,
// which one byte more exceeds. No store value, key or leg of the measured
// steps carries a shorter fixture domain.
func TestQualSP238BootstrapStateCarrierAtTheMaximum(t *testing.T) {
	c, length := sp238MaximumChain(t, sp238BootstrapPrice)
	require.Equal(t, 3972, length, "the intent record")
	require.Len(t, c.meta.value(registrationAssociationPrefix+string(c.token)), 4096,
		"the association record is at the record bound: one intent byte more is refused")

	shortDomains := [][]byte{[]byte("fixture-domain"), []byte("sp232 network domain")}
	short, product := 0, 0
	savedSeen := sp238MeterSeen
	t.Cleanup(func() { sp238MeterSeen = savedSeen })
	sp238MeterSeen = func(key, value []byte) {
		for _, domain := range shortDomains {
			if bytes.Contains(key, domain) || bytes.Contains(value, domain) {
				short++
			}
		}
	}
	w := sp238BootstrapMeasure(t, c)
	for _, leg := range w.legs {
		for _, domain := range shortDomains {
			if bytes.Contains(leg.Data, []byte(hexEncode(domain))) {
				short++
			}
		}
		if bytes.Contains(leg.Data, []byte(hexEncode([]byte(qualFixtureDomain)))) {
			product++
		}
	}
	require.Zero(t, short, "no shorter fixture domain in the measured steps")
	require.Equal(t, 3, product, "each leg carries the product's 32-byte domain (the creation profile)")

	require.Equal(t, sp237Work{Loads: 16, Saves: 2, Reads: 32, ReadBytes: 9747, Writes: 5, WrittenBytes: 6766}, w.source, "source (3 legs)")
	require.Equal(t, sp237Work{Loads: 8, Saves: 4, Reads: 6, ReadBytes: 1169, Writes: 4, WrittenBytes: 6565}, w.destination, "destination")
	require.Equal(t, sp237Work{Loads: 13, Saves: 1, Reads: 15, ReadBytes: 9979, Writes: 2, WrittenBytes: 319}, w.completion, "completion")
	require.Equal(t, 36, w.carried, "success carrier")
	proposed := CarrierPrice{Source: sp238CarrierPriced(w.source), Destination: sp238CarrierPriced(w.destination),
		Success: 0, Refund: 0, Completion: sp238CarrierPriced(w.completion)}
	require.Equal(t, sp238BootstrapMaximumPrice, proposed)
	legGas, err := carrierLegGas(proposed)
	require.NoError(t, err, "the entries give a leg its gas without overflow")
	require.EqualValues(t, 78981400, legGas, "Destination + Completion")
	require.EqualValues(t, 104000, sp238CarrierAnswer(w.carried), "the success carrier's price by the rule, never spent (runs cbm_1/cbm_2)")
	t.Logf("SP2-38_PRICE provisional BootstrapState at the maximum %+v; leg %d; Replicate total %d", proposed, legGas, sp279Total(proposed, 3))
}

// The BootstrapState carrier end to end at the maximum, priced at the maximum
// price: the origin funds the three legs from exactly the price's total (one
// unit less is refused, nothing written); each shard keeps exactly the
// Destination entry of its leg (the shard's fee); each shard's callback, with
// what the shard left, pays exactly the Completion entry and leaves nothing to
// refund (Success 0: the only remainder a leg can leave is gas it did not
// use); and each step's metered work, priced by the rule, is at most the entry
// that pays for it.
func TestQualSP238BootstrapStateEndToEndAtTheMaximum(t *testing.T) {
	price := sp238BootstrapMaximumPrice
	c, _ := sp238MaximumChain(t, price)
	_, err := c.meta.store.Commit()
	require.NoError(t, err)
	total := sp279Total(price, 3)
	legGas, err := carrierLegGas(price)
	require.NoError(t, err)

	root, journal := qualSP224State(t, c.meta.store)
	_, err = c.origin.Replicate(&vmcommon.VMOutput{}, c.token, total-1)
	require.Error(t, err, "one unit less than the total is refused")
	require.NoError(t, c.meta.store.RevertToSnapshot(journal))
	after, _ := qualSP224State(t, c.meta.store)
	require.Equal(t, root, after, "nothing written")

	meta, unmeter := sp238Metered(c.meta.store)
	defer unmeter()
	output := &vmcommon.VMOutput{}
	remaining, err := c.origin.Replicate(output, c.token, total)
	require.NoError(t, err)
	require.Zero(t, remaining, "the total funds exactly the source and three legs")
	source := meta.work
	require.LessOrEqual(t, sp238CarrierPriced(source), price.Source, "source work %+v", source)
	legs := sp232Transfers(output)
	require.Len(t, legs, 3)
	_, err = c.meta.store.Commit()
	require.NoError(t, err)

	for shard := uint32(0); shard < 3; shard++ {
		leg := legs[shard]
		require.Equal(t, legGas, leg.GasLimit, "shard %d: the leg carries Destination + Completion", shard)
		s := c.shards[shard]
		if len(s.value(core.SystemAccountAddress, shardMemberKey(c.token))) == 0 {
			// As the bootstrap chain test: this world's shards did not apply
			// the registry delta of the token; the member item is planted as
			// that delta leaves it.
			qualRecordPut(t, s.store, shardMemberKey(c.token), []byte{1})
		}
		meter, unmeterShard := sp238Metered(s.store)
		answer, applyErr := c.sp280Apply(shard, leg)
		unmeterShard()
		require.NoError(t, applyErr, "shard %d", shard)
		require.Equal(t, vmcommon.Ok, answer.ReturnCode)
		require.Equal(t, leg.GasLimit-price.Destination, answer.GasRemaining, "shard %d: the shard's fee is the Destination entry", shard)
		require.LessOrEqual(t, sp238CarrierPriced(meter.work), price.Destination, "shard %d: destination work %+v", shard, meter.work)

		before := meta.work
		_, _, result, outcomeErr := c.origin.Outcome(sp238Callback(BootstrapStateFunctionName, c.token, shard, answer.GasRemaining))
		require.NoError(t, outcomeErr, "shard %d", shard)
		require.True(t, result.Applied, "shard %d", shard)
		require.Equal(t, price.Completion, result.Completion, "shard %d: the reader takes the Completion entry", shard)
		require.Zero(t, result.Remaining, "shard %d: nothing is left to refund", shard)
		completion := sp237Work{Loads: meta.work.Loads - before.Loads, Saves: meta.work.Saves - before.Saves, Reads: meta.work.Reads - before.Reads,
			ReadBytes: meta.work.ReadBytes - before.ReadBytes, Writes: meta.work.Writes - before.Writes, WrittenBytes: meta.work.WrittenBytes - before.WrittenBytes}
		require.LessOrEqual(t, sp238CarrierPriced(completion), price.Completion, "shard %d: completion work %+v", shard, completion)
		t.Logf("SP2-38_E2E shard %d: leg %d, shard fee %d (work priced %d), completion %d (work priced %d), refund %d",
			shard, leg.GasLimit, leg.GasLimit-answer.GasRemaining, sp238CarrierPriced(meter.work), result.Completion, sp238CarrierPriced(completion), result.Remaining)
		_, err = c.meta.store.Commit()
		require.NoError(t, err)
	}
	record, err := c.origin.args.Funding.Read(BootstrapStateCarrierClass, sp238BootstrapEffect(c.binding))
	require.NoError(t, err)
	require.Equal(t, CarrierTerminal, record.Phase, "each leg got its one outcome")
	t.Logf("SP2-38_E2E source work %+v priced %d of %d", source, sp238CarrierPriced(source), price.Source)
}
