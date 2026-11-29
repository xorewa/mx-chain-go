package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// sp238EffectsWithBound installs, on the world's candidate, the carrier
// funding and an effects owner whose record bound is recordBytes.
func sp238EffectsWithBound(r *sp238Registration, recordBytes int) (*RegistrationEffectsOwner, error) {
	limits := RegistrationResourceLimits{Records: 1000, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100}
	funding, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: r.w.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
		Block: &sp238Clock{r}, Prices: &sp238Prices{}, Limits: limits, RecordBytes: 4096})
	require.NoError(r.t, err)
	effects, err := NewRegistrationEffectsOwner(ArgsRegistrationEffects{Accounts: r.w.store, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: blake2b.NewBlake2b(), Block: &sp238Clock{r}, Funding: funding, Gas: func() uint64 { return 0 }, Shards: 3, Limits: limits,
		RecordBytes: recordBytes})
	if err != nil {
		return nil, err
	}
	require.NoError(r.t, r.w.candidate.writer.SetCarrierFunding(funding))
	require.NoError(r.t, r.w.candidate.writer.SetRegistrationEffects(effects))
	return effects, nil
}

// Owner entry 80, decision 21 (a configuration that cannot work refuses to
// start), for the record of the creator's withheld results. Before, this
// test PINNED A DEFECT as a measurement (ad7d221519): an effects owner whose
// record bound was below that record was constructed, and every well-formed
// registration then ended in vm.ErrDRWAExecution, because Withhold refuses
// the record inside the journal.
//
// Now the owner is not constructed: its construction computes, with the
// framing Withhold itself uses, the withheld record of every family for the
// longest token identifier on the node's shards, and refuses a record bound
// that cannot hold one. For three shards the largest is the dynamic
// semi-fungible family's with a seventeen-character token: the smallest
// record bound that constructs is asserted below, and one byte less refuses.
// A node whose owner is constructed can therefore never have Withhold refuse
// a creator's record for its size - as long as the creator produces what
// creatorResults says, which the next test compares family by family.
func TestQualSP238ARecordBoundBelowTheLargestWithheldRecordConstructsNoEffectsOwner(t *testing.T) {
	smallest := 0
	for bound := 512; bound <= 4096; bound++ {
		r := sp238RegistrationNew(t, 1000, nil)
		r.install()
		if _, err := sp238EffectsWithBound(r, bound); err == nil {
			smallest = bound
			break
		} else {
			require.ErrorIs(t, err, ErrRegistrationEffects, "a bound of %d bytes", bound)
		}
	}
	// 10 bytes for the ordinal and, per shard, the three framed results of the
	// dynamic semi-fungible family for a seventeen-character token (107, 150
	// and 109 bytes): 10 + 3 x 366.
	require.Equal(t, 1108, smallest)
	t.Logf("SP2-38_WITHHELD the smallest record bound that constructs an effects owner for three shards: %d bytes", smallest)

	// At that bound the world's registration (fungible, a twelve-character
	// token: 949 bytes) registers.
	r := sp238RegistrationNew(t, 1000, nil)
	r.install()
	_, err := sp238EffectsWithBound(r, smallest)
	require.NoError(t, err)
	require.NoError(t, InstallMetachainCarrierNames(r.w.builtIns))
	code, err := r.run()
	require.NoError(t, err)
	require.False(t, errors.Is(err, vm.ErrDRWAExecution))
	require.Equal(t, vmcommon.Ok, code)

	// The relation in the shard count: with the node's usual bound of 4,096
	// bytes, the number of shards an owner is constructed for has a largest
	// value, and one more refuses.
	limits := RegistrationResourceLimits{Records: 1000, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100}
	construct := func(shards uint32, recordBytes int) error {
		w := sp238RegistrationNew(t, 1000, nil)
		funding, fundingErr := NewCarrierFunding(ArgsCarrierFunding{Accounts: w.w.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
			Block: &sp238Clock{w}, Prices: &sp238Prices{}, Limits: limits, RecordBytes: 4096})
		require.NoError(t, fundingErr)
		_, ownerErr := NewRegistrationEffectsOwner(ArgsRegistrationEffects{Accounts: w.w.store, Marshaller: &marshal.GogoProtoMarshalizer{},
			Hasher: blake2b.NewBlake2b(), Block: &sp238Clock{w}, Funding: funding, Gas: func() uint64 { return 0 }, Shards: shards, Limits: limits,
			RecordBytes: recordBytes})
		return ownerErr
	}
	most := uint32(0)
	for shards := uint32(1); shards <= 64; shards++ {
		if construct(shards, 4096) != nil {
			break
		}
		most = shards
	}
	require.EqualValues(t, 11, most, "10 + 11 x 366 = 4,036 fits 4,096; twelve shards need 4,402")
	require.ErrorIs(t, construct(most+1, 4096), ErrRegistrationEffects)
	require.NoError(t, construct(0, 4096), "a node without execution shards withholds nothing but the ordinal")
	t.Logf("SP2-38_WITHHELD the most execution shards a record bound of 4,096 bytes holds: %d", most)
}

// creatorResults - the product's copy of what the native creator produces,
// used only for the size relation above - is compared with the creator's OWN
// output for each of the seven families, through the world's real
// registration: the same number of results, the same call data in the same
// order, and a record of exactly the predicted number of bytes. If upstream's
// creator changes what it sends for a family, this test fails and the
// relation must be read again.
func TestQualSP238TheWithheldRecordOfEveryFamilyIsTheOnePredicted(t *testing.T) {
	sizes := map[string]int{}
	for _, family := range withheldFamilies() {
		r := sp238RegistrationNew(t, 1000, func(r *sp238Registration, accounts state.AccountsAdapter) { sp238OfFamily(t, r, accounts, family) })
		r.install()
		_, effects := r.compose()
		require.NoError(t, InstallMetachainCarrierNames(r.w.builtIns))
		code, err := r.run()
		require.NoError(t, err, family)
		require.Equal(t, vmcommon.Ok, code, family)
		records, err := newRegistrationRecords(r.w.store, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
		require.NoError(t, err)
		intent, err := records.intent(r.ctx.intentID)
		require.NoError(t, err)
		require.Equal(t, family, string(intent.body.requestedTokenFamily))
		ordinal, withheld, err := effects.Withheld(intent.tokenID)
		require.NoError(t, err, family)
		predicted := creatorResults(intent.tokenID, family, 3)
		require.Len(t, withheld, len(predicted), family)
		for i := range predicted {
			require.Equal(t, string(predicted[i].Transfer.Data), string(withheld[i].Transfer.Data), "%s, result %d", family, i)
			require.Equal(t, predicted[i].Transfer.Index, withheld[i].Transfer.Index, "%s, result %d", family, i)
			require.Len(t, withheld[i].Destination, len(predicted[i].Destination), "%s, result %d", family, i)
			require.Empty(t, withheld[i].Transfer.AsyncData, "%s, result %d", family, i)
			require.Empty(t, withheld[i].Transfer.SenderAddress, "%s, result %d", family, i)
			require.Zero(t, withheld[i].Transfer.CallType, "%s, result %d", family, i)
		}
		record, err := effects.withheldRecord(ordinal, predicted)
		require.NoError(t, err, family)
		key, err := effects.key(intent.tokenID)
		require.NoError(t, err)
		require.Len(t, r.system(key), len(record), "%s: the stored record has the predicted size", family)
		sizes[family] = len(record)
	}
	t.Logf("SP2-38_WITHHELD record bytes per family, three shards, a twelve-character token: %v", sizes)
	require.Len(t, sizes, 7)
}

// sp238OfFamily makes the world's registration one of another family: the
// creation body, the creation profile the node builds for that family, and
// the intent, with the certificates signed again.
func sp238OfFamily(t *testing.T, r *sp238Registration, accounts state.AccountsAdapter, family string) {
	t.Helper()
	creation := qualA38Split(r.creation)
	creation[1] = []byte(family)
	transfer := byte(1)
	if family == core.FungibleESDT {
		transfer = 0
	}
	fields := [][]byte{[]byte("DRWA/CREATION_PROFILE/v2"), r.ctx.network, r.ctx.manager, []byte(family)}
	for i := 0; i < 10; i++ {
		flag := byte(0)
		if i == 1 {
			flag = 1
		}
		if i == 9 {
			flag = transfer
		}
		fields = append(fields, []byte{flag})
	}
	r.ctx.profile = qualRecordFrame(fields...)
	creation[2] = qualA38Hash(r.ctx.profile)
	r.creation = qualRecordFrame(creation...)
	sp238Reintent(t, r, accounts, func(intent [][]byte) {
		intent[4], intent[5] = []byte(family), creation[2]
		intent[8] = qualA38Hash(qualRecordFrame([]byte("DRWA/CREATION_PROPERTIES/v1"), creation[2], creation[5]))
	})
	sp238Resign(t, r)
}
