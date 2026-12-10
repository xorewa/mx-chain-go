package drwa

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/stretchr/testify/require"
)

func TestQualR24SP248SelectedProfile(t *testing.T) {
	_, codec := qualRemainingCodec(t)
	frame := func(fields ...[]byte) []byte {
		v, err := batch.New(fields...).Marshal()
		require.NoError(t, err)
		return v
	}
	for n := 1; n <= 6; n++ {
		id := fmt.Sprintf("synthetic-sp2-03-programme-%d", n)
		raw, ref, err := encodeSyntheticSupplyProfile(codec, id, 1)
		require.NoError(t, err)
		selector := "RECEIPT_MAY_RECEIVE_UNLOCKED_AND_CLEAR"
		if n == 2 {
			selector = "RECEIPT_P09_FIRST_FT_ELSE_DISTINCT"
		}
		increase := frame([]byte("INCREASE"), []byte{1}, []byte{1}, []byte{0}, []byte{0}, []byte{1}, []byte{1}, []byte{1},
			[]byte("TOKEN_SUPPLY_INCREASE"), []byte(selector), []byte("NONE"))
		decrease := frame([]byte("DECREASE"), []byte{1}, []byte{1}, []byte{0}, []byte{0}, []byte{1}, []byte{1}, []byte{1},
			[]byte("TOKEN_SUPPLY_DECREASE"), []byte("NONE"), []byte("DESTRUCTION_HOLD_CLEAR_AND_CLAIM_DETERMINED"))
		want := frame([]byte("DRWA/SUPPLY_POLICY/experimental1"), []byte(id), []byte{0, 0, 0, 0, 0, 0, 0, 1}, increase, decrease)
		require.Equal(t, want, raw)
		require.Equal(t, LocalDependencyReference{[]byte("synthetic-supply-policy"), []byte(id), []byte{0, 0, 0, 0, 0, 0, 0, 1}, codec.hasher.Compute(string(want))}, ref)
		require.NoError(t, verifySyntheticSupplyProfile(codec, id, 1, []LocalDependencyReference{ref}, raw))
		require.ErrorIs(t, verifySyntheticSupplyProfile(codec, id, 2, []LocalDependencyReference{ref}, raw), errSupplyAccounting)
		require.ErrorIs(t, verifySyntheticSupplyProfile(codec, id, 1, nil, raw), errSupplyAccounting)
		require.ErrorIs(t, verifySyntheticSupplyProfile(codec, id, 1, []LocalDependencyReference{ref, ref}, raw), errSupplyAccounting)
		require.ErrorIs(t, verifySyntheticSupplyProfile(codec, id, 1, []LocalDependencyReference{ref}, append(bytes.Clone(raw), 0)), errSupplyAccounting)
		for _, m := range []func(*LocalDependencyReference){
			func(r *LocalDependencyReference) { r.ID = []byte("synthetic-other") },
			func(r *LocalDependencyReference) { r.Version = []byte{1} },
			func(r *LocalDependencyReference) { r.Hash = bytes.Repeat([]byte{5}, len(r.Hash)) },
			func(r *LocalDependencyReference) { r.Kind = []byte("old-profile") },
		} {
			wrong := ref
			m(&wrong)
			require.ErrorIs(t, verifySyntheticSupplyProfile(codec, id, 1, []LocalDependencyReference{wrong}, raw), errSupplyAccounting)
		}
		_, err = LocalDependencyCommitment(codec.hasher, []LocalDependencyReference{ref})
		require.NoError(t, err)
	}
	for _, v := range []struct {
		id      string
		version uint64
		codec   *registrationRecords
	}{
		{"unknown", 1, codec}, {"synthetic-sp2-03-programme-1", 0, codec}, {"synthetic-sp2-03-programme-1", 1, nil},
	} {
		_, _, err := encodeSyntheticSupplyProfile(v.codec, v.id, v.version)
		require.ErrorIs(t, err, errSupplyAccounting)
	}
	for _, bound := range []int{1, 100, 260} {
		small := *codec
		small.maxBytes = bound
		_, _, err := encodeSyntheticSupplyProfile(&small, "synthetic-sp2-03-programme-1", 1)
		require.Error(t, err)
	}
}

func TestQualR24SP248SelectedDirection(t *testing.T) {
	p := "synthetic-sp2-03-programme-2"
	base := syntheticSupplyDirectionFacts{
		factors:               supplyFactorB3 | supplyFactorC1 | supplyFactorC4 | supplyFactorD1 | supplyFactorE1,
		tokenRestrictionClear: true, receiptLocusKnown: true, mayReceive: true, receiveUnlocked: true, supplyReceiptClear: true, holderReceiveClear: true,
		destructionClear: true, claimDetermined: true,
	}
	for _, c := range []struct {
		name                string
		programme           string
		class               supplyAccountingClass
		family              core.ESDTType
		function, lifecycle string
		change              func(*syntheticSupplyDirectionFacts)
		clear               bool
	}{
		{"first P09", p, supplyOrdinaryIncrease, core.Fungible, core.BuiltInFunctionESDTLocalMint, "SETUP", func(f *syntheticSupplyDirectionFacts) { f.firstP09 = true; f.supplyReceiptClear = false }, true},
		{"P09 restriction", p, supplyOrdinaryIncrease, core.Fungible, core.BuiltInFunctionESDTLocalMint, "SETUP", func(f *syntheticSupplyDirectionFacts) { f.firstP09 = true; f.holderReceiveClear = false }, false},
		{"other receipt", p, supplyOrdinaryIncrease, core.Fungible, core.BuiltInFunctionESDTLocalMint, "OPEN", func(f *syntheticSupplyDirectionFacts) { f.holderReceiveClear = false }, true},
		{"other receipt restricted", p, supplyOrdinaryIncrease, core.Fungible, core.BuiltInFunctionESDTLocalMint, "OPEN", func(f *syntheticSupplyDirectionFacts) { f.supplyReceiptClear = false }, false},
		{"unknown receipt locus", p, supplyOrdinaryIncrease, core.Fungible, core.BuiltInFunctionESDTLocalMint, "OPEN", func(f *syntheticSupplyDirectionFacts) { f.receiptLocusKnown = false }, false},
		{"receipt locked", p, supplyOrdinaryIncrease, core.Fungible, core.BuiltInFunctionESDTLocalMint, "OPEN", func(f *syntheticSupplyDirectionFacts) { f.receiveUnlocked = false }, false},
		{"wrong P09 programme", "synthetic-sp2-03-programme-1", supplyOrdinaryIncrease, core.Fungible, core.BuiltInFunctionESDTLocalMint, "SETUP", func(f *syntheticSupplyDirectionFacts) { f.firstP09 = true }, false},
		{"wrong P09 family", p, supplyOrdinaryIncrease, core.NonFungible, core.BuiltInFunctionESDTNFTCreate, "SETUP", func(f *syntheticSupplyDirectionFacts) { f.firstP09 = true }, false},
		{"missing D1", p, supplyOrdinaryDecrease, core.Fungible, core.BuiltInFunctionESDTLocalBurn, "OPEN", func(f *syntheticSupplyDirectionFacts) { f.factors &^= supplyFactorD1 }, false},
		{"destruction independent", p, supplyOrdinaryDecrease, core.Fungible, core.BuiltInFunctionESDTLocalBurn, "OPEN", func(f *syntheticSupplyDirectionFacts) {
			f.mayReceive = false
			f.receiveUnlocked = false
			f.holderReceiveClear = false
		}, true},
		{"destruction restricted", p, supplyOrdinaryDecrease, core.Fungible, core.BuiltInFunctionESDTLocalBurn, "OPEN", func(f *syntheticSupplyDirectionFacts) { f.destructionClear = false }, false},
		{"claim unknown", p, supplyOrdinaryDecrease, core.Fungible, core.BuiltInFunctionESDTLocalBurn, "OPEN", func(f *syntheticSupplyDirectionFacts) { f.claimDetermined = false }, false},
		{"terminal separate", p, supplyTerminalDecrease, core.Fungible, core.BuiltInFunctionESDTLocalBurn, "WIND_DOWN", func(*syntheticSupplyDirectionFacts) {}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := base
			c.change(&f)
			err := assessSyntheticSupplyDirection(c.programme, c.class, c.family, c.function, c.lifecycle, f)
			if c.clear {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, errSupplyAccounting)
			}
		})
	}
	// Detached assessments never install policy or redemption authority.
	_, err := (heldSupplyProgrammePolicyOwner{}).VerifySupplyProgramme(nil, lifecycleReadView{}, nil, nil)
	require.ErrorIs(t, err, errSupplyAccounting)
	require.ErrorIs(t, (heldRedemptionControlOwner{}).WithOriginControl(redemptionControlSubject{}, redemptionControlRequest{}, nil), errSupplyAccounting)
}
