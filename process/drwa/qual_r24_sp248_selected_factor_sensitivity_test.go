package drwa

import (
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/stretchr/testify/require"
)

// A L3119 and S01: independently fail each selected factor throughout
// the O1-A ordinary operation cells. The oracle is the adopted fixed family
// grammar and the five selected factors, not a call to the implementation's
// catalogue. Assessment is detached and never an operational observation.
func TestQualR24SP248SelectedFactorSensitivity(t *testing.T) {
	type cell struct {
		family   core.ESDTType
		increase []string
		decrease string
	}
	cells := []cell{
		{core.Fungible, []string{core.BuiltInFunctionESDTLocalMint}, core.BuiltInFunctionESDTLocalBurn},
		{core.NonFungibleV2, []string{core.BuiltInFunctionESDTNFTCreate}, core.BuiltInFunctionESDTNFTBurn},
		{core.SemiFungible, []string{core.BuiltInFunctionESDTNFTCreate, core.BuiltInFunctionESDTNFTAddQuantity}, core.BuiltInFunctionESDTNFTBurn},
		{core.MetaFungible, []string{core.BuiltInFunctionESDTNFTCreate, core.BuiltInFunctionESDTNFTAddQuantity}, core.BuiltInFunctionESDTNFTBurn},
		{core.DynamicNFT, []string{core.BuiltInFunctionESDTNFTCreate}, core.BuiltInFunctionESDTNFTBurn},
		{core.DynamicSFT, []string{core.BuiltInFunctionESDTNFTCreate, core.BuiltInFunctionESDTNFTAddQuantity}, core.BuiltInFunctionESDTNFTBurn},
		{core.DynamicMeta, []string{core.BuiltInFunctionESDTNFTCreate, core.BuiltInFunctionESDTNFTAddQuantity}, core.BuiltInFunctionESDTNFTBurn},
	}
	factors := []struct {
		name string
		mask supplyFactor
	}{
		{"B3", supplyFactorB3}, {"C1", supplyFactorC1}, {"C4", supplyFactorC4}, {"D1", supplyFactorD1}, {"E1", supplyFactorE1},
	}
	base := syntheticSupplyDirectionFacts{factors: supplyFactorB3 | supplyFactorC1 | supplyFactorC4 | supplyFactorD1 | supplyFactorE1,
		tokenRestrictionClear: true, mayReceive: true, receiveUnlocked: true, receiptLocusKnown: true, supplyReceiptClear: true,
		holderReceiveClear: true, destructionClear: true, claimDetermined: true}
	count := 0
	check := func(p string, class supplyAccountingClass, family core.ESDTType, operation, phase string, good syntheticSupplyDirectionFacts) {
		t.Helper()
		count++
		require.NoError(t, assessSyntheticSupplyDirection(p, class, family, operation, phase, good))
		for _, factor := range factors {
			bad := good
			bad.factors &^= factor.mask
			require.ErrorIs(t, assessSyntheticSupplyDirection(p, class, family, operation, phase, bad), errSupplyAccounting, "%s/%v/%s/%s %s", p, family, operation, phase, factor.name)
		}
		// The forward-only C2/C3 facts are not silently added to the mask.
		for _, extra := range []supplyFactor{supplyFactorC2, supplyFactorC3} {
			bad := good
			bad.factors |= extra
			require.ErrorIs(t, assessSyntheticSupplyDirection(p, class, family, operation, phase, bad), errSupplyAccounting)
		}
		bad := good
		bad.tokenRestrictionClear = false
		require.ErrorIs(t, assessSyntheticSupplyDirection(p, class, family, operation, phase, bad), errSupplyAccounting)
		if class == supplyOrdinaryIncrease {
			bad = good
			bad.receiptLocusKnown = false
			require.ErrorIs(t, assessSyntheticSupplyDirection(p, class, family, operation, phase, bad), errSupplyAccounting)
			bad = good
			bad.mayReceive = false
			require.ErrorIs(t, assessSyntheticSupplyDirection(p, class, family, operation, phase, bad), errSupplyAccounting)
			bad = good
			bad.receiveUnlocked = false
			require.ErrorIs(t, assessSyntheticSupplyDirection(p, class, family, operation, phase, bad), errSupplyAccounting)
			bad = good
			if good.firstP09 {
				bad.holderReceiveClear = false
			} else {
				bad.supplyReceiptClear = false
			}
			require.ErrorIs(t, assessSyntheticSupplyDirection(p, class, family, operation, phase, bad), errSupplyAccounting)
		} else {
			bad = good
			bad.destructionClear = false
			require.ErrorIs(t, assessSyntheticSupplyDirection(p, class, family, operation, phase, bad), errSupplyAccounting)
			bad = good
			bad.claimDetermined = false
			require.ErrorIs(t, assessSyntheticSupplyDirection(p, class, family, operation, phase, bad), errSupplyAccounting)
		}
	}
	for i := 1; i <= 6; i++ {
		p := fmt.Sprintf("synthetic-sp2-03-programme-%d", i)
		for _, row := range cells {
			for _, operation := range row.increase {
				for _, phase := range []string{"SETUP", "OPEN"} {
					check(p, supplyOrdinaryIncrease, row.family, operation, phase, base)
				}
			}
			check(p, supplyOrdinaryDecrease, row.family, row.decrease, "OPEN", base)
		}
	}
	require.Equal(t, 174, count, "O1-A conditional ordinary cells")
	first := base
	first.firstP09 = true
	first.supplyReceiptClear = false
	check("synthetic-sp2-03-programme-2", supplyOrdinaryIncrease, core.Fungible, core.BuiltInFunctionESDTLocalMint, "SETUP", first)
	require.Equal(t, 175, count, "separate exact first P09 locus")
}

// IA-11 held assurance: isolate the absent P3 programme owner at the actual
// ingress, even when the other two labelled component suppliers are present.
// The resource probe deliberately refuses, so neither arm can authorize an
// original or execute a native operation.
func TestQualR24SP248P3MissingProgrammeOwnerRefusesBeforeResources(t *testing.T) {
	_, _, shards := sp238SShards(t, "preserve-and-close")
	n := shards[0]
	setup := n.withSetup()
	holder, err := NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{Accounts: n.store, Marshaller: setup.args.Marshaller,
		Hasher: setup.args.Hasher, Coordinator: n.coord, RecordBytes: 4096, Dependencies: n.gate, Setup: setup})
	require.NoError(t, err)
	ingress, err := NewClassifiedNativeInitialSupplyIngress(setup, holder)
	require.NoError(t, err)
	require.Nil(t, ingress.programme, "product constructor must not attach an unadmitted programme owner")
	resources := &f09ResourceOwner{}
	ingress.resources = resources
	ingress.policy = &qualF1SupplyPolicy{}
	root, journal := qualSP224State(t, n.store)
	auth := &nativeValidation.NativeOriginalSourceAuthorization{}
	got, err := ingress.InitialSupplyResources(n.context, auth, [2]int{1, 1})
	require.ErrorIs(t, err, errSupplyAccounting)
	require.Equal(t, nativeInitialSupplyResources{}, got)
	require.Zero(t, resources.calls)
	// The component probe is not admitted evidence. It distinguishes the
	// missing-owner refusal from the independent resource owner's refusal.
	ingress.programme = heldSupplyProgrammePolicyOwner{}
	got, err = ingress.InitialSupplyResources(n.context, auth, [2]int{1, 1})
	require.ErrorIs(t, err, errF09Probe)
	require.Equal(t, nativeInitialSupplyResources{}, got)
	require.Equal(t, 1, resources.calls)
	after, afterJournal := qualSP224State(t, n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}
