package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// Independent structural table from the existing record family grammar.
// This is not an adopted programme capability or lifecycle matrix.
func TestQualR50SP248SupplyFamilyRegistry(t *testing.T) {
	operations := []string{
		core.BuiltInFunctionESDTLocalMint, core.BuiltInFunctionESDTLocalBurn,
		core.BuiltInFunctionESDTNFTCreate, core.BuiltInFunctionESDTNFTAddQuantity, core.BuiltInFunctionESDTNFTBurn,
	}
	for _, row := range []struct {
		family core.ESDTType
		want   [5]bool
	}{
		{core.Fungible, [5]bool{true, true, false, false, false}},
		{core.NonFungibleV2, [5]bool{false, false, true, false, true}},
		{core.DynamicNFT, [5]bool{false, false, true, false, true}},
		{core.SemiFungible, [5]bool{false, false, true, true, true}},
		{core.MetaFungible, [5]bool{false, false, true, true, true}},
		{core.DynamicSFT, [5]bool{false, false, true, true, true}},
		{core.DynamicMeta, [5]bool{false, false, true, true, true}},
		{core.NonFungible, [5]bool{}},
	} {
		for i, op := range operations {
			require.Equal(t, row.want[i], supplyFamilyOperationSupported(row.family, op), "family %d / %s", row.family, op)
		}
		require.False(t, supplyFamilyOperationSupported(row.family, "unselected"))
	}
}

// A test-only direction matrix for the existing conditional policy consumer;
// no admitted capability, native ingress, certificate or supply write.
func TestQualR50SP248RegistryProgrammeReadback(t *testing.T) {
	_, codec := qualRemainingCodec(t)
	factors := ordinarySupplyFactorTable{required: supplyAllFactors}
	digest := codec.hasher.Compute("test-only policy row")
	scope := []byte("test-only-programme")
	for _, row := range []struct {
		family core.ESDTType
		op     string
		class  supplyAccountingClass
	}{
		{core.Fungible, core.BuiltInFunctionESDTLocalMint, supplyOrdinaryIncrease},
		{core.Fungible, core.BuiltInFunctionESDTLocalBurn, supplyOrdinaryDecrease},
		{core.NonFungibleV2, core.BuiltInFunctionESDTNFTCreate, supplyOrdinaryIncrease},
		{core.DynamicNFT, core.BuiltInFunctionESDTNFTBurn, supplyOrdinaryDecrease},
		{core.SemiFungible, core.BuiltInFunctionESDTNFTAddQuantity, supplyOrdinaryIncrease},
		{core.MetaFungible, core.BuiltInFunctionESDTNFTCreate, supplyOrdinaryIncrease},
		{core.DynamicSFT, core.BuiltInFunctionESDTNFTAddQuantity, supplyOrdinaryIncrease},
		{core.DynamicMeta, core.BuiltInFunctionESDTNFTBurn, supplyOrdinaryDecrease},
	} {
		body := supplyActionBody{class: row.class, function: row.op, family: uint32(row.family),
			token: []byte("DEMO-abcdef"), cebHash: codec.hasher.Compute("test-only CEB"),
			origin: bytes.Repeat([]byte{1}, 32), epoch: 1, quantity: big.NewInt(1)}
		view := lifecycleReadView{token: body.token, cebHash: body.cebHash, cebEpoch: body.epoch, supplyOrigin: body.origin,
			tokenType: uint32(row.family), activation: "Active", lifecycle: "OPEN"}
		policy := supplyActionPolicy{scope: scope, digest: digest,
			profileResolved: true, capability: true, nativeOriginSigned: true, normalPlane: true,
			tokenSupplyIncreaseClear: true, tokenSupplyDecreaseClear: true, ownershipClear: true, metadataClear: true,
			ordinaryLifecycleAllowed: true, factors: factors, positive: supplyAllFactors,
			disposal: disposalApplies, disposalObservation: disposalObservedClear,
			fulfilmentBound: true, redemptionRequirementsMet: true,
		}
		observation := supplyProgrammeObservation{scope: scope, digest: digest, class: row.class,
			increase: supplyProgrammeRow{factors: factors, open: true},
			decrease: supplyProgrammeRow{factors: factors, open: true},
			disposal: disposalApplies, redemptionUse: supplyNoOpenRedemption,
		}
		require.NoError(t, validateSupplyProgramme(codec, body, view, policy, observation, 1, 16))
	}
}
