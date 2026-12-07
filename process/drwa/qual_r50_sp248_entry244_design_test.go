package drwa

import (
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// Owner244 adopts the independently reviewed O1-A matrix, but explicitly
// holds O2/O3. This is a detached catalogue and conditional evaluator test,
// not a native operation, authority proof, policy admission, or test of an
// actual token instance. The expected family/phase values are independently
// transcribed from the approved page, not calculated by the registry.
func TestQualR50SP248Entry244SyntheticDesign(t *testing.T) {
	_, codec := qualRemainingCodec(t)
	operations := []string{
		core.BuiltInFunctionESDTLocalMint, core.BuiltInFunctionESDTNFTCreate,
		core.BuiltInFunctionESDTNFTAddQuantity, core.BuiltInFunctionESDTLocalBurn,
		core.BuiltInFunctionESDTNFTBurn,
		// The four remaining TABLE.md documentary operation categories
		// are expressly excluded. These labels are catalogue coordinates,
		// not runnable operation names.
		"ESDTBurn (global)", "Metachain/System-SC burn (other than ESDTBurn)",
		"Metachain/System-SC/global mint", "Wipe-based destruction",
	}
	families := []struct {
		family     core.ESDTType
		capability [9]bool
	}{
		{core.Fungible, [9]bool{true, false, false, true, false}},
		{core.NonFungibleV2, [9]bool{false, true, false, false, true}},
		{core.SemiFungible, [9]bool{false, true, true, false, true}},
		{core.MetaFungible, [9]bool{false, true, true, false, true}},
		{core.DynamicNFT, [9]bool{false, true, false, false, true}},
		{core.DynamicSFT, [9]bool{false, true, true, false, true}},
		{core.DynamicMeta, [9]bool{false, true, true, false, true}},
	}
	phases := []struct {
		name               string
		increase, decrease bool
	}{
		{"SETUP", true, false}, {"SETUP_SEALED", false, false},
		{"OPEN", true, true}, {"REQUALIFYING", false, false},
		{"WIND_DOWN", false, false}, {"WIND_DOWN_SEALED", false, false},
		{"RETIRED", false, false},
	}
	held, excluded := 0, 0
	for i := 1; i <= 6; i++ {
		programme := fmt.Sprintf("synthetic-sp2-03-programme-%d", i)
		for _, family := range families {
			for _, phase := range phases {
				for j, op := range operations {
					for _, class := range []supplyAccountingClass{supplyOrdinaryIncrease, supplyOrdinaryDecrease} {
						want := syntheticSupplyDesignExcluded
						if family.capability[j] &&
							(class == supplyOrdinaryIncrease && j < 3 && phase.increase ||
								class == supplyOrdinaryDecrease && j >= 3 && phase.decrease) {
							want = syntheticSupplyDesignHeld
						}
						got := syntheticOrdinarySupplyDesign(programme, class, family.family, op, phase.name)
						require.Equal(t, want, got, "%s %v %s %s %v", programme, family.family, op, phase.name, class)
						if want != syntheticSupplyDesignHeld {
							excluded++
							continue
						}
						held++
						// Only the approved lifecycle coordinates are supplied.
						// Neither direction has a selected factor or scope
						// representation. The conditional evaluator must
						// refuse this missing policy; no execution is called.
						p := supplyActionPolicy{scope: []byte(programme), digest: codec.hasher.Compute("entry244 test-only design")}
						o := supplyProgrammeObservation{scope: p.scope, digest: p.digest, class: class,
							increase: supplyProgrammeRow{setup: true, open: true},
							decrease: supplyProgrammeRow{open: true}, disposal: disposalApplies}
						b := supplyActionBody{family: uint32(family.family), class: class, function: op}
						view := lifecycleReadView{lifecycle: phase.name}
						require.ErrorIs(t, validateSupplyProgramme(codec, b, view, p, o, 0, 16), errSupplyAccounting)
					}
				}
			}
		}
		// Legacy NFT and an unrecognised operation are not admitted
		// regulated family/capability entries in this synthetic design.
		require.Equal(t, syntheticSupplyDesignExcluded, syntheticOrdinarySupplyDesign(programme,
			supplyOrdinaryIncrease, core.NonFungible, core.BuiltInFunctionESDTNFTCreate, "OPEN"))
		require.Equal(t, syntheticSupplyDesignExcluded, syntheticOrdinarySupplyDesign(programme,
			supplyOrdinaryIncrease, core.Fungible, "unsupported", "SETUP"))
		require.Equal(t, syntheticSupplyOutsideDesign, syntheticOrdinarySupplyDesign(programme,
			supplyTerminalDecrease, core.Fungible, core.BuiltInFunctionESDTLocalBurn, "WIND_DOWN"))
	}
	require.Equal(t, 174, held)
	require.Equal(t, 5118, excluded)
	require.Equal(t, syntheticSupplyOutsideDesign, syntheticOrdinarySupplyDesign("unknown-programme",
		supplyOrdinaryIncrease, core.Fungible, core.BuiltInFunctionESDTLocalMint, "OPEN"))
	require.Equal(t, syntheticSupplyDesignExcluded, syntheticOrdinarySupplyDesign("synthetic-sp2-03-programme-1",
		supplyOrdinaryIncrease, core.Fungible, core.BuiltInFunctionESDTLocalMint, "UNKNOWN"))
}
