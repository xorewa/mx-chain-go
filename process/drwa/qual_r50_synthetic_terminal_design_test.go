package drwa

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Test-scoped supplier: independent, detached facts, no native installation,
// appointment, CEB or successful regulated operation.
type r50TerminalProfileFixture struct {
	facts syntheticTerminalProfile
	err   error
}

func (f *r50TerminalProfileFixture) ReadSyntheticTerminalProfile(string) (syntheticTerminalProfile, error) {
	return f.facts, f.err
}
func (f *r50TerminalProfileFixture) IsInterfaceNil() bool { return f == nil }

func r50TerminalFixture(t *testing.T, p int, family core.ESDTType, quantity bool) *r50TerminalProfileFixture {
	t.Helper()
	programme := fmt.Sprintf("synthetic-sp2-03-programme-%d", p)
	origin := bytes.Repeat([]byte{byte(p + 1)}, 32)
	originLabel := programme + "-origin"
	if p == 2 {
		// Exact public M199 value, not a real appointment.
		var err error
		origin, err = hex.DecodeString("4bee7444875488423d448d81cfe065d6132f5b4eda1c26b81bd1355d95940e3b")
		require.NoError(t, err)
		originLabel = ""
	}
	geometry, err := sharding.NewMultiShardCoordinator(3, 0)
	require.NoError(t, err)
	f := syntheticTerminalProfile{
		programme: programme, originLabel: originLabel, family: family, origin: origin,
		geometry: geometry, originShard: geometry.ComputeId(origin),
		data: nativeTokenAdminData{token: []byte("RWA-abcdef"), record: vm.DRWATokenAdminRecord{
			Owner: ReservedManagerAddress(), TokenType: []byte(family.String()),
			CanAddSpecialRoles: true, CanTransferNFTCreateRole: family != core.Fungible,
		}},
		preserveRightsClaims: true,
	}
	var roles []string
	if family == core.Fungible {
		roles = []string{core.ESDTRoleLocalBurn, core.ESDTRoleLocalMint}
		f.reachableFunctions = []string{core.BuiltInFunctionESDTLocalMint, core.BuiltInFunctionESDTLocalBurn}
	} else {
		roles = []string{core.ESDTRoleNFTBurn, core.ESDTRoleNFTCreate}
		f.reachableFunctions = []string{core.BuiltInFunctionESDTNFTCreate, core.BuiltInFunctionESDTNFTBurn}
	}
	if quantity {
		roles = append(roles, core.ESDTRoleNFTAddQuantity)
		f.reachableFunctions = append(f.reachableFunctions, core.BuiltInFunctionESDTNFTAddQuantity)
		f.quantityRoleRequired, f.quantityCreationAllowed, f.quantityRecordEvidence = true, true, true
	}
	slices.Sort(roles)
	for _, role := range roles {
		f.bindings = append(f.bindings, tokenAdminBinding{role: []byte(role), holders: [][]byte{bytes.Clone(origin)}})
	}
	if p%2 == 1 {
		f.closure, f.burnException = "burn-and-retire", true
		f.collectionPurpose, f.collectionSink = "PROGRAM_WIND_DOWN", bytes.Clone(origin)
		f.collectionPathProved, f.terminalBurnPathProved = true, true
	} else {
		f.closure, f.trackPositions = "preserve-and-close", true
	}
	return &r50TerminalProfileFixture{facts: f}
}

func TestQualR50T01T02SyntheticTerminalPackages(t *testing.T) {
	// Per-programme independent expected choices. Positive here means only
	// interpretation of test-scoped facts; every result remains HELD.
	for p := 1; p <= 6; p++ {
		for _, family := range []core.ESDTType{core.Fungible, core.NonFungibleV2, core.DynamicNFT, core.SemiFungible, core.MetaFungible, core.DynamicSFT, core.DynamicMeta} {
			if p == 2 && family != core.Fungible {
				continue
			}
			for _, quantity := range []bool{false, true} {
				if quantity && (family == core.Fungible || family == core.NonFungibleV2 || family == core.DynamicNFT) {
					continue
				}
				t.Run(fmt.Sprintf("P%d/%s/quantity=%t", p, family, quantity), func(t *testing.T) {
					f := r50TerminalFixture(t, p, family, quantity)
					got, err := readSyntheticTerminalPackage(f.facts.programme, f)
					require.NoError(t, err)
					require.Equal(t, f.facts.programme, got.design.programme)
					require.Equal(t, f.facts.closure, got.design.closure)
					require.Equal(t, p%2 == 1, got.design.burnException)
					require.Equal(t, p%2 == 0, got.design.trackPositions)
					require.Equal(t, p%2 == 1, got.design.requireZeroLiveSupply)
					require.Equal(t, f.facts.collectionPurpose, got.design.collectionPurpose)
					require.Equal(t, f.facts.collectionSink, got.collectionSink)
					require.Equal(t, f.facts.originLabel, got.design.originLabel)
					require.Equal(t, f.facts.originShard, got.originShard)
					require.Equal(t, uint32(3), got.shards)
					require.Equal(t, family, got.family)
					require.Equal(t, f.facts.data.token, got.token)
					require.Equal(t, f.facts.origin, got.origin)
					require.Equal(t, syntheticSupplyDesignHeld, got.admission)
					require.Equal(t, "TERMINAL_SAFE_V1", got.adminProfile)
					require.Equal(t, f.facts.data.record, got.adminBaseline)
					var roles []string
					for _, binding := range f.facts.bindings {
						roles = append(roles, string(binding.role))
					}
					require.Equal(t, roles, got.roles)
					if p == 2 {
						require.Equal(t, uint32(1), got.originShard)
						require.Equal(t, "4bee7444875488423d448d81cfe065d6132f5b4eda1c26b81bd1355d95940e3b", got.design.fixedOrigin)
					}
					// Returned bytes must not alias the supplier's facts.
					f.facts.origin[0] ^= 0xff
					f.facts.data.token[0] ^= 0xff
					require.NotEqual(t, f.facts.origin, got.origin)
					require.NotEqual(t, f.facts.data.token, got.token)
					f.facts.data.record.Owner[0] ^= 0xff
					f.facts.data.record.TokenType[0] ^= 0xff
					require.NotEqual(t, f.facts.data.record.Owner, got.adminBaseline.Owner)
					require.NotEqual(t, f.facts.data.record.TokenType, got.adminBaseline.TokenType)
					if p%2 == 1 {
						f.facts.collectionSink[0] ^= 0xff
						require.NotEqual(t, f.facts.collectionSink, got.collectionSink)
					}
				})
			}
		}
	}
}

func TestQualR50T01T02SyntheticTerminalRefusals(t *testing.T) {
	f := r50TerminalFixture(t, 1, core.Fungible, false)
	_, err := readSyntheticTerminalPackage("unknown", f)
	require.ErrorIs(t, err, errSyntheticTerminalDesign)
	_, err = readSyntheticTerminalPackage(f.facts.programme, nil)
	require.ErrorIs(t, err, errSyntheticTerminalDesign)
	var absent *r50TerminalProfileFixture
	_, err = readSyntheticTerminalPackage(f.facts.programme, absent)
	require.ErrorIs(t, err, errSyntheticTerminalDesign)
	f.err = errors.New("test-scoped profile unavailable")
	_, err = readSyntheticTerminalPackage(f.facts.programme, f)
	require.ErrorIs(t, err, f.err)

	cases := []struct {
		name      string
		programme int
		family    core.ESDTType
		quantity  bool
		change    func(*syntheticTerminalProfile)
	}{
		{"wrong programme", 1, core.Fungible, false, func(f *syntheticTerminalProfile) { f.programme = "synthetic-sp2-03-programme-3" }},
		{"wrong label", 1, core.Fungible, false, func(f *syntheticTerminalProfile) { f.originLabel = "synthetic-sp2-03-programme-3-origin" }},
		{"geometry absent", 1, core.Fungible, false, func(f *syntheticTerminalProfile) { f.geometry = nil }},
		{"origin absent", 1, core.Fungible, false, func(f *syntheticTerminalProfile) { f.origin = nil }},
		{"origin not EOA", 1, core.Fungible, false, func(f *syntheticTerminalProfile) { f.origin = make([]byte, 32) }},
		{"origin wrong shard", 1, core.Fungible, false, func(f *syntheticTerminalProfile) { f.originShard = (f.originShard + 1) % 3 }},
		{"origin invalid shard", 1, core.Fungible, false, func(f *syntheticTerminalProfile) { f.originShard = 3 }},
		{"P2 wrong origin", 2, core.Fungible, false, func(f *syntheticTerminalProfile) { f.origin[0] ^= 1 }},
		{"P2 different family", 2, core.SemiFungible, false, func(f *syntheticTerminalProfile) {}},
		{"token invalid", 1, core.Fungible, false, func(f *syntheticTerminalProfile) { f.data.token = nil }},
		{"manager mismatch", 1, core.Fungible, false, func(f *syntheticTerminalProfile) { f.data.record.Owner = nil }},
		{"type mismatch", 1, core.Fungible, false, func(f *syntheticTerminalProfile) { f.data.record.TokenType = []byte("wrong") }},
		{"manager properties mismatch", 1, core.Fungible, false, func(f *syntheticTerminalProfile) { f.data.record.CanFreeze = true }},
		{"existing role state not fresh", 1, core.Fungible, false, func(f *syntheticTerminalProfile) { f.data.record.Roles = []vm.DRWATokenRoleHolder{{Address: f.origin}} }},
		{"unsupported family", 1, core.NonFungible, false, func(f *syntheticTerminalProfile) {}},
		{"creation stopped", 1, core.SemiFungible, false, func(f *syntheticTerminalProfile) { f.data.record.NFTCreateStopped = true }},
		{"quantity capability absent", 1, core.SemiFungible, true, func(f *syntheticTerminalProfile) { f.quantityCreationAllowed = false }},
		{"quantity evidence absent", 1, core.SemiFungible, true, func(f *syntheticTerminalProfile) { f.quantityRecordEvidence = false }},
		{"quantity unsupported", 1, core.NonFungibleV2, true, func(f *syntheticTerminalProfile) {}},
		{"quantity not required", 1, core.SemiFungible, true, func(f *syntheticTerminalProfile) { f.quantityRoleRequired = false }},
		{"reachability missing", 1, core.Fungible, false, func(f *syntheticTerminalProfile) { f.reachableFunctions = f.reachableFunctions[:1] }},
		{"required role missing", 1, core.Fungible, false, func(f *syntheticTerminalProfile) { f.bindings = f.bindings[:1] }},
		{"role not allowed", 1, core.Fungible, false, func(f *syntheticTerminalProfile) { f.bindings[0].role = []byte(core.ESDTRoleTransfer) }},
		{"extra holder", 1, core.Fungible, false, func(f *syntheticTerminalProfile) { f.bindings[0].holders = append(f.bindings[0].holders, f.origin) }},
		{"wrong holder", 1, core.Fungible, false, func(f *syntheticTerminalProfile) { f.bindings[0].holders[0][0] ^= 1 }},
		{"closure substitution", 1, core.Fungible, false, func(f *syntheticTerminalProfile) { f.closure = "preserve-and-close" }},
		{"exception wrong", 1, core.Fungible, false, func(f *syntheticTerminalProfile) { f.burnException = false }},
		{"tracking wrong", 2, core.Fungible, false, func(f *syntheticTerminalProfile) { f.trackPositions = false }},
		{"ordinary movement", 1, core.Fungible, false, func(f *syntheticTerminalProfile) { f.ordinaryValueMovement = true }},
		{"supply increase", 1, core.Fungible, false, func(f *syntheticTerminalProfile) { f.supplyIncrease = true }},
		{"rights not retained", 2, core.Fungible, false, func(f *syntheticTerminalProfile) { f.preserveRightsClaims = false }},
		{"collection purpose wrong", 1, core.Fungible, false, func(f *syntheticTerminalProfile) { f.collectionPurpose = "" }},
		{"collection sink wrong", 1, core.Fungible, false, func(f *syntheticTerminalProfile) { f.collectionSink[0] ^= 1 }},
		{"collection proof absent", 1, core.Fungible, false, func(f *syntheticTerminalProfile) { f.collectionPathProved = false }},
		{"terminal burn proof absent", 1, core.Fungible, false, func(f *syntheticTerminalProfile) { f.terminalBurnPathProved = false }},
		{"preserve sink", 2, core.Fungible, false, func(f *syntheticTerminalProfile) { f.collectionSink = f.origin }},
		{"preserve collection", 2, core.Fungible, false, func(f *syntheticTerminalProfile) { f.collectionPathProved = true }},
		{"preserve terminal burn", 2, core.Fungible, false, func(f *syntheticTerminalProfile) { f.terminalBurnPathProved = true }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := r50TerminalFixture(t, c.programme, c.family, c.quantity)
			c.change(&f.facts)
			got, err := readSyntheticTerminalPackage(fmt.Sprintf("synthetic-sp2-03-programme-%d", c.programme), f)
			require.ErrorIs(t, err, errSyntheticTerminalDesign)
			require.Equal(t, syntheticTerminalPackage{}, got)
		})
	}
}

func TestQualR50SP248TerminalClassSeparateFromOrdinary(t *testing.T) {
	for p := 1; p <= 6; p++ {
		programme := fmt.Sprintf("synthetic-sp2-03-programme-%d", p)
		for _, row := range []struct {
			family   core.ESDTType
			function string
			eligible bool
		}{
			{core.Fungible, core.BuiltInFunctionESDTLocalBurn, true},
			{core.SemiFungible, core.BuiltInFunctionESDTNFTBurn, true},
			{core.NonFungibleV2, core.BuiltInFunctionESDTNFTBurn, true},
			{core.Fungible, core.BuiltInFunctionESDTLocalMint, false},
			{core.SemiFungible, core.BuiltInFunctionESDTNFTAddQuantity, false},
			{core.Fungible, core.BuiltInFunctionESDTNFTBurn, false},
		} {
			for _, phase := range []string{"SETUP", "OPEN", "WIND_DOWN", "WIND_DOWN_SEALED", "CLOSED"} {
				want := syntheticSupplyDesignExcluded
				if p%2 == 1 && row.eligible && phase == "WIND_DOWN" {
					want = syntheticSupplyDesignHeld
				}
				require.Equal(t, want, syntheticTerminalSupplyDesign(programme, row.family, row.function, phase))
				require.Equal(t, syntheticSupplyOutsideDesign, syntheticOrdinarySupplyDesign(programme, supplyTerminalDecrease, row.family, row.function, phase))
			}
		}
	}
	require.Equal(t, syntheticSupplyOutsideDesign, syntheticTerminalSupplyDesign("other", core.Fungible, core.BuiltInFunctionESDTLocalBurn, "WIND_DOWN"))
}
