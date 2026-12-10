package drwa

import (
	"bytes"
	"encoding/hex"
	"errors"
	"slices"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

var errSyntheticTerminalDesign = errors.New("synthetic terminal design unavailable or inconsistent")

const (
	syntheticBurnAndRetire    = "burn-and-retire"
	syntheticPreserveAndClose = "preserve-and-close"
	syntheticWindDownPurpose  = "PROGRAM_WIND_DOWN"
	// M199, T01.2: public synthetic candidate only, not an appointment.
	syntheticProgramme2Origin = "4bee7444875488423d448d81cfe065d6132f5b4eda1c26b81bd1355d95940e3b"
)

// These are catalogue dispositions only, not a persisted flag or execution
// capability. PB02-B retains the six programme choices from entry244.
type syntheticOpenRedemptionDisposition uint8

const (
	syntheticOpenRedemptionUnknown syntheticOpenRedemptionDisposition = iota
	syntheticOpenRedemptionNotAdmitted
	syntheticOpenRedemptionNotOffered
)

// Only documentary selectors are accepted; these do not establish native
// programme identity, a CEB, role, or admission. Entry 255, T01/T02.
type syntheticTerminalDesign struct {
	programme, originLabel, fixedOrigin, closure         string
	burnException, trackPositions, requireZeroLiveSupply bool
	collectionPurpose                                    string
	openRedemption                                       syntheticOpenRedemptionDisposition
}

func syntheticTerminalDesignFor(programme string) (syntheticTerminalDesign, error) {
	d := syntheticTerminalDesign{programme: programme, openRedemption: syntheticOpenRedemptionNotOffered}
	switch programme {
	case "synthetic-sp2-03-programme-1", "synthetic-sp2-03-programme-3", "synthetic-sp2-03-programme-5":
		d.closure = syntheticBurnAndRetire
		d.burnException, d.requireZeroLiveSupply = true, true
		d.collectionPurpose = syntheticWindDownPurpose
	case "synthetic-sp2-03-programme-2":
		d.closure, d.trackPositions = syntheticPreserveAndClose, true
		d.fixedOrigin = syntheticProgramme2Origin
	case "synthetic-sp2-03-programme-4", "synthetic-sp2-03-programme-6":
		d.closure, d.trackPositions = syntheticPreserveAndClose, true
	default:
		return syntheticTerminalDesign{}, errSyntheticTerminalDesign
	}
	if programme == "synthetic-sp2-03-programme-1" {
		d.openRedemption = syntheticOpenRedemptionNotAdmitted
	}
	if d.fixedOrigin == "" {
		d.originLabel = programme + "-origin"
	}
	return d, nil
}

// The terminal classification is separate from entry 244's ordinary O1
// classification. It never admits an operation, even for a matching plan.
func syntheticTerminalSupplyDesign(programme string, family core.ESDTType, function, lifecycle string) syntheticSupplyDesignDisposition {
	d, err := syntheticTerminalDesignFor(programme)
	if err != nil {
		return syntheticSupplyOutsideDesign
	}
	if d.closure != syntheticBurnAndRetire || lifecycle != "WIND_DOWN" || !supplyFamilyOperationSupported(family, function) {
		return syntheticSupplyDesignExcluded
	}
	if _, err = supplyAccountingDirection(supplyTerminalDecrease, function); err != nil {
		return syntheticSupplyDesignExcluded
	}
	return syntheticSupplyDesignHeld
}

// Facts must come from the owning registered-token, CEB-capability,
// source-generated reachability and terminal-policy readers. There is NO
// installed supplier in this increment. Tests use explicitly scoped facts.
// This is a logical readback, not a physical codec or a proof of those facts.
type syntheticTerminalProfile struct {
	programme, originLabel                                                string
	data                                                                  nativeTokenAdminData
	family                                                                core.ESDTType
	origin                                                                []byte
	originShard                                                           uint32
	geometry                                                              vmcommon.Coordinator
	bindings                                                              []tokenAdminBinding
	reachableFunctions                                                    []string
	quantityRoleRequired, quantityCreationAllowed, quantityRecordEvidence bool

	closure                                      string
	burnException, trackPositions                bool
	ordinaryValueMovement, supplyIncrease        bool
	preserveRightsClaims                         bool
	collectionPurpose                            string
	collectionSink                               []byte
	collectionPathProved, terminalBurnPathProved bool
}

type syntheticTerminalProfileSource interface {
	ReadSyntheticTerminalProfile(programme string) (syntheticTerminalProfile, error)
	IsInterfaceNil() bool
}

// The owning interpretation of C01 R4-C's logical terminal fields and
// conditional supply-role target. The result is explicitly HELD and contains
// no hash, wire encoding, authority, role assignment or execution token.
type syntheticTerminalPackage struct {
	design              syntheticTerminalDesign
	token, origin       []byte
	family              core.ESDTType
	originShard, shards uint32
	roles               []string
	adminProfile        string
	adminBaseline       vm.DRWATokenAdminRecord
	collectionSink      []byte
	admission           syntheticSupplyDesignDisposition
}

func readSyntheticTerminalPackage(programme string, source syntheticTerminalProfileSource) (syntheticTerminalPackage, error) {
	d, err := syntheticTerminalDesignFor(programme)
	if err != nil || check.IfNil(source) {
		return syntheticTerminalPackage{}, errSyntheticTerminalDesign
	}
	f, err := source.ReadSyntheticTerminalProfile(programme)
	if err != nil {
		return syntheticTerminalPackage{}, err
	}
	if f.programme != programme || !syntheticTerminalOriginMatches(d, f) {
		return syntheticTerminalPackage{}, errSyntheticTerminalDesign
	}
	roles, err := syntheticTerminalAdminRoles(d, f)
	if err != nil || !syntheticTerminalSemanticsMatch(d, f) {
		return syntheticTerminalPackage{}, errSyntheticTerminalDesign
	}
	// Return the observed immutable native baseline (including stop flags),
	// but never a predicted commitment or an applied assignment.
	record := f.data.record
	record.Owner = bytes.Clone(record.Owner)
	record.TokenType = bytes.Clone(record.TokenType)
	return syntheticTerminalPackage{
		design: d, token: bytes.Clone(f.data.token), origin: bytes.Clone(f.origin),
		family: f.family, originShard: f.originShard, shards: f.geometry.NumberOfShards(),
		roles: roles, adminProfile: tokenAdminProfile, adminBaseline: record, collectionSink: bytes.Clone(f.collectionSink), admission: syntheticSupplyDesignHeld,
	}, nil
}

func syntheticTerminalOriginMatches(d syntheticTerminalDesign, f syntheticTerminalProfile) bool {
	if check.IfNil(f.geometry) || len(f.origin) != len(core.SystemAccountAddress) ||
		core.IsSmartContractAddress(f.origin) || core.IsSystemAccountAddress(f.origin) ||
		f.originShard >= f.geometry.NumberOfShards() || f.geometry.ComputeId(f.origin) != f.originShard {
		return false
	}
	if d.fixedOrigin != "" {
		return hex.EncodeToString(f.origin) == d.fixedOrigin && f.originShard == 1 &&
			f.geometry.NumberOfShards() == 3 && f.originLabel == ""
	}
	return f.originLabel == d.originLabel
}

// Reconcile exactly the origin-local supply-role target, not other native
// admin state. A supported primitive never establishes CEB capability. The
// selected role bindings and generated reachability must both match; a
// missing required role holds the profile rather than silently reducing it.
func syntheticTerminalAdminRoles(d syntheticTerminalDesign, f syntheticTerminalProfile) ([]string, error) {
	family := f.family.String()
	record := f.data.record
	if !vmcommon.ValidateToken(f.data.token) || !bytes.Equal(record.Owner, ReservedManagerAddress()) ||
		string(record.TokenType) != family || !setupManagerPropertiesMatch(record, family) || len(record.Roles) != 0 {
		return nil, errSyntheticTerminalDesign
	}
	var roles, functions []string
	switch {
	case f.family == core.Fungible:
		roles = []string{core.ESDTRoleLocalMint, core.ESDTRoleLocalBurn}
		functions = []string{core.BuiltInFunctionESDTLocalMint, core.BuiltInFunctionESDTLocalBurn}
	case d.fixedOrigin == "" && nonceFamily(f.family) && !record.NFTCreateStopped:
		roles = []string{core.ESDTRoleNFTCreate, core.ESDTRoleNFTBurn}
		functions = []string{core.BuiltInFunctionESDTNFTCreate, core.BuiltInFunctionESDTNFTBurn}
	default:
		return nil, errSyntheticTerminalDesign
	}
	if f.quantityRoleRequired {
		if !f.quantityCreationAllowed || !f.quantityRecordEvidence ||
			!supplyFamilyOperationSupported(f.family, core.BuiltInFunctionESDTNFTAddQuantity) {
			return nil, errSyntheticTerminalDesign
		}
		roles = append(roles, core.ESDTRoleNFTAddQuantity)
		functions = append(functions, core.BuiltInFunctionESDTNFTAddQuantity)
	}
	for _, function := range functions {
		if !slices.Contains(f.reachableFunctions, function) {
			return nil, errSyntheticTerminalDesign
		}
	}
	slices.Sort(roles)
	if len(f.bindings) != len(roles) {
		return nil, errSyntheticTerminalDesign
	}
	for i, binding := range f.bindings {
		if string(binding.role) != roles[i] || len(binding.holders) != 1 || !bytes.Equal(binding.holders[0], f.origin) {
			return nil, errSyntheticTerminalDesign
		}
	}
	return roles, nil
}

// The two plans are not interchangeable. Preserve means continuing rights and
// position tracking, not zero supply. The collection and burn evidence for
// burn-and-retire must both be supplied before activation can be considered;
// these logical comparisons never establish either native capability.
func syntheticTerminalSemanticsMatch(d syntheticTerminalDesign, f syntheticTerminalProfile) bool {
	if f.closure != d.closure || f.burnException != d.burnException || f.trackPositions != d.trackPositions ||
		f.ordinaryValueMovement || f.supplyIncrease || !f.preserveRightsClaims || f.collectionPurpose != d.collectionPurpose {
		return false
	}
	if d.closure == syntheticBurnAndRetire {
		return bytes.Equal(f.collectionSink, f.origin) && f.collectionPathProved && f.terminalBurnPathProved
	}
	return len(f.collectionSink) == 0 && !f.collectionPathProved && !f.terminalBurnPathProved
}
