package drwa

import (
	"bytes"
	"errors"
	"slices"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

var errTerminalAdminPlan = errors.New("DRWA terminal administration plan inconsistent with B5")

type terminalAdminRoleRule byte

const (
	terminalRoleUnavailable terminalAdminRoleRule = iota
	terminalRoleRevoke
	terminalRoleRevokeAfterZeroSupply
	terminalRoleStopCreate
)

// B5 revision 2 (36.2.H/O50). A stock validator accepting a role does not
// make it eligible for retirement. Static MetaESDT is held under O02.
func terminalRoleRule(family core.ESDTType, profile, role string) terminalAdminRoleRule {
	if !terminalPlanFamily(family, profile) {
		return terminalRoleUnavailable
	}
	switch role {
	case core.ESDTRoleLocalBurn, core.ESDTRoleNFTBurn:
		if (role == core.ESDTRoleLocalBurn) != (family == core.Fungible) {
			return terminalRoleUnavailable
		}
		if profile == syntheticBurnAndRetire {
			return terminalRoleRevokeAfterZeroSupply
		}
		return terminalRoleRevoke
	case core.ESDTRoleLocalMint:
		if family == core.Fungible {
			return terminalRoleRevoke
		}
	case core.ESDTRoleNFTCreate:
		if nonceFamily(family) {
			return terminalRoleStopCreate
		}
	case core.ESDTRoleNFTAddQuantity:
		if family == core.SemiFungible || family == core.DynamicSFT || family == core.DynamicMeta {
			return terminalRoleRevoke
		}
	case core.ESDTRoleModifyCreator, core.ESDTRoleModifyRoyalties, core.ESDTRoleNFTAddURI,
		core.ESDTRoleNFTRecreate, core.ESDTRoleNFTUpdate, core.ESDTRoleNFTUpdateAttributes, core.ESDTRoleSetNewURI:
		switch family {
		case core.NonFungibleV2, core.DynamicNFT, core.DynamicSFT, core.DynamicMeta:
			return terminalRoleRevoke
		}
	}
	return terminalRoleUnavailable
}

func terminalPlanFamily(family core.ESDTType, profile string) bool {
	return (profile == syntheticBurnAndRetire || profile == syntheticPreserveAndClose) &&
		family != core.MetaFungible && (family == core.Fungible || nonceFamily(family))
}

// This is the logical pre-notice plan check. The native retirement owner
// supplies the complete current ESDT record, committed manager, effective
// regrant guard, admitted bounds and verified protected routes and hash
// operands. The check allocates no wire format, GAS identity or authority.
type terminalAdminPlan struct {
	token, cebHash, semanticsHash []byte
	cebEpoch                      uint64
	family                        core.ESDTType
	profile                       string
	sourceHash, terminalHash      []byte
	steps                         []terminalAdminPlanStep
}

type terminalAdminPlanStep struct {
	role                string
	subjects            [][]byte
	operation           string
	predecessor, result []byte
	acks                []AdminEffectLeg
	gas                 uint64
}

type terminalAdminPlanSource struct {
	token, cebHash, semanticsHash, adminHash []byte
	cebEpoch                                 uint64
	profile                                  string
	record                                   vm.DRWATokenAdminRecord
	manager                                  []byte
	maxSteps, maxGas                         uint64
	shards                                   uint32
	shardOf                                  func([]byte) uint32
	creationRegrantGuard                     bool
	priorCreationStopProof                   bool
}

// validate checks the ordered plan against the complete source assignments. Order
// comes from the native plan producer. The hash chain checks continuity;
// the native producer must establish each exact transition and its ACKs.
// Architecture 4270 requires the permanent reserved manager.
func (plan terminalAdminPlan) validate(source terminalAdminPlanSource) error {
	record := source.record
	if !terminalPlanFamily(plan.family, plan.profile) || !vmcommon.ValidateToken(plan.token) ||
		plan.cebEpoch == 0 || plan.cebEpoch != source.cebEpoch || plan.profile != source.profile ||
		!bytes.Equal(plan.token, source.token) || !bytes.Equal(plan.cebHash, source.cebHash) ||
		!bytes.Equal(plan.semanticsHash, source.semanticsHash) || !bytes.Equal(plan.sourceHash, source.adminHash) ||
		len(plan.cebHash) != common.HashSize || len(plan.semanticsHash) != common.HashSize ||
		len(plan.sourceHash) != common.HashSize || len(plan.terminalHash) != common.HashSize ||
		!bytes.Equal(source.manager, vm.DRWAManagerAddress) || !bytes.Equal(record.Owner, source.manager) ||
		string(record.TokenType) != plan.family.String() || !setupManagerPropertiesMatch(record, plan.family.String()) ||
		source.shards == 0 || source.shards > maxCarrierLegs || source.shardOf == nil ||
		source.maxSteps == 0 || uint64(len(plan.steps)) > source.maxSteps || source.maxGas == 0 {
		return errTerminalAdminPlan
	}

	pending, createHolders, err := plan.removals(record)
	if err != nil {
		return err
	}
	creationPending := nonceFamily(plan.family) && !record.NFTCreateStopped
	if nonceFamily(plan.family) && (!source.creationRegrantGuard ||
		(record.NFTCreateStopped && (!source.priorCreationStopProof || len(pending[core.ESDTRoleNFTCreate]) != 0))) {
		return errTerminalAdminPlan
	}

	prior, gasLeft := plan.sourceHash, source.maxGas
	for _, step := range plan.steps {
		holders := pending[step.role]
		rule := terminalRoleRule(plan.family, plan.profile, step.role)
		switch rule {
		case terminalRoleRevoke, terminalRoleRevokeAfterZeroSupply:
			if step.operation != core.BuiltInFunctionUnSetESDTRole || len(step.subjects) != 1 {
				return errTerminalAdminPlan
			}
		case terminalRoleStopCreate:
			if !creationPending || step.operation != "stopNFTCreate" || !slices.EqualFunc(step.subjects, createHolders, bytes.Equal) {
				return errTerminalAdminPlan
			}
			creationPending = false
		default:
			return errTerminalAdminPlan
		}

		if step.gas == 0 || step.gas > gasLeft || !bytes.Equal(step.predecessor, prior) ||
			len(step.result) != common.HashSize || bytes.Equal(step.result, prior) ||
			!step.consumeAssignments(holders, source) {
			return errTerminalAdminPlan
		}
		prior, gasLeft = step.result, gasLeft-step.gas
	}
	if creationPending || !bytes.Equal(prior, plan.terminalHash) {
		return errTerminalAdminPlan
	}
	for _, holders := range pending {
		if len(holders) != 0 {
			return errTerminalAdminPlan
		}
	}
	return nil
}

func (plan terminalAdminPlan) removals(record vm.DRWATokenAdminRecord) (map[string]map[string]struct{}, [][]byte, error) {
	removals := make(map[string]map[string]struct{})
	// The dedicated native stop takes former holders in ESDT record order.
	var createHolders [][]byte
	for _, holder := range record.Roles {
		if len(holder.Address) != len(core.SystemAccountAddress) {
			return nil, nil, errTerminalAdminPlan
		}
		for _, role := range holder.Roles {
			name := string(role)
			if terminalRoleRule(plan.family, plan.profile, name) == terminalRoleUnavailable {
				return nil, nil, errTerminalAdminPlan
			}
			holders := removals[name]
			// Architecture 2315–2318 selects the single-origin profile.
			// Its native grant path permits only one active NFT-create holder.
			if name == core.ESDTRoleNFTCreate && len(holders) != 0 {
				return nil, nil, errTerminalAdminPlan
			}
			if holders == nil {
				holders = make(map[string]struct{})
				removals[name] = holders
			}
			if _, duplicate := holders[string(holder.Address)]; duplicate {
				return nil, nil, errTerminalAdminPlan
			}
			holders[string(holder.Address)] = struct{}{}
			if name == core.ESDTRoleNFTCreate {
				createHolders = append(createHolders, holder.Address)
			}
		}
	}
	return removals, createHolders, nil
}

func (step terminalAdminPlanStep) consumeAssignments(holders map[string]struct{}, source terminalAdminPlanSource) bool {
	// Supported protected role routes have one destination leg per holder.
	// An unstopped capability with no known holder has no proven leg on R42.
	if len(step.acks) == 0 || len(step.acks) > maxCarrierLegs || len(step.acks) != len(step.subjects) {
		return false
	}
	subjects := make(map[string]struct{}, len(step.subjects))
	for _, subject := range step.subjects {
		if _, assigned := holders[string(subject)]; !assigned {
			return false
		}
		delete(holders, string(subject))
		subjects[string(subject)] = struct{}{}
	}
	for i, ack := range step.acks {
		if _, present := subjects[string(ack.Target)]; !present || ack.Shard >= source.shards ||
			ack.Shard != source.shardOf(bytes.Clone(ack.Target)) ||
			len(ack.Predecessor) != common.HashSize || len(ack.Result) != common.HashSize ||
			bytes.Equal(ack.Predecessor, ack.Result) {
			return false
		}
		if i > 0 {
			prev := step.acks[i-1]
			if ack.Shard < prev.Shard || (ack.Shard == prev.Shard && bytes.Compare(ack.Target, prev.Target) <= 0) {
				return false
			}
		}
		delete(subjects, string(ack.Target))
	}
	return true
}
