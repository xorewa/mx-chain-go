package drwa

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/common"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

var errTerminalAdminLastUse = errors.New("DRWA terminal administration last use unavailable")

// Logical view of the original retirement plan's next step. No new plan,
// operation name, capability assignment or physical plan representation is
// allocated by this consumer. The original class resolves these facts.
type terminalAdminLastUseStep struct {
	binding                 SupplyEvidenceBinding
	planHash, semanticsHash []byte
	index                   uint64
	capability              string
}

// The owning plan/work reader reconstructs exact remaining capability work
// from current canonical records, NOT from requester-supplied booleans. A
// missing record never means complete. Work may include a previous use's
// terminal acknowledgement, not merely its initiation.
type terminalAdminCapabilityWork struct {
	binding                 SupplyEvidenceBinding
	planHash, semanticsHash []byte
	index                   uint64
	capability              string
	complete                bool
	remaining               uint64
	// The independent authenticated retained last-use observation. For an
	// explicitly unused capability this is the owning exhaustive no-use proof,
	// not a null commitment.
	workCommitment []byte
}

type terminalAdminLastUseSource interface {
	ReadTerminalCapabilityWork(terminalAdminLastUseStep) (terminalAdminCapabilityWork, error)
	// Read current, authenticated closure-bound supply state and guarantee no
	// intervening invalidating write for this exact operation. It may reuse
	// SP2-64's native origin evidence reader; an unavailable freshness proof
	// must return error. This is not a live remote read or an alternative seal.
	ReadTerminalBurnSupply(terminalAdminLastUseStep) (verifiedOriginSupplyState, error)
	IsInterfaceNil() bool
}

// Check last-use before the owning admin step, not after its ACK. Unrelated
// revocations need not wait on total supply. A required burn capability in
// burn-and-retire remains available until all its uses complete AND canonical
// origin evidence establishes zero supply. The preserve terminal profile
// has no new terminal burn requirement. This read cannot authorize or apply
// a role change, and never substitutes for exact plan step / target / ACK_SET.
func readTerminalAdminLastUse(head terminalReadbackHead, step terminalAdminLastUseStep, source terminalAdminLastUseSource) error {
	if check.IfNil(source) || !terminalBindingEqual(head.binding, step.binding) ||
		!vmcommon.ValidateToken(step.binding.Token) || step.binding.CEBEpoch == 0 || len(step.binding.CEBHash) != common.HashSize ||
		len(step.binding.Action) != common.HashSize || step.binding.Closure == 0 || step.binding.OriginShard >= head.executionShards ||
		len(step.planHash) != common.HashSize || len(step.semanticsHash) != common.HashSize ||
		!bytes.Equal(head.semanticsHash, step.semanticsHash) || step.capability == "" ||
		(head.profile != syntheticBurnAndRetire && head.profile != syntheticPreserveAndClose) ||
		head.lifecycle != "WIND_DOWN" || head.activation != "WindDownDeny" {
		return errTerminalAdminLastUse
	}
	work, err := source.ReadTerminalCapabilityWork(cloneTerminalAdminLastUseStep(step))
	if err != nil || !terminalBindingEqual(step.binding, work.binding) ||
		!bytes.Equal(work.planHash, step.planHash) || !bytes.Equal(work.semanticsHash, step.semanticsHash) ||
		work.index != step.index || work.capability != step.capability ||
		!work.complete || work.remaining != 0 || len(work.workCommitment) != common.HashSize {
		return errTerminalAdminLastUse
	}
	burn := step.capability == core.ESDTRoleLocalBurn || step.capability == core.ESDTRoleNFTBurn
	if head.profile == syntheticBurnAndRetire && burn {
		s, err := source.ReadTerminalBurnSupply(cloneTerminalAdminLastUseStep(step))
		if err != nil || !terminalBindingEqual(s.binding, step.binding) || !bytes.Equal(s.origin, head.origin) ||
			len(s.hash) != common.HashSize || s.family != head.family ||
			s.liveSupply == nil || s.liveSupply.Sign() != 0 {
			return errTerminalAdminLastUse
		}
	}
	return nil
}

func cloneTerminalAdminLastUseStep(s terminalAdminLastUseStep) terminalAdminLastUseStep {
	s.binding = cloneSupplyEvidenceBinding(s.binding)
	s.planHash, s.semanticsHash = bytes.Clone(s.planHash), bytes.Clone(s.semanticsHash)
	return s
}
