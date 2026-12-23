package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
)

// readTerminalAdminACKSet is the original native history/funding reader for
// one completed immutable plan step. Its inputs must come from that GAS's
// canonical plan and actual owning operation, not a requester-selected plan,
// leg set or source. It does NOT prove exhaustive remaining capability work
// or final expected admin-state; those are separate last-use/step-8 facts.
func readTerminalAdminACKSet(a *AdminEffects, h terminalReadbackHead, step terminalAdminLastUseStep, request AdminEffectRequest, proofs [][]byte) ([]byte, error) {
	rule := terminalRoleRule(h.family, h.profile, step.capability)
	if (rule != terminalRoleRevoke && rule != terminalRoleRevokeAfterZeroSupply) || a == nil || a.open == nil || a.codec == nil || a.codec.state == nil || a.args.Funding == nil || a.codec.hasher.Size() != common.HashSize || a.args.Shards != h.executionShards ||
		!terminalBindingEqual(h.binding, step.binding) || !bytes.Equal(h.semanticsHash, step.semanticsHash) ||
		len(step.planHash) != common.HashSize || len(step.binding.Action) != common.HashSize ||
		h.lifecycle != "WIND_DOWN" || h.activation != "WindDownDeny" ||
		request.Binding != "TERMINAL" || request.Operation != "DRWAApplyTokenAdmin" || request.PlanStep == nil || *request.PlanStep != step.index ||
		!bytes.Equal(request.TokenID, step.binding.Token) || request.Epoch != step.binding.CEBEpoch ||
		!bytes.Equal(request.ActionID, step.binding.Action) || !bytes.Equal(request.PlanDigest, step.planHash) ||
		len(request.Origin) != common.HashSize || len(request.Legs) == 0 || len(request.Legs) > maxCarrierLegs ||
		len(proofs) != len(request.Legs) || len(request.Payload) > a.codec.maxBytes {
		return nil, errTerminalAdminLastUse
	}
	family, e := core.ConvertESDTTypeToUint32(string(request.TokenType))
	if e != nil || core.ESDTType(family) != h.family {
		return nil, errTerminalAdminLastUse
	}
	c := a.codec
	var out []byte
	err := verifyRegistrationState([]state.AccountsAdapter{c.state.accounts}, func() error {
		account, e := c.state.systemAccount()
		if e != nil {
			return e
		}
		member, _, e := account.RetrieveValue(append([]byte(registryMemberKeyPrefix), request.TokenID...))
		if e != nil {
			return e
		}
		if !bytes.Equal(member, []byte{1}) {
			return errTerminalAdminLastUse
		}
		epoch, phase, _, e := lifecycleSealRead(c, account, request.TokenID)
		if e != nil {
			if errors.Is(e, ErrLifecycleSeal) || errors.Is(e, errInvalidRegistrationRecord) {
				return errTerminalAdminLastUse
			}
			return e
		}
		if epoch != request.Epoch || phase != h.lifecycle {
			return errTerminalAdminLastUse
		}
		if e = readTerminalCurrentCEB(c, account, h); e != nil {
			return e
		}
		raw, _, e := account.RetrieveValue(append([]byte(registrationActivationPrefix), request.TokenID...))
		if e != nil {
			return e
		}
		activation, e := c.decodeActivationParent(raw, request.TokenID)
		if e != nil {
			return activationParentFault(e, errTerminalAdminLastUse)
		}
		if string(activation[2]) != h.activation {
			return errTerminalAdminLastUse
		}
		carrier, e := a.carrier()
		if e != nil {
			return e
		}
		function, args, e := parsers.NewCallArgsParser().ParseData(string(request.Payload))
		// A single role-removal step. Non-role terminal operations need the
		// exact corresponding class/step interpretation; never infer it here.
		if e != nil || function != core.BuiltInFunctionUnSetESDTRole || len(args) != 2 || !bytes.Equal(args[0], request.TokenID) ||
			string(args[1]) != step.capability {
			return errTerminalAdminLastUse
		}
		normalized, e := carrier.normalized(request.Payload, []byte(function))
		if e != nil {
			return e
		}
		id, e := a.hash("DRWA/EFFECT/ADMINOP/v1", carrier.domain, request.Origin, normalized,
			certificateNumber(request.Epoch), request.ActionID)
		if e != nil {
			return e
		}
		fields, e := a.historyEntry(account, request.TokenID, id)
		if e != nil {
			if errors.Is(e, ErrInvalidAdminEffect) {
				return errTerminalAdminLastUse
			}
			return e
		}
		if len(fields[4])/4 != len(request.Legs) {
			return errTerminalAdminLastUse
		}
		funding, e := a.args.Funding.Read(AdminEffectCarrierClass, id)
		if e != nil {
			if errors.Is(e, ErrCarrierFunding) {
				return errTerminalAdminLastUse
			}
			return e
		}
		if funding == nil || funding.Phase != CarrierTerminal || int(funding.Legs) != len(request.Legs) {
			return errTerminalAdminLastUse
		}
		open, e := a.Read(id)
		if e != nil {
			if errors.Is(e, ErrInvalidAdminEffect) {
				return errTerminalAdminLastUse
			}
			return e
		}
		if open != nil {
			return errTerminalAdminLastUse
		}
		for i, leg := range request.Legs {
			n := uint32(i)
			if leg.Shard >= a.args.Shards || binary.BigEndian.Uint32(fields[4][4*i:]) != leg.Shard ||
				!funding.HasOutcome(n) || len(proofs[i]) == 0 {
				return errTerminalAdminLastUse
			}
			legID, e := carrier.digest("LEG", id, binary.BigEndian.AppendUint32(nil, n))
			if e != nil {
				return e
			}
			key, e := carrier.appliedKey(id, legID)
			if e != nil {
				return e
			}
			origin, applied, e := a.args.Evidence.ReadFinalItem(leg.Shard, key, bytes.Clone(proofs[i]))
			if e != nil || len(origin) != common.HashSize {
				return keepNodeLocalFault(e, errTerminalAdminLastUse)
			}
			envelope, e := carrier.decode(applied)
			if e != nil || !bytes.Equal(envelope.effectID, id) || !bytes.Equal(envelope.legID, legID) ||
				!bytes.Equal(envelope.origin, request.Origin) || !bytes.Equal(envelope.openCommitment, fields[3]) ||
				!bytes.Equal(envelope.tokenID, request.TokenID) || !bytes.Equal(envelope.tokenType, request.TokenType) ||
				string(envelope.binding) != "TERMINAL" || string(envelope.operation) != request.Operation ||
				envelope.cebEpoch != request.Epoch || !bytes.Equal(envelope.actionID, request.ActionID) ||
				!bytes.Equal(envelope.planDigest, request.PlanDigest) || !bytes.Equal(envelope.planStep, certificateNumber(step.index)) ||
				!bytes.Equal(envelope.payload, request.Payload) || envelope.targetShard != leg.Shard ||
				!bytes.Equal(envelope.targetKey, leg.Target) || !bytes.Equal(envelope.predecessor, leg.Predecessor) || !bytes.Equal(envelope.result, leg.Result) ||
				!bytes.Equal(envelope.gasVersion, funding.Identity) || envelope.workLimit != funding.Price.Destination {
				return errTerminalAdminLastUse
			}
			commitment, e := registrationAppliedHistoryCommitment(c, id, fields[3], n, leg.Shard, origin, key, applied)
			if e != nil || !bytes.Equal(commitment, fields[5][i*common.HashSize:(i+1)*common.HashSize]) {
				return errTerminalAdminLastUse
			}
		}
		binding, e := step.binding.encode(c)
		if e != nil {
			return e
		}
		history, e := c.frame(fields...)
		if e != nil {
			return e
		}
		body, e := c.frameBatch(true, binding, step.planHash, step.semanticsHash, certificateNumber(step.index),
			[]byte(step.capability), c.hasher.Compute(string(history)))
		if e != nil {
			return e
		}
		out = c.hasher.Compute(string(body))
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
