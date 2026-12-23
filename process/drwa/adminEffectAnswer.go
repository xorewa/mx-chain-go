package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// Answer is the metachain reader of the native callback of an admin leg
// (CarrierOutcomeReader, registered for AdminEffectFunctionName; DEFECTS 67).
// A leg is a native asynchronous call (emitAdminLeg), so the shard's answer
// (verifiedAdminEffectContext.Ack) returns to the ESDT system contract as the
// native callback, with what the leg brought less the destination work.
//
// The answer is no acknowledgement (owner decision 29.1 A, "evidence only, as
// built": the native callback sets no bit). The outcome of a leg is the
// Acknowledge with canonical-final evidence, paid by the gas of the operation
// that presents it (29.2 A). Answer reads, and writes nothing: it takes the
// answer of an open leg of an open effect, delivered by the system account of
// that leg's shard, and returns the gas it uses - the answer work of the
// effect's retained price (Part A L5500: the origin prepays the "ack
// return"). The callback's remaining gas goes back by the native refund.
//
// Anything else is refused, and the contract gives its own answer to the
// callback: an ordinary denial, never the fatal class.
func (a *AdminEffects) Answer(input *vmcommon.ContractCallInput) (uint64, error) {
	if a == nil || input == nil || input.CallType != vmData.AsynchronousCallBack ||
		input.Function != RegistryAcknowledgmentFunctionName || !bytes.Equal(input.RecipientAddr, core.ESDTSCAddress) ||
		input.CallValue == nil || input.CallValue.Sign() != 0 ||
		len(input.CallerAddr) != len(core.SystemAccountAddress) || len(input.Arguments) != 4 ||
		!bytes.Equal(input.Arguments[0], []byte{byte(vmcommon.Ok)}) || string(input.Arguments[1]) != AdminEffectFunctionName {
		return 0, ErrInvalidAdminEffect
	}
	shard := uint32(input.CallerAddr[len(input.CallerAddr)-1])
	if shard >= a.args.Shards || !bytes.Equal(input.CallerAddr, registryDeltaSystemAddress(shard)) {
		return 0, ErrInvalidAdminEffect
	}
	carrier, err := a.carrier()
	if err != nil {
		return 0, err
	}
	effectID, legID := input.Arguments[2], input.Arguments[3]
	account, o, _, err := a.load(effectID)
	if err != nil {
		return 0, err
	}
	if o == nil {
		return 0, ErrAdminEffectNotOpen
	}
	// The leg the answer names: its identifier is the one Open derived for
	// that ordinal.
	leg := uint32(0)
	for ; leg < o.Legs; leg++ {
		id, digestErr := carrier.digest("LEG", o.EffectID, binary.BigEndian.AppendUint32(nil, leg))
		if digestErr != nil {
			return 0, errors.Join(ErrInvalidAdminEffect, vm.DRWAKeepClass(digestErr, digestErr))
		}
		if bytes.Equal(id, legID) {
			break
		}
	}
	if leg == o.Legs || o.HasAcknowledged(leg) {
		return 0, ErrInvalidAdminEffect
	}
	envelope, err := a.leg(account, o, leg)
	if err != nil {
		return 0, err
	}
	// The retained envelope's integrity, as Acknowledge and Redrive check it,
	// and the leg's shard: only that shard's system account answers it.
	e, err := carrier.decode(envelope)
	if err != nil {
		return 0, errors.Join(ErrInvalidAdminEffect, vm.DRWAKeepClass(err, err))
	}
	if !bytes.Equal(e.effectID, o.EffectID) || !bytes.Equal(e.openCommitment, o.Commitment) || e.targetShard != shard {
		return 0, ErrInvalidAdminEffect
	}
	funded, err := a.args.Funding.Read(AdminEffectCarrierClass, o.EffectID)
	if err != nil {
		return 0, err
	}
	// The answer work is the one the origin retained and charged the leg for
	// (Funding.Accept). A leg whose bit is set (checked above, as Redrive
	// checks it) has its outcome: Acknowledge applies both in one step.
	if funded == nil || input.GasProvided < funded.Price.Success {
		return 0, ErrInvalidAdminEffect
	}
	return funded.Price.Success, nil
}
