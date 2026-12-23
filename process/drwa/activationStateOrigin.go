package drwa

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// ActivationStateCarrierClass is the carrier class of the activation-state
// call. Its price is the schedule's; a class without one is refused.
const ActivationStateCarrierClass = "ActivationState"

const activationStateEffectTag = "DRWA/ACTIVATION_STATE_EFFECT/experimental1"

// ActivationStateOrigin is the metachain producer of the activation-state
// call: for a token this node activated, it sends every execution shard the
// node's own Activation record and genesis CEB body, with the materials of
// the body's manifest/profile and other dependencies. Whoever drives the
// replication supplies the materials, and each is taken only when it hashes
// to the body's reference; with the node's limits (SetDependencyLimits) the
// metachain then retains them itself, under the local dependency gate's keys,
// before it sends them.
type ActivationStateOrigin struct {
	phase   *BootstrapReadinessOrigin
	funding *CarrierFunding
	// retention stores the supplied materials on this node; without limits
	// it stores none.
	retention dependencyRetention
}

// SetDependencyLimits gives the producer, once, the node's retained-record
// limits: from then on a replication stores the supplied materials on this
// node before it sends them to the shards.
//
// This is no invariant of the type: an owner without limits stores nothing
// on this node - the state of DEFECTS item 32. The product's construction of
// a metachain node sets them (the factory, when it installs the phase
// drivers; once only, which a factory-level test pins); an owner without
// them exists for owner-level tests only.
func (o *ActivationStateOrigin) SetDependencyLimits(limits RegistrationResourceLimits) error {
	if o == nil || !o.retention.setLimits(o.phase.codec, o.funding.args.Block, limits) {
		return ErrActivationState
	}
	return nil
}

// NewActivationStateOrigin creates the producer over the bootstrap phase's
// owner (its store and bounds) and the node's funding owner.
func NewActivationStateOrigin(phase *BootstrapReadinessOrigin, funding *CarrierFunding) (*ActivationStateOrigin, error) {
	if phase == nil || funding == nil || funding.codec.state.accounts != phase.codec.state.accounts {
		return nil, ErrActivationState
	}
	return &ActivationStateOrigin{phase: phase, funding: funding}, nil
}

// IsInterfaceNil returns true if there is no value under the interface.
func (o *ActivationStateOrigin) IsInterfaceNil() bool { return o == nil }

// admitsInitialCapacity is read-only. The activation's own gas and the
// source plus every initial replication leg must fit both the native epoch
// ceiling and the transaction's gas after intrinsic costs. This check is not
// payment: the actual reservation must still be made in the activation's
// native execution, rather than in the subsequent replication caller.
func (o *ActivationStateOrigin) admitsInitialCapacity(maximum, activationGas, provided uint64) error {
	price, err := o.funding.args.Prices.CarrierPrice(ActivationStateCarrierClass)
	if err != nil {
		return err
	}
	source, err := core.SafeAddUint64(activationGas, price.Source)
	if err != nil {
		return errors.Join(ErrActivationReplicationGasLimit, err)
	}
	shards := o.phase.args.Shards
	if shards == 0 || shards > maxCarrierLegs {
		return ErrCarrierFunding
	}
	leg, total, _, err := carrierReserve(maximum, source, shards, carrierLegPrice(ActivationStateCarrierClass, price))
	if err != nil {
		return errors.Join(ErrActivationReplicationGasLimit, err)
	}
	if leg == 0 {
		return ErrActivationReplicationGasLimit
	}
	if provided < total {
		return ErrCarrierUnderfunded
	}
	return nil
}

// initialActivationPlan contains the exact dependency bytes bound by the
// signed genesis CEB and the existing owners' initial retained writes.
type initialActivationPlan struct {
	materials [][]byte
	effect    []byte
	retained  []scopedAdmissionWrite
	funding   scopedAdmissionWrite
}

// The three-shard activation configuration envelope is measured with the
// package's 600M transaction ceiling, retained-record budget, maximum
// genesis frame and native intrinsic cost. See
// TestQualF1ActivationGasAtTheBound. The manifest is included in both
// the material count and byte limit; the already-installed authority
// references also count towards the total reference limit.
const (
	activationMaxGenesisBytes  = 3128
	activationMaxReferences    = 58
	activationMaxMaterials     = 56
	activationMaxMaterialBytes = 4294
)

// initialPlan decodes the experimental fourth argument using the existing
// native Batch framing. Each leaf obeys the existing record bound; count and
// order are determined exclusively by the CEB. The frame is transient; the
// measured activation envelope bounds its contents before any retained write.
func (o *ActivationStateOrigin) initialPlan(token, genesis, frame []byte, available uint64) (*initialActivationPlan, error) {
	return o.initialPlanWithReads(token, genesis, frame, available, nil)
}

func (o *ActivationStateOrigin) initialPlanWithReads(token, genesis, frame []byte, available uint64, view *activationPreflightReads) (*initialActivationPlan, error) {
	codec := o.phase.codec
	if len(genesis) > activationMaxGenesisBytes {
		return nil, ErrActivationReplicationGasLimit
	}
	decoded, err := decodeCEB(codec, genesis)
	if err != nil || !bytes.Equal(decoded.token, token) || !o.retention.set {
		return nil, ErrActivationState
	}
	references := append([]LocalDependencyReference{decoded.manifest}, decoded.dependencies...)
	if len(references) > activationMaxMaterials || len(decoded.authorities)+len(references) > activationMaxReferences {
		return nil, ErrActivationReplicationGasLimit
	}
	count, err := registrationFrameFieldCount(frame, len(references), codec.maxBytes)
	if err != nil || count != len(references) {
		return nil, ErrActivationState
	}
	transport := *codec
	transport.maxBytes = len(frame)
	materials, err := transport.unframeBatch(true, frame, count)
	if err != nil {
		return nil, ErrActivationState
	}
	remaining := activationMaxMaterialBytes
	for _, material := range materials {
		if len(material) > remaining {
			return nil, ErrActivationReplicationGasLimit
		}
		remaining -= len(material)
	}
	effect, err := o.activationEffect(token, codec.hasher.Compute(string(genesis)))
	if err != nil {
		return nil, err
	}
	retained, err := o.retention.admitsWithReads(references, materials, view)
	if err != nil {
		return nil, errors.Join(ErrActivationState, err)
	}
	shards := o.phase.args.Shards
	funding, err := o.funding.admitsAcceptWriteWithReads(ActivationStateCarrierClass, effect, shards, available, view, retained...)
	if err != nil {
		return nil, err
	}
	return &initialActivationPlan{materials: materials, effect: effect, retained: retained, funding: funding}, nil
}

func (p *initialActivationPlan) writes() []scopedAdmissionWrite {
	return append(append([]scopedAdmissionWrite(nil), p.retained...), p.funding)
}

// fundInitial retains the materials and takes the initial fan-out from the
// activation's gas before the authoritative transition. Any later failure
// reverts this funding in the original operation's native journal.
func (o *ActivationStateOrigin) fundInitial(p *initialActivationPlan, available uint64) (*CarrierReservation, error) {
	if err := o.retention.retain(p.retained); err != nil {
		return nil, errors.Join(ErrActivationState, err)
	}
	// The original native owner independently re-reads the funding state
	// and checks exact equality with the preflight write before retaining it.
	reservation, err := o.funding.accept(ActivationStateCarrierClass, p.effect, o.phase.args.Shards, available, &p.funding)
	if err != nil {
		return nil, err
	}
	if reservation.LegGas == 0 {
		return nil, ErrActivationState
	}
	return reservation, nil
}

// emitInitial carries the just-written authoritative activation to the
// execution shards at the retained reservation's original price.
func (o *ActivationStateOrigin) emitInitial(output *vmcommon.VMOutput, token []byte, p *initialActivationPlan, reservation *CarrierReservation) error {
	leg, err := o.admit(output, token, p.materials)
	if err != nil {
		return err
	}
	if !bytes.Equal(leg.effect, p.effect) {
		return ErrActivationState
	}
	for shard := uint32(0); shard < o.phase.args.Shards; shard++ {
		if err = leg.emit(output, shard, reservation.LegGas, reservation.Price.Destination); err != nil {
			return err
		}
	}
	return nil
}

func (o *ActivationStateOrigin) activationEffect(token, cebHash []byte) ([]byte, error) {
	codec := o.phase.codec
	preimage, err := codec.frame([]byte(activationStateEffectTag), token, cebHash)
	if err != nil {
		return nil, err
	}
	return codec.hasher.Compute(string(preimage)), nil
}

func (o *ActivationStateOrigin) admit(output *vmcommon.VMOutput, token []byte, materials [][]byte) (*bootstrapStateLeg, error) {
	if output == nil {
		return nil, ErrActivationState
	}
	phase := o.phase
	codec := phase.codec
	intent, manager, err := codec.registeredToken(token)
	if err != nil {
		return nil, errors.Join(ErrActivationState, err)
	}
	t, err := bootstrapReadinessTransition(codec, phase.bodies, token, intent, manager, phase.args.Shards)
	if err != nil {
		return nil, errors.Join(ErrActivationState, err)
	}
	_, binding, err := (&convergenceRecords{codec: codec, maxShards: int(phase.args.Shards)}).encode(t)
	if err != nil {
		return nil, errors.Join(ErrActivationState, err)
	}
	account, err := codec.state.systemAccount()
	if err != nil {
		return nil, err
	}
	record, _, err := account.RetrieveValue(append([]byte(registrationActivationPrefix), token...))
	if err != nil {
		return nil, err
	}
	fields, err := codec.unframe(record, 4)
	if err != nil || !bytes.Equal(fields[0], token) || !bytes.Equal(fields[1], t.action) || string(fields[2]) != "Active" {
		// Not activated: nothing to replicate.
		return nil, ErrActivationState
	}
	tokenKey, err := codec.frame(token)
	if err != nil {
		return nil, ErrActivationState
	}
	pointer, _, err := account.RetrieveValue(append([]byte(currentLocalPointerPrefix), tokenKey...))
	if err != nil {
		return nil, err
	}
	current, err := codec.unframe(pointer, 2)
	if err != nil || len(current[0]) != 8 || binary.BigEndian.Uint64(current[0]) != registrationGenesisEpoch {
		// The genesis body is replicated; a later CEB has its own path.
		return nil, ErrActivationState
	}
	identity, err := codec.frame(token, current[0])
	if err != nil {
		return nil, ErrActivationState
	}
	body, _, err := account.RetrieveValue(append([]byte(currentLocalBodyPrefix), identity...))
	if err != nil {
		return nil, err
	}
	cebHash := codec.hasher.Compute(string(body))
	if len(body) == 0 || !bytes.Equal(cebHash, current[1]) {
		return nil, ErrActivationState
	}
	decoded, err := decodeCEB(codec, body)
	if err != nil || !bytes.Equal(decoded.token, token) {
		return nil, ErrActivationState
	}
	others := append([]LocalDependencyReference{decoded.manifest}, decoded.dependencies...)
	if len(materials) != len(others) {
		return nil, ErrActivationState
	}
	// Append the same lowercase hexadecimal fields to one growing buffer.
	// No field, separator, verification or native data byte changes.
	data := []byte(ActivationStateFunctionName)
	for _, argument := range [][]byte{token, binding, record, body} {
		data = hex.AppendEncode(append(data, '@'), argument)
	}
	for i, reference := range others {
		if len(materials[i]) == 0 || len(materials[i]) > codec.maxBytes ||
			!bytes.Equal(codec.hasher.Compute(string(materials[i])), reference.Hash) {
			return nil, ErrActivationState
		}
		data = hex.AppendEncode(append(data, '@'), materials[i])
	}
	effect, err := o.activationEffect(token, cebHash)
	if err != nil {
		return nil, ErrActivationState
	}
	return &bootstrapStateLeg{effect: effect, data: data, references: others,
		materials: cloneFields(materials)}, nil
}

// Replicate adds to output, for every execution shard, the call that carries
// the activation of token. The whole fan-out is funded from available gas
// units of the operation in execution before a call is added, and what is
// left of them is returned. An activation is replicated once; a shard that
// did not answer is served by Redrive.
func (o *ActivationStateOrigin) Replicate(output *vmcommon.VMOutput, token []byte, materials [][]byte, available uint64) (uint64, error) {
	leg, err := o.admit(output, token, materials)
	if err != nil {
		return 0, err
	}
	// What this node will retain of the supplied materials is decided before
	// the first write: a refusal for a material or for the budget is a
	// refusal of the operation with nothing written. A refusal of the
	// funding owner after it is, as for every driver operation, an error of
	// the call whose writes the native processor reverts.
	retained, err := o.retention.admits(leg.references, leg.materials)
	if err != nil {
		return 0, errors.Join(ErrActivationState, err)
	}
	// The funding owner's own decision, read-only, for the same batch: its
	// record after the retained materials, and the gas of the whole fan-out.
	// So every refusal of this operation for content, gas or budget is
	// decided here, before its first write (DEFECTS items 36, 37).
	funding, err := o.funding.admitsAcceptWrite(ActivationStateCarrierClass, leg.effect, o.phase.args.Shards, available, retained...)
	if err != nil {
		return 0, err
	}
	// The shared owner takes the exact prechecked initial funding. The installed
	// native entry invokes this primitive before writing authoritative activation.
	reservation, err := o.fundInitial(&initialActivationPlan{effect: leg.effect, retained: retained, funding: funding}, available)
	if err != nil {
		return 0, err
	}
	for shard := uint32(0); shard < o.phase.args.Shards; shard++ {
		if err = leg.emit(output, shard, reservation.LegGas, reservation.Price.Destination); err != nil {
			return 0, err
		}
	}
	return reservation.Remaining, nil
}

// Redrive adds the same call again for one execution shard whose outcome has
// not arrived, funded at the retained entries. The shard writes nothing
// twice.
func (o *ActivationStateOrigin) Redrive(output *vmcommon.VMOutput, token []byte, shard uint32, materials [][]byte, available uint64) (uint64, error) {
	leg, err := o.admit(output, token, materials)
	if err != nil {
		return 0, err
	}
	retained, err := o.retention.admits(leg.references, leg.materials)
	if err != nil {
		return 0, errors.Join(ErrActivationState, err)
	}
	// Written at once after the read-only decision, before the funding
	// owner writes: nothing can use the budget's room in between.
	if err = o.retention.retain(retained); err != nil {
		return 0, errors.Join(ErrActivationState, err)
	}
	reservation, err := o.funding.Redrive(ActivationStateCarrierClass, leg.effect, shard, available)
	if err != nil {
		return 0, err
	}
	if err = leg.emit(output, shard, reservation.LegGas, reservation.Price.Destination); err != nil {
		return 0, err
	}
	return reservation.Remaining, nil
}

// Outcome is the metachain's funded application of the native callback of an
// activation-state call: the leg of that shard gets its one outcome, paid at
// the retained completion entry from the gas the callback carries. It is no
// acknowledgement. The callback's arguments are the return code, the
// function's name and the token. The effect is found from the node's own
// state; the materials are not needed for it.
func (o *ActivationStateOrigin) Outcome(input *vmcommon.ContractCallInput) (shard uint32, token []byte, result CarrierOutcomeResult, err error) {
	shards := o.phase.args.Shards
	if input == nil || input.CallType != vmData.AsynchronousCallBack ||
		input.Function != RegistryAcknowledgmentFunctionName || !bytes.Equal(input.RecipientAddr, core.ESDTSCAddress) ||
		input.CallValue == nil || input.CallValue.Sign() != 0 ||
		len(input.CallerAddr) != len(core.SystemAccountAddress) || len(input.Arguments) != 3 ||
		!bytes.Equal(input.Arguments[0], []byte{byte(vmcommon.Ok)}) || string(input.Arguments[1]) != ActivationStateFunctionName ||
		!vmcommon.ValidateToken(input.Arguments[2]) {
		return 0, nil, CarrierOutcomeResult{}, ErrActivationState
	}
	shard = uint32(input.CallerAddr[len(input.CallerAddr)-1])
	if shard >= shards || !bytes.Equal(input.CallerAddr, registryDeltaSystemAddress(shard)) {
		return 0, nil, CarrierOutcomeResult{}, ErrActivationState
	}
	codec := o.phase.codec
	token = bytes.Clone(input.Arguments[2])
	account, err := codec.state.systemAccount()
	if err != nil {
		return 0, nil, CarrierOutcomeResult{}, err
	}
	// The effect names the genesis body: its hash is the body item's, under
	// the genesis epoch, whatever the token's current CEB has become since.
	identity, err := codec.frame(token, binary.BigEndian.AppendUint64(nil, registrationGenesisEpoch))
	if err != nil {
		return 0, nil, CarrierOutcomeResult{}, ErrActivationState
	}
	body, _, err := account.RetrieveValue(append([]byte(currentLocalBodyPrefix), identity...))
	if err != nil {
		return 0, nil, CarrierOutcomeResult{}, err
	}
	if len(body) == 0 {
		return 0, nil, CarrierOutcomeResult{}, ErrActivationState
	}
	preimage, err := codec.frame([]byte(activationStateEffectTag), token, codec.hasher.Compute(string(body)))
	if err != nil {
		return 0, nil, CarrierOutcomeResult{}, ErrActivationState
	}
	result, err = o.funding.Outcome(ActivationStateCarrierClass, codec.hasher.Compute(string(preimage)), shard, input.GasProvided)
	if err != nil {
		return 0, nil, CarrierOutcomeResult{}, err
	}
	return shard, token, result, nil
}
