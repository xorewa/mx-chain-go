package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math/big"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// BootstrapStateCarrierClass is the carrier class of the bootstrap-state
// replication. Its five schedule entries are this class name followed by
// Source, Destination, Success, Refund and Completion.
const BootstrapStateCarrierClass = "BootstrapState"

// bootstrapStateEffectTag separates the funding identity of a token's
// bootstrap-state replication from every other effect.
const bootstrapStateEffectTag = "DRWA/BOOTSTRAP_STATE_EFFECT/experimental1"

// BootstrapMembers answers whether every execution shard acknowledged the
// member of a token (the registration's effects owner).
type BootstrapMembers interface {
	MemberAcknowledged(tokenID []byte) (bool, error)
}

// BootstrapShardReadiness is the readiness of the shards' native state of a
// token: the predicate of E10 and the identifiers of the effects that carried
// it (BurnForAllReadiness).
type BootstrapShardReadiness interface {
	Verify(tokenID []byte) error
	Effects(tokenID []byte) ([][]byte, error)
	// AppliedLeg returns the key of one shard's applied-leg item of one of
	// the token's effects and refuses a value that is not that leg's.
	AppliedLeg(tokenID, effectID []byte, shard uint32, value []byte) ([]byte, error)
}

// ArgsBootstrapStateOrigin holds the owners the replication acts through,
// all over the metachain node's account store. No value has a default.
type ArgsBootstrapStateOrigin struct {
	Phase     *BootstrapReadinessOrigin
	Funding   *CarrierFunding
	Members   BootstrapMembers
	Readiness BootstrapShardReadiness
}

// BootstrapStateOrigin is the metachain owner of the replication of a
// registered token's bootstrap state to every execution shard (Part A L2353).
// It emits the call only for a token whose bootstrap readiness phase exists,
// whose member every shard acknowledged and whose shard state is ready, and
// funds the whole fan-out before anything is emitted. It writes no phase
// record and credits no acknowledgement.
type BootstrapStateOrigin struct {
	args ArgsBootstrapStateOrigin
	// retention stores the authority materials of a replicated token on
	// this node; without limits it stores none.
	retention dependencyRetention
}

// SetDependencyLimits gives the owner, once, the node's retained-record
// limits: from then on a replication stores the materials of the token's
// programme authority sets on this node, under the local dependency gate's
// keys, before it sends them to the shards.
//
// This is no invariant of the type: an owner without limits stores nothing
// on this node - the state of DEFECTS item 32. The product's construction of
// a metachain node sets them (the factory, when it installs the phase
// drivers; once only, which a factory-level test pins); an owner without
// them exists for owner-level tests only.
func (o *BootstrapStateOrigin) SetDependencyLimits(limits RegistrationResourceLimits) error {
	if o == nil || o.args.Phase == nil || o.args.Funding == nil ||
		!o.retention.setLimits(o.args.Phase.codec, o.args.Funding.args.Block, limits) {
		return ErrBootstrapState
	}
	return nil
}

// NewBootstrapStateOrigin creates the owner. It reads no state.
func NewBootstrapStateOrigin(args ArgsBootstrapStateOrigin) (*BootstrapStateOrigin, error) {
	if args.Phase == nil || args.Funding == nil || args.Members == nil || args.Readiness == nil ||
		args.Phase.args.Shards > maxCarrierLegs || args.Funding.codec.state.accounts != args.Phase.codec.state.accounts {
		return nil, ErrBootstrapState
	}
	return &BootstrapStateOrigin{args: args}, nil
}

// IsInterfaceNil returns true if there is no value under the interface.
func (o *BootstrapStateOrigin) IsInterfaceNil() bool { return o == nil }

// bootstrapStateLeg is everything one call carries, and the funding identity.
type bootstrapStateLeg struct {
	effect, data []byte
	// references and materials are the dependencies the call carries, for
	// this node's own retention.
	references []LocalDependencyReference
	materials  [][]byte
}

// admit builds the call of a token from this node's state and refuses unless
// the phase exists and the two preconditions hold. funded says whether the
// call serves an effect funded earlier (a redrive or an outcome): then the
// token may also be Active under its intent, since its bootstrap effect was
// funded before the activation (DEFECTS item 56, form A).
func (o *BootstrapStateOrigin) admit(output *vmcommon.VMOutput, token []byte, funded bool) (*bootstrapStateLeg, error) {
	if output == nil {
		return nil, ErrBootstrapState
	}
	phase := o.args.Phase
	codec := phase.codec
	acknowledged, err := o.args.Members.MemberAcknowledged(bytes.Clone(token))
	if err != nil {
		return nil, err
	}
	if !acknowledged {
		return nil, ErrBootstrapState
	}
	if err = o.args.Readiness.Verify(bytes.Clone(token)); err != nil {
		return nil, err
	}
	ids, err := o.args.Readiness.Effects(bytes.Clone(token))
	if err != nil {
		return nil, err
	}
	// The type effect, when there is one, then the burn-normalisation effect.
	var effects [2][]byte
	switch len(ids) {
	case 1:
		effects[1] = ids[0]
	case 2:
		effects[0], effects[1] = ids[0], ids[1]
	default:
		return nil, ErrBootstrapState
	}
	intent, manager, err := codec.registeredToken(token)
	if err != nil {
		return nil, err
	}
	// The bootstrap state is the state of a token before its activation: a
	// replication, which emits new legs, requires its Activation record to be
	// exactly BootstrapDeny under its intent's identifier - the exact check
	// the activation makes; a redrive or an outcome of the effect funded
	// before the activation also admits the token Active under the same
	// intent. Any other record, or none, is the inconsistent status state
	// that "denies the dependent operation" (Part B L387; DEFECTS item 56,
	// form A): an ordinary denial, nothing emitted or funded.
	_, _, intentID, err := codec.identity(intent.body)
	if err != nil {
		return nil, ErrBootstrapState
	}
	bootstrapDeny, err := codec.frame(token, intentID, []byte("BootstrapDeny"))
	if err != nil {
		return nil, ErrBootstrapState
	}
	system, err := codec.state.systemAccount()
	if err != nil {
		return nil, err
	}
	activation, _, err := system.RetrieveValue(append([]byte(registrationActivationPrefix), token...))
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(activation, bootstrapDeny) && !(funded && activeUnder(codec, activation, token, intentID)) {
		return nil, ErrBootstrapState
	}
	// Before funding the initial native replication, bind its expected
	// type/profile to the same actual registered token record used at
	// activation. The independent E10 Verify above is still mandatory.
	// A previously funded redrive/outcome retains its original checks:
	// materialization is not a new prerequisite to settle an old leg.
	if native, ok := o.args.Readiness.(*BurnForAllReadiness); !funded && ok && !check.IfNil(native.args.Families) {
		if native.args.Accounts != codec.state.accounts || !bytes.Equal(manager, ReservedManagerAddress()) {
			return nil, ErrBootstrapState
		}
		if err = native.verifyRegistrationMaterializationData(bytes.Clone(token), bytes.Clone(intent.body.requestedTokenFamily)); err != nil {
			return nil, err
		}
	}
	t, err := bootstrapReadinessTransition(codec, phase.bodies, token, intent, manager, phase.args.Shards)
	if err != nil {
		return nil, err
	}
	key, binding, err := (&convergenceRecords{codec: codec, maxShards: int(phase.args.Shards)}).encode(t)
	if err != nil {
		return nil, err
	}
	// The phase must exist: registration created it (or nothing acknowledges).
	account, err := codec.state.systemAccount()
	if err != nil {
		return nil, err
	}
	record, _, err := account.RetrieveValue(key)
	if err != nil {
		return nil, err
	}
	if len(record) == 0 {
		return nil, ErrBootstrapState
	}
	preimage, err := codec.frame([]byte(bootstrapStateEffectTag), binding)
	if err != nil {
		return nil, ErrBootstrapState
	}
	data := BootstrapStateFunctionName
	for _, argument := range [][]byte{token, binding, t.action, intent.body.requestedTokenFamily, intent.body.creationProfile, manager,
		effects[0], effects[1], intent.body.publicSchemaProfile, intent.body.networkProfile} {
		data += "@" + hexEncode(argument)
	}
	references, err := bootstrapAuthorityReferences(phase.bodies, intent.body)
	if err != nil {
		return nil, ErrBootstrapState
	}
	materials := make([][]byte, 0, len(references))
	for _, body := range intent.body.proposedProgramAuthoritySetBodies {
		material, e := codec.frame([]byte(authorityBodyHashTag), body)
		if e != nil {
			return nil, ErrBootstrapState
		}
		data += "@" + hexEncode(material)
		materials = append(materials, material)
	}
	return &bootstrapStateLeg{effect: codec.hasher.Compute(string(preimage)), data: []byte(data), references: references, materials: materials}, nil
}

// emit adds one native asynchronous call for shard to output, after every
// transfer already in it.
// The retained Destination entry is appended as the call's LAST argument,
// eight bytes big-endian, as the admin envelope's work limit (DEFECTS item
// 80; Part A L3222): the destination keeps exactly that much of the carried
// gas. A redrive emits the same leg, limit included.
func (l *bootstrapStateLeg) emit(output *vmcommon.VMOutput, shard uint32, gas, destination uint64) error {
	index := uint32(0)
	for _, account := range output.OutputAccounts {
		if account == nil {
			return ErrBootstrapState
		}
		for _, transfer := range account.OutputTransfers {
			if transfer.Index >= index {
				if transfer.Index == ^uint32(0) {
					return ErrBootstrapState
				}
				index = transfer.Index + 1
			}
		}
	}
	address := registryDeltaSystemAddress(shard)
	if output.OutputAccounts == nil {
		output.OutputAccounts = make(map[string]*vmcommon.OutputAccount, 1)
	}
	account, exists := output.OutputAccounts[string(address)]
	if !exists {
		account = &vmcommon.OutputAccount{Address: address, BalanceDelta: big.NewInt(0)}
		output.OutputAccounts[string(address)] = account
	}
	delivery := append(bytes.Clone(l.effect), uint8(shard))
	account.OutputTransfers = append(account.OutputTransfers, vmcommon.OutputTransfer{
		Index: index, Value: big.NewInt(0), GasLimit: gas,
		Data:      append(bytes.Clone(l.data), []byte("@"+hexEncode(binary.BigEndian.AppendUint64(nil, destination)))...),
		AsyncData: []byte("@" + hexEncode(delivery) + "@" + hexEncode(l.effect)),
		CallType:  vmData.AsynchronousCall, SenderAddress: bytes.Clone(core.ESDTSCAddress),
	})
	return nil
}

// Replicate adds to output, for every execution shard, the call that carries
// the bootstrap state of token. The whole fan-out is funded from available
// gas units of the operation in execution before a call is added, and what
// is left of them is returned. A token's state is replicated once; a shard
// that did not answer is served by Redrive.
func (o *BootstrapStateOrigin) Replicate(output *vmcommon.VMOutput, token []byte, available uint64) (uint64, error) {
	leg, err := o.admit(output, token, false)
	if err != nil {
		return 0, err
	}
	// What this node will retain of the call's materials is decided before
	// the first write: a refusal for a material or for the budget is a
	// refusal of the operation with nothing written. A refusal of the
	// funding owner after it is, as for every driver operation, an error of
	// the call whose writes the native processor reverts.
	retained, err := o.retention.admits(leg.references, leg.materials)
	if err != nil {
		return 0, errors.Join(ErrBootstrapState, err)
	}
	// The funding owner's own decision, read-only, for the same batch: its
	// record after the retained materials, and the gas of the whole fan-out.
	// So every refusal of this operation for content, gas or budget is
	// decided here, before its first write (DEFECTS items 36, 37).
	if err = o.args.Funding.admitsAccept(BootstrapStateCarrierClass, leg.effect, o.args.Phase.args.Shards, available, retained...); err != nil {
		return 0, err
	}
	// Written at once after the read-only decisions.
	if err = o.retention.retain(retained); err != nil {
		return 0, errors.Join(ErrBootstrapState, err)
	}
	shards := o.args.Phase.args.Shards
	reservation, err := o.args.Funding.Accept(BootstrapStateCarrierClass, leg.effect, shards, available)
	if err != nil {
		return 0, err
	}
	// A call without gas is applied and never answered.
	if reservation.LegGas == 0 {
		return 0, ErrBootstrapState
	}
	for shard := uint32(0); shard < shards; shard++ {
		if err = leg.emit(output, shard, reservation.LegGas, reservation.Price.Destination); err != nil {
			return 0, err
		}
	}
	return reservation.Remaining, nil
}

// Redrive adds the same call again for one execution shard whose outcome has
// not arrived, funded at the retained entries. The shard writes nothing
// twice. A shard the effect has no leg for is refused by the funding owner.
func (o *BootstrapStateOrigin) Redrive(output *vmcommon.VMOutput, token []byte, shard uint32, available uint64) (uint64, error) {
	leg, err := o.admit(output, token, true)
	if err != nil {
		return 0, err
	}
	// A redrive serves a funded effect: without its funding record it is
	// refused here, before the retention writes anything.
	record, err := o.args.Funding.Read(BootstrapStateCarrierClass, leg.effect)
	if err != nil {
		return 0, err
	}
	if record == nil {
		return 0, ErrBootstrapState
	}
	retained, err := o.retention.admits(leg.references, leg.materials)
	if err != nil {
		return 0, errors.Join(ErrBootstrapState, err)
	}
	// Written at once after the read-only decision, before the funding
	// owner writes: nothing can use the budget's room in between.
	if err = o.retention.retain(retained); err != nil {
		return 0, errors.Join(ErrBootstrapState, err)
	}
	reservation, err := o.args.Funding.Redrive(BootstrapStateCarrierClass, leg.effect, shard, available)
	if err != nil {
		return 0, err
	}
	if err = leg.emit(output, shard, reservation.LegGas, reservation.Price.Destination); err != nil {
		return 0, err
	}
	return reservation.Remaining, nil
}

// Outcome is the metachain's funded application of the native callback of a
// bootstrap-state call: the leg of that shard gets its one outcome, paid at
// the retained completion entry from the gas the callback carries. It is no
// acknowledgement and credits nothing: a shard is acknowledged only by its
// two items read as canonically final. The callback's arguments are the
// return code, the function's name and the token; the name in the second
// place tells it from every other callback of the contract.
func (o *BootstrapStateOrigin) Outcome(input *vmcommon.ContractCallInput) (shard uint32, token []byte, result CarrierOutcomeResult, err error) {
	shards := o.args.Phase.args.Shards
	if input == nil || input.CallType != vmData.AsynchronousCallBack ||
		input.Function != RegistryAcknowledgmentFunctionName || !bytes.Equal(input.RecipientAddr, core.ESDTSCAddress) ||
		input.CallValue == nil || input.CallValue.Sign() != 0 ||
		len(input.CallerAddr) != len(core.SystemAccountAddress) || len(input.Arguments) != 3 ||
		!bytes.Equal(input.Arguments[0], []byte{byte(vmcommon.Ok)}) || string(input.Arguments[1]) != BootstrapStateFunctionName ||
		!vmcommon.ValidateToken(input.Arguments[2]) {
		return 0, nil, CarrierOutcomeResult{}, ErrBootstrapState
	}
	shard = uint32(input.CallerAddr[len(input.CallerAddr)-1])
	if shard >= shards || !bytes.Equal(input.CallerAddr, registryDeltaSystemAddress(shard)) {
		return 0, nil, CarrierOutcomeResult{}, ErrBootstrapState
	}
	leg, err := o.admit(&vmcommon.VMOutput{}, input.Arguments[2], true)
	if err != nil {
		return 0, nil, CarrierOutcomeResult{}, errors.Join(ErrBootstrapState, err)
	}
	result, err = o.args.Funding.Outcome(BootstrapStateCarrierClass, leg.effect, shard, input.GasProvided)
	if err != nil {
		return 0, nil, CarrierOutcomeResult{}, err
	}
	return shard, bytes.Clone(input.Arguments[2]), result, nil
}

// verifyPhaseAcknowledgement is the bootstrap family's condition for
// crediting a shard (PhaseAcknowledgementCheck). The presenter carries, in
// this order: the evidence of the shard's second item, then what only the
// shard knows — its token-type state hash, its burn-for-all state (one
// byte), the applied-leg items its token-admin state hash is the hash of
// (the type effect's key and value, or one empty field for a family without
// a type leg, then the burn-normalisation effect's), and its registry
// membership hash.
//
// It refuses unless: every shard acknowledged the member and the shards'
// native state is ready, as for the replication; the second item is final in
// the very executed header the acknowledgement names; its value is the
// commitment of exactly the carried values with this binding, this shard and
// the binding's dependency hash; and every value the metachain knows itself
// is the expected one: burn-for-all false; the applied-leg items exactly
// those of the effects the metachain's own readiness record names for this
// token, under the keys the metachain derives, each the envelope of that
// effect's leg for this shard and this token (Part A L2358; AR-26); the
// membership hash that of the
// shard registry's member item of this token; and the token-type state hash
// that of the native item of the token's family with no flag set, or of no
// item (a shard on which the native type function is not active).
//
// It returns the second item's value as the acknowledgement's attachment:
// the shard's entry in the phase record, and so the phase's completed
// commitment, then binds the shard's commitment to its local state.
func (o *BootstrapStateOrigin) verifyPhaseAcknowledgement(token, binding []byte, shard uint32, origin []byte, items PhaseFinalItems, extra [][]byte) ([]byte, error) {
	codec := o.args.Phase.codec
	size := codec.hasher.Size()
	if items == nil || len(extra) != 5 || len(extra[0]) == 0 || len(extra[1]) != size || len(extra[2]) != 1 ||
		len(extra[3]) == 0 || len(extra[3]) > codec.maxBytes || len(extra[4]) != size {
		return nil, ErrBootstrapState
	}
	acknowledged, err := o.args.Members.MemberAcknowledged(bytes.Clone(token))
	if err != nil {
		return nil, err
	}
	if !acknowledged {
		return nil, ErrBootstrapState
	}
	if err = o.args.Readiness.Verify(bytes.Clone(token)); err != nil {
		return nil, err
	}
	b, err := decodeConvergenceBinding(codec, binding)
	if err != nil {
		return nil, err
	}
	header, value, err := items(bootstrapStateAckKey(codec, binding), extra[0])
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(header, origin) || len(value) == 0 {
		return nil, ErrBootstrapState
	}
	// The token-admin state is carried as what the shard hashed: the
	// applied-leg items of the token's type effect (one empty field when the
	// family has none) and of its burn-normalisation effect.
	local := bootstrapLocalState{typeState: extra[1], burnForAll: extra[2][0] != 0, adminState: codec.hasher.Compute(string(extra[3])),
		membership: extra[4]}
	commitment, err := bootstrapStateCommitment(codec, binding, shard, local, b.Dependencies)
	if err != nil || !bytes.Equal(commitment, value) {
		return nil, ErrBootstrapState
	}
	// What the metachain knows itself.
	if extra[2][0] != 0 {
		return nil, ErrBurnForAllNotReady
	}
	// The token-admin state is that of this registration: exactly the
	// applied-leg items of the effects the metachain's readiness record
	// names, under the keys the metachain derives, each the envelope of that
	// effect's leg for this shard and this token. The burn-normalisation
	// leg's item is positively present (AR-26).
	ids, err := o.args.Readiness.Effects(bytes.Clone(token))
	if err != nil {
		return nil, err
	}
	if len(ids) != 1 && len(ids) != 2 {
		return nil, ErrBootstrapState
	}
	applied, err := codec.unframe(extra[3], len(ids)+2)
	if err != nil {
		return nil, ErrBootstrapState
	}
	if len(ids) == 1 {
		if len(applied[0]) != 0 {
			return nil, ErrBootstrapState
		}
		applied = applied[1:]
	}
	for i, id := range ids {
		key, legErr := o.args.Readiness.AppliedLeg(bytes.Clone(token), id, shard, applied[2*i+1])
		if legErr != nil {
			return nil, errors.Join(ErrBootstrapState, legErr)
		}
		if !bytes.Equal(key, applied[2*i]) {
			return nil, ErrBootstrapState
		}
	}
	intent, _, err := codec.registeredToken(token)
	if err != nil {
		return nil, err
	}
	expected, supported := burnReadinessTypeByte[string(intent.body.requestedTokenFamily)]
	if !supported {
		return nil, ErrBootstrapState
	}
	hash := func(fields ...[]byte) ([]byte, error) {
		raw, e := codec.frame(fields...)
		if e != nil {
			return nil, ErrBootstrapState
		}
		return codec.hasher.Compute(string(raw)), nil
	}
	membership, err := hash(shardMemberKey(token), []byte{1})
	if err != nil || !bytes.Equal(membership, local.membership) {
		return nil, ErrBootstrapState
	}
	typeKey := append([]byte(adminTokenKeyPrefix), token...)
	withItem, err := hash(typeKey, []byte{0, expected})
	if err != nil {
		return nil, err
	}
	withoutItem, err := hash(typeKey, nil)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(local.typeState, withItem) && !bytes.Equal(local.typeState, withoutItem) {
		return nil, ErrTokenTypeNotMaterialized
	}
	return bytes.Clone(value), nil
}

// activeUnder tells whether an Activation record is the token's Active record
// under intentID: {token, intent identifier, "Active", commitment}.
func activeUnder(codec *registrationRecords, record, token, intentID []byte) bool {
	fields, err := codec.unframe(record, 4)
	return err == nil && bytes.Equal(fields[0], token) && bytes.Equal(fields[1], intentID) &&
		string(fields[2]) == "Active" && len(fields[3]) == codec.hasher.Size()
}

// requireTerminalBootstrapFunding reads the immutable bootstrap readiness
// binding retained by its convergence owner. BootstrapStateOrigin cannot
// fund a replication before that phase exists, and the phase is retained.
// Use its exact stored binding, not reconstructed authority/profile defaults.
func requireTerminalBootstrapFunding(r *registrationRecords, account state.UserAccountHandler, token []byte, intent *bootstrapIntentRecord, id []byte, shards uint32) error {
	lineage, err := r.frame(intent.body.networkDomain, token, id, intent.digest, []byte("CONSUMED"))
	if err != nil {
		return err
	}
	identity, err := r.frame([]byte(ConvergenceFamilyBootstrap), id, []byte(bootstrapReadinessPhase), lineage)
	if err != nil {
		return err
	}
	key := append([]byte(convergencePrefix), identity...)
	raw, _, err := account.RetrieveValue(key)
	if err != nil || len(raw) == 0 {
		return err
	}
	fields, err := r.unframe(raw, 5)
	if err != nil {
		return err
	}
	binding, err := decodeConvergenceBinding(r, fields[0])
	if err != nil || string(binding.Family) != ConvergenceFamilyBootstrap || string(binding.Phase) != bootstrapReadinessPhase ||
		!bytes.Equal(binding.Action, id) || !bytes.Equal(binding.Digest, intent.digest) ||
		!bytes.Equal(binding.Token, token) || !bytes.Equal(binding.Lineage, lineage) ||
		binding.Version != 1 || !completeShardSet(binding.Shards, shards) {
		return errInvalidRegistrationRecord
	}
	// Reject an inconsistent retained phase rather than infer that its funding
	// is absent. The original convergence reader checks the canonical record.
	phase := &convergenceRecords{codec: r}
	if _, err = phase.load(key, fields[0], len(binding.Shards)); err != nil {
		return err
	}
	preimage, err := r.frame([]byte(bootstrapStateEffectTag), fields[0])
	if err != nil {
		return err
	}
	// Read needs only the same native codec; it never prices or writes effects.
	funding := &CarrierFunding{codec: r}
	record, err := funding.Read(BootstrapStateCarrierClass, r.hasher.Compute(string(preimage)))
	if err != nil {
		return err
	}
	if record != nil && record.Phase != CarrierTerminal {
		return errInvalidRegistrationRecord
	}
	return nil
}
