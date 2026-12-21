package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// BootstrapStateFunctionName is the protected call by which the metachain
// replicates the token-scoped bootstrap state of a registered token to an
// execution shard (Part A L2353: "The token-scoped bootstrap state is
// replicated to every configured execution shard"). EXPERIMENTAL name and
// argument form: Part B allocates neither.
const BootstrapStateFunctionName = "DRWABootstrapState"

// bootstrapStateAckPrefix holds, per phase instance, the shard's own
// commitment to its local bootstrap state: the part of the DRWAStateAck of
// Part A L2353-2367 that only the shard knows. EXPERIMENTAL.
const bootstrapStateAckPrefix = core.ProtectedKeyPrefix + "DRWA@bootstrapStateAck@"

// bootstrapStateAckTag is the domain tag of that commitment.
const bootstrapStateAckTag = "DRWA/BOOTSTRAP_STATE_ACK/experimental1"

// ErrBootstrapState refuses a bootstrap-state call that is not the exact
// state of a token this shard is ready to acknowledge.
var ErrBootstrapState = errors.New("invalid DRWA bootstrap state")

// bootstrapLocalState is what an execution shard holds of a registered token
// before activation, each as a hash of the shard's own items:
//   - typeState: the native global item of the token (flags and type byte);
//   - burnForAll: the burn-for-all flag of that item;
//   - adminState: the applied-leg items (key and value) of this shard's legs
//     of the token's type effect and burn-normalisation effect, in that
//     order, an absent effect as one empty field (the registration- and
//     profile-bound token-admin state);
//   - membership: the shard registry's member item of the token.
type bootstrapLocalState struct {
	typeState, adminState, membership []byte
	burnForAll                        bool
}

// bootstrapStateCommitment is the value of the shard's second acknowledgement
// item: the hash of {tag, binding, shard, local token-type state hash, local
// burn-for-all state (one byte), local token-admin state hash, local registry
// membership hash, dependency hash}. With the binding (token, the Activation
// record BootstrapDeny, the expected type and profile through its target) it
// commits the nine items of Part A L2353-2367. LANE H'S CONSTRUCTION of that
// clause; EXPERIMENTAL form.
func bootstrapStateCommitment(codec *registrationRecords, binding []byte, shard uint32, local bootstrapLocalState, dependencies []byte) ([]byte, error) {
	size := 0
	if codec != nil {
		size = codec.hasher.Size()
	}
	if codec == nil || len(binding) == 0 || len(local.typeState) != size || len(local.adminState) != size ||
		len(local.membership) != size || len(dependencies) != size {
		return nil, ErrBootstrapState
	}
	burn := byte(0)
	if local.burnForAll {
		burn = 1
	}
	raw, err := codec.frame([]byte(bootstrapStateAckTag), binding, binary.BigEndian.AppendUint32(nil, shard), local.typeState,
		[]byte{burn}, local.adminState, local.membership, dependencies)
	if err != nil {
		return nil, ErrBootstrapState
	}
	return codec.hasher.Compute(string(raw)), nil
}

func bootstrapStateAckKey(codec *registrationRecords, binding []byte) []byte {
	return append([]byte(bootstrapStateAckPrefix), codec.hasher.Compute(string(binding))...)
}

// BootstrapAppliedLegs gives, from this shard's own state, the applied-leg
// item of this shard's leg of one admin effect: its key and its value. A leg
// this shard has not applied is an error. The production reader is the
// shard's admin-effect destination (AdminEffectFunction.AppliedLeg).
type BootstrapAppliedLegs interface {
	AppliedLeg(effectID []byte) (key, value []byte, err error)
	IsInterfaceNil() bool
}

// ArgsBootstrapState holds the native dependencies of an execution shard's
// bootstrap-state owner. No value has a default.
type ArgsBootstrapState struct {
	Accounts    state.AccountsAdapter
	Marshaller  marshal.Marshalizer
	Hasher      hashing.Hasher
	Shard       uint32
	Shards      uint32
	RecordBytes int
	// Bounds of the authority bodies the call carries.
	FieldBytes, RoleBytes, MaxMembers int
	// Dependencies is this shard's local dependency gate: the authority
	// material is stored through its writer.
	Dependencies *LocalDependencyGate
	Applied      BootstrapAppliedLegs
	// TypeRequired says whether, at the block in execution, the native
	// token-type item must exist for a registered token (the native
	// ESDTSetTokenType function is active).
	TypeRequired func() bool
}

// BootstrapState is the execution-shard owner of the replicated bootstrap
// state of a registered token. It stores the programme authority material
// the phase's dependency hash names, checks the shard's own state of the
// token, and only then writes the shard's two acknowledgement items in the
// same journal. It reads no other shard and nothing of the metachain.
type BootstrapState struct {
	args   ArgsBootstrapState
	codec  *registrationRecords
	bodies *authorityBodyCodec
	ack    *ConvergenceAckWriter
}

// NewBootstrapState creates the owner. It reads no state.
func NewBootstrapState(args ArgsBootstrapState) (*BootstrapState, error) {
	if check.IfNil(args.Accounts) || args.Shards == 0 || args.Shards > maxCarrierLegs || args.Shard >= args.Shards ||
		args.Dependencies == nil || args.Dependencies.codec.state.accounts != args.Accounts || check.IfNil(args.Applied) ||
		args.TypeRequired == nil || args.FieldBytes <= 0 || args.RoleBytes <= 0 || args.MaxMembers <= 0 {
		return nil, ErrBootstrapState
	}
	codec, err := newRegistrationRecords(args.Accounts, args.Marshaller, args.Hasher, args.RecordBytes)
	if err != nil {
		return nil, errors.Join(ErrBootstrapState, err)
	}
	bodies, err := newAuthorityBodyCodec(codec, authorityBodyBounds{args.RecordBytes, args.FieldBytes, args.RoleBytes, args.MaxMembers})
	if err != nil {
		return nil, errors.Join(ErrBootstrapState, err)
	}
	return &BootstrapState{args: args, codec: codec, bodies: bodies, ack: &ConvergenceAckWriter{records: codec, shard: args.Shard}}, nil
}

// IsInterfaceNil returns true if there is no value under the interface.
func (s *BootstrapState) IsInterfaceNil() bool { return s == nil }

// bootstrapStateCall is the decoded call: the token, the phase binding, the
// preimage of the binding's target (intent, family, creation profile,
// manager), the identifiers of the token's type effect and
// burn-normalisation effect, in the order of the metachain's readiness record
// (BurnForAllReadiness.Effects; the first is absent for a family that needs
// no type leg), and the authority material.
type bootstrapStateCall struct {
	token, binding, intentID, family, profile, manager []byte
	// The intent's public schema profile and network profile; with the
	// creation profile they enter the dependency commitment (decision 76).
	publicSchemaProfile, networkProfile []byte
	effects                             [2][]byte
	materials                           [][]byte
}

// local reads the shard's own state of the token and refuses unless the
// token is a member here, its native type item is the family's (or absent
// while the native type function is not active), the burn-for-all flag is
// clear, and every admin effect the call names was applied on this shard.
func (s *BootstrapState) local(call bootstrapStateCall) (bootstrapLocalState, error) {
	var none bootstrapLocalState
	loaded, err := s.args.Accounts.LoadAccount(bytes.Clone(core.SystemAccountAddress))
	if err != nil {
		return none, err
	}
	account, ok := loaded.(vmcommon.UserAccountHandler)
	if !ok || check.IfNil(account) {
		return none, ErrBootstrapState
	}
	hash := func(fields ...[]byte) ([]byte, error) {
		raw, e := s.codec.frame(fields...)
		if e != nil {
			return nil, ErrBootstrapState
		}
		return s.codec.hasher.Compute(string(raw)), nil
	}
	member, err := shardRegistryMarker(account, call.token)
	if err != nil {
		return none, err
	}
	if !member {
		return none, ErrBootstrapState
	}
	expected, supported := burnReadinessTypeByte[string(call.family)]
	if !supported {
		return none, ErrBootstrapState
	}
	typeKey := append([]byte(adminTokenKeyPrefix), call.token...)
	item, err := shardRegistryValue(account, typeKey)
	if err != nil {
		return none, err
	}
	required := s.args.TypeRequired()
	switch {
	case len(item) == 0 && !required:
	case len(item) == 2 && item[1] == expected:
	case len(item) == 2 && item[1] == 0 && !required:
	default:
		return none, ErrTokenTypeNotMaterialized
	}
	burn := len(item) == 2 && item[0]&4 != 0
	if burn {
		return none, ErrBurnForAllNotReady
	}
	// The burn-normalisation effect is named by every call: a clear flag
	// alone, or a missing item, is not the normalised state (AR-26).
	if len(call.effects[1]) == 0 {
		return none, ErrBootstrapState
	}
	var applied [][]byte
	for _, effect := range call.effects {
		if len(effect) == 0 {
			applied = append(applied, nil)
			continue
		}
		key, value, e := s.args.Applied.AppliedLeg(bytes.Clone(effect))
		if e != nil {
			return none, e
		}
		if len(key) == 0 || len(value) == 0 {
			return none, ErrBootstrapState
		}
		applied = append(applied, key, value)
	}
	out := bootstrapLocalState{burnForAll: burn}
	if out.typeState, err = hash(typeKey, item); err != nil {
		return none, err
	}
	if out.adminState, err = hash(applied...); err != nil {
		return none, err
	}
	if out.membership, err = hash(shardMemberKey(call.token), []byte{1}); err != nil {
		return none, err
	}
	return out, nil
}

// Apply stores the authority material and acknowledges the bootstrap state.
// It returns whether anything was written: an exact repeat writes nothing.
func (s *BootstrapState) Apply(call bootstrapStateCall) (applied bool, err error) {
	c := s.codec
	b, err := decodeConvergenceBinding(c, call.binding)
	if err != nil {
		return false, err
	}
	if string(b.Family) != ConvergenceFamilyBootstrap || string(b.Phase) != bootstrapReadinessPhase || b.Version != 1 ||
		!bytes.Equal(b.Token, call.token) || !bytes.Equal(b.Action, call.intentID) || !completeShardSet(b.Shards, s.args.Shards) {
		return false, ErrBootstrapState
	}
	// The target is the expected bootstrap state: the call carries its
	// preimage, so that this shard checks its own state against it.
	activation, err := c.frame(call.token, call.intentID, []byte("BootstrapDeny"))
	if err != nil {
		return false, ErrBootstrapState
	}
	target, err := c.frame(activation, call.family, call.profile, call.manager, []byte{1})
	if err != nil || !bytes.Equal(c.hasher.Compute(string(target)), b.Target) {
		return false, ErrBootstrapState
	}
	// The authority material: exactly the sets the dependency hash names.
	if len(call.materials) == 0 {
		return false, ErrBootstrapState
	}
	references := make([]LocalDependencyReference, len(call.materials))
	for i, material := range call.materials {
		f, e := c.unframe(material, 2)
		if e != nil || string(f[0]) != authorityBodyHashTag {
			return false, ErrBootstrapState
		}
		body, e := s.bodies.decode(f[1])
		if e != nil || !bytes.Equal(c.hasher.Compute(string(material)), body.hash) {
			return false, ErrBootstrapState
		}
		references[i] = LocalDependencyReference{Kind: append([]byte(cebAuthorityKind), body.role...), ID: body.id, Version: body.version, Hash: body.hash}
	}
	authorities, err := LocalDependencyCommitment(c.hasher, references)
	if err != nil {
		return false, ErrBootstrapState
	}
	// The authority/profile dependency commitment of the binding is that of
	// exactly these sets and the three profile values the call carries. The
	// profile values are committed to, not verified against any content.
	commitment, err := bootstrapDependencyCommitment(c, authorities, call.profile, call.publicSchemaProfile, call.networkProfile)
	if err != nil || !bytes.Equal(commitment, b.Dependencies) {
		return false, ErrBootstrapState
	}
	local, err := s.local(call)
	if err != nil {
		return false, err
	}
	value, err := bootstrapStateCommitment(c, call.binding, s.args.Shard, local, b.Dependencies)
	if err != nil {
		return false, err
	}
	account, err := c.state.systemAccount()
	if err != nil {
		return false, err
	}
	key := bootstrapStateAckKey(c, call.binding)
	old, _, err := account.RetrieveValue(key)
	if err != nil {
		return false, err
	}
	if len(old) != 0 {
		// Acknowledged before: the shard's state then is what it committed to.
		// The same call again changes nothing; a state that has changed since
		// is refused, never acknowledged a second time with another value.
		if !bytes.Equal(old, value) {
			return false, ErrBootstrapState
		}
		return false, s.ack.Acknowledge(call.binding)
	}
	for i, reference := range references {
		if err = s.args.Dependencies.installDependency(reference, call.materials[i]); err != nil {
			return false, err
		}
	}
	// installDependency saved the account; load the saved one for this write.
	account, err = c.state.systemAccount()
	if err != nil {
		return false, err
	}
	if err = account.SaveKeyValue(key, value); err != nil {
		return false, err
	}
	if err = c.state.accounts.SaveAccount(account); err != nil {
		return false, err
	}
	if err = s.ack.Acknowledge(call.binding); err != nil {
		return false, err
	}
	return true, nil
}

// Function returns the protected built-in call of this shard's owner. It
// belongs in the shard's processing built-in container only.
func (s *BootstrapState) Function() vmcommon.BuiltinFunction {
	return &bootstrapStateFunction{owner: s}
}

type bootstrapStateFunction struct{ owner *BootstrapState }

// SetNewGasConfig does nothing: the call uses no schedule entry.
func (f *bootstrapStateFunction) SetNewGasConfig(*vmcommon.GasCost) {}

// IsActive returns false: the carrier name is off the user-callable built-in
// surface; the shard's native-carrier classifier classifies its native
// delivery (owner entry 331, option C).
func (f *bootstrapStateFunction) IsActive() bool { return false }

// IsDRWANativeCarrier marks the shard carrier (NativeCarrier): its name is off the
// user-callable built-in surface and only its native delivery reaches it.
func (f *bootstrapStateFunction) IsDRWANativeCarrier() bool { return true }

// IsInterfaceNil returns true if there is no value under the interface
func (f *bootstrapStateFunction) IsInterfaceNil() bool { return f == nil }

// ProcessBuiltinFunction applies one replicated bootstrap state. Only the
// metachain ESDT system contract can be its caller, only by an asynchronous
// call, and only this shard's system account address its destination. Its
// arguments are the token, the phase binding, the intent identifier, the
// family, the creation profile, the manager, the type effect (may be empty)
// and the unset-burn effect, the public schema profile and the network
// profile, then one argument per authority material, then the leg's
// retained Destination entry (carrierDestinationLimit). Its outcome is what
// the native processor returns to the metachain as the callback of that
// call, with the gas the call was given less what it keeps. A refused call has an error outcome; the native processor reverts
// everything it wrote.
func (f *bootstrapStateFunction) ProcessBuiltinFunction(_, _ vmcommon.UserAccountHandler,
	input *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
	s := f.owner
	if input == nil || input.CallValue == nil || input.CallValue.Sign() != 0 ||
		input.CallType != vmData.AsynchronousCall || len(input.Arguments) < 12 ||
		!bytes.Equal(input.CallerAddr, core.ESDTSCAddress) ||
		!bytes.Equal(input.RecipientAddr, registryDeltaSystemAddress(s.args.Shard)) {
		return nil, ErrBootstrapState
	}
	a, remaining, ok := carrierDestinationLimit(input)
	if !ok || len(a) < 11 {
		return nil, ErrBootstrapState
	}
	if err := s.args.Dependencies.requireRegistryHistory(); err != nil {
		return nil, err
	}
	call := bootstrapStateCall{token: a[0], binding: a[1], intentID: a[2], family: a[3], profile: a[4], manager: a[5],
		effects: [2][]byte{a[6], a[7]}, publicSchemaProfile: a[8], networkProfile: a[9], materials: a[10:]}
	if _, err := s.Apply(call); err != nil {
		return nil, vm.NewDRWAPublicError(ErrBootstrapState.Error(), errors.Join(ErrBootstrapState, err))
	}
	return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: remaining,
		ReturnData: [][]byte{[]byte(BootstrapStateFunctionName), bytes.Clone(a[0])}}, nil
}

// carrierDestinationLimit takes the retained Destination entry from the
// call's LAST argument (eight bytes big-endian, as the admin envelope's work
// limit; DEFECTS item 80, Part A L3222) and returns the other arguments, in
// their order, and the gas the call leaves: the call keeps min(limit, the
// carried gas). A replication leg is never refused for its budget - the
// budget is the origin's (Part A L5456-5462: "A destination may not silently
// drop an ack because of insufficient DRWA work budget") - and every leg the
// origin funds carries at least its limit (carrierReserve), so it pays its
// whole destination work; a leg the protocol does not fund fully pays what it
// brings and is still applied and acknowledged (DEFECTS item 80 as refined by
// Claude A). Only a call whose last argument is not an eight-byte entry is
// refused, as a call of another form.
func carrierDestinationLimit(input *vmcommon.ContractCallInput) ([][]byte, uint64, bool) {
	n := len(input.Arguments)
	if n == 0 || len(input.Arguments[n-1]) != 8 {
		return nil, 0, false
	}
	limit := binary.BigEndian.Uint64(input.Arguments[n-1])
	if limit > input.GasProvided {
		limit = input.GasProvided
	}
	return input.Arguments[:n-1], input.GasProvided - limit, true
}
