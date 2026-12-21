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

// ActivationStateFunctionName is the protected call that carries what an
// activation created on the metachain to an execution shard (Part A 4.1
// Step 4: "ActivationRecord = Active, CEB epoch 1, current_ceb = 1,
// LRC = SETUP"). EXPERIMENTAL name and argument form.
const ActivationStateFunctionName = "DRWAActivationState"

// ErrActivationState refuses a replicated activation that is not exact.
var ErrActivationState = errors.New("DRWA activation state refused")

// ArgsActivationState holds the node's own values. None has a default.
type ArgsActivationState struct {
	Accounts    state.AccountsAdapter
	Marshaller  marshal.Marshalizer
	Hasher      hashing.Hasher
	Shard       uint32
	Shards      uint32
	RecordBytes int
	// Dependencies is this shard's local dependency gate, with its decoder:
	// the body, the pointer and the materials are stored through it.
	Dependencies *LocalDependencyGate
}

// ActivationState is the execution-shard owner of the replicated activation
// of a token. In one journal it stores the genesis CEB body, the materials of
// the body's manifest/profile and other dependencies, the current pointer,
// the first lifecycle record and the replica of the metachain's Activation
// record, and only for a token that is a member here, whose bootstrap state
// this shard acknowledged under the same intent, and whose programme
// authority material this shard already holds. It reads no other shard and
// nothing of the metachain. It writes no acknowledgement: a shard's
// readiness after activation is the setup phase's (SETUP_READY_ACK).
type ActivationState struct {
	args  ArgsActivationState
	codec *registrationRecords
}

// NewActivationState creates the owner. It reads no state.
func NewActivationState(args ArgsActivationState) (*ActivationState, error) {
	if check.IfNil(args.Accounts) || args.Shards == 0 || args.Shards > maxCarrierLegs || args.Shard >= args.Shards ||
		args.Dependencies == nil || args.Dependencies.codec.state.accounts != args.Accounts {
		return nil, ErrActivationState
	}
	codec, err := newRegistrationRecords(args.Accounts, args.Marshaller, args.Hasher, args.RecordBytes)
	if err != nil {
		return nil, errors.Join(ErrActivationState, err)
	}
	return &ActivationState{args: args, codec: codec}, nil
}

// IsInterfaceNil returns true if there is no value under the interface.
func (s *ActivationState) IsInterfaceNil() bool { return s == nil }

// activationStateCall is the decoded call: the token, the binding of the
// bootstrap readiness phase activation completed, the metachain's Activation
// record, the genesis CEB body, and one material for the body's
// manifest/profile and for each of its other dependencies, in the body's
// order.
type activationStateCall struct {
	token, binding, record, body []byte
	materials                    [][]byte
}

func (s *ActivationState) read(key []byte) ([]byte, error) {
	account, err := s.codec.state.systemAccount()
	if err != nil {
		return nil, err
	}
	value, _, err := account.RetrieveValue(key)
	if err != nil {
		return nil, err
	}
	return value, nil
}

func (s *ActivationState) write(key, value []byte) error {
	account, err := s.codec.state.systemAccount()
	if err != nil {
		return err
	}
	if err = account.SaveKeyValue(key, value); err != nil {
		return err
	}
	return s.codec.state.accounts.SaveAccount(account)
}

// Apply stores the replicated activation. It returns whether anything was
// written: the same call again, at any later time, writes nothing.
func (s *ActivationState) Apply(call activationStateCall) (bool, error) {
	c := s.codec
	size := c.hasher.Size()
	b, err := decodeConvergenceBinding(c, call.binding)
	if err != nil {
		return false, ErrActivationState
	}
	if string(b.Family) != ConvergenceFamilyBootstrap || string(b.Phase) != bootstrapReadinessPhase || b.Version != 1 ||
		!bytes.Equal(b.Token, call.token) || !completeShardSet(b.Shards, s.args.Shards) {
		return false, ErrActivationState
	}
	// The metachain's record: Active, of this token, under the intent of the
	// phase, with the phase's completed commitment.
	record, err := c.unframe(call.record, 4)
	if err != nil || !bytes.Equal(record[0], call.token) || !bytes.Equal(record[1], b.Action) || string(record[2]) != "Active" ||
		len(record[3]) != size {
		return false, ErrActivationState
	}
	body, err := decodeCEB(c, call.body)
	if err != nil {
		return false, errors.Join(ErrActivationState, err)
	}
	if !bytes.Equal(body.token, call.token) || body.epoch != registrationGenesisEpoch {
		return false, ErrActivationState
	}
	loaded, err := s.args.Accounts.LoadAccount(bytes.Clone(core.SystemAccountAddress))
	if err != nil {
		return false, err
	}
	account, ok := loaded.(vmcommon.UserAccountHandler)
	if !ok || check.IfNil(account) {
		return false, ErrActivationState
	}
	member, err := shardRegistryMarker(account, call.token)
	if err != nil {
		return false, err
	}
	if !member {
		return false, ErrActivationState
	}
	// This shard acknowledged the bootstrap state of the token under this
	// binding: both items of that acknowledgement are in its state.
	bindingHash := c.hasher.Compute(string(call.binding))
	for _, key := range [][]byte{bootstrapStateAckKey(c, call.binding), append([]byte(convergenceAckPrefix), bindingHash...)} {
		item, readErr := s.read(key)
		if readErr != nil {
			return false, readErr
		}
		if len(item) == 0 {
			return false, ErrActivationState
		}
	}
	replicaKey := append([]byte(registrationActivationPrefix), call.token...)
	old, err := s.read(replicaKey)
	if err != nil {
		return false, err
	}
	epoch := binary.BigEndian.AppendUint64(nil, registrationGenesisEpoch)
	identity, err := c.frame(call.token, epoch)
	if err != nil {
		return false, ErrActivationState
	}
	if len(old) != 0 {
		// Applied before. The lifecycle of the token may have moved on since;
		// nothing is written again. Other bytes are refused.
		stored, readErr := s.read(append([]byte(currentLocalBodyPrefix), identity...))
		if readErr != nil {
			return false, readErr
		}
		if !bytes.Equal(old, call.record) || !bytes.Equal(stored, call.body) {
			return false, ErrActivationState
		}
		// Only the EXACT applied call is a retry of it (Part A L5461:
		// "retries reuse the same object/version/hash and are idempotent";
		// DEFECTS item 65): the same materials, in the same number, as the
		// shard stored for the body's manifest and dependencies. Any other
		// call is refused, nothing written.
		others := append([]LocalDependencyReference{body.manifest}, body.dependencies...)
		if len(call.materials) != len(others) {
			return false, ErrActivationState
		}
		for i, reference := range others {
			key, frameErr := c.frame(reference.Kind, reference.ID, reference.Version)
			if frameErr != nil {
				return false, ErrActivationState
			}
			material, materialErr := s.read(append([]byte(currentLocalDependencyPrefix), key...))
			if materialErr != nil {
				return false, materialErr
			}
			if len(material) == 0 || !bytes.Equal(material, call.materials[i]) {
				return false, ErrActivationState
			}
		}
		return false, nil
	}
	// The programme authority sets the body pins are already this shard's,
	// from the bootstrap state: the body may reference no other.
	for _, authority := range body.authorities {
		reference := authority.reference()
		key, frameErr := c.frame(reference.Kind, reference.ID, reference.Version)
		if frameErr != nil {
			return false, ErrActivationState
		}
		material, readErr := s.read(append([]byte(currentLocalDependencyPrefix), key...))
		if readErr != nil {
			return false, readErr
		}
		if len(material) == 0 || !bytes.Equal(c.hasher.Compute(string(material)), reference.Hash) {
			return false, ErrActivationState
		}
	}
	others := append([]LocalDependencyReference{body.manifest}, body.dependencies...)
	if len(call.materials) != len(others) {
		return false, ErrActivationState
	}
	gate := s.args.Dependencies
	for i, reference := range others {
		if err = gate.installDependency(reference, call.materials[i]); err != nil {
			return false, errors.Join(ErrActivationState, err)
		}
	}
	cebHash, err := gate.installBody(call.token, registrationGenesisEpoch, call.body)
	if err != nil {
		return false, errors.Join(ErrActivationState, err)
	}
	if err = gate.installCurrent(call.token, registrationGenesisEpoch, cebHash); err != nil {
		return false, errors.Join(ErrActivationState, err)
	}
	lifecycleKey, err := lifecycleSealKey(c, call.token)
	if err != nil {
		return false, ErrActivationState
	}
	lifecycle, err := s.read(lifecycleKey)
	if err != nil {
		return false, err
	}
	if len(lifecycle) != 0 {
		return false, ErrActivationState
	}
	first, err := lifecycleSealRecord(c, call.token, registrationGenesisEpoch, "SETUP")
	if err != nil {
		return false, ErrActivationState
	}
	if err = s.write(lifecycleKey, first); err != nil {
		return false, err
	}
	if err = s.write(replicaKey, call.record); err != nil {
		return false, err
	}
	// What was stored is a complete current CEB of this shard: the gate's own
	// check, over the body and every dependency, passes.
	dependencies, err := LocalDependencyCommitment(c.hasher, body.references())
	if err != nil {
		return false, ErrActivationState
	}
	if err = gate.VerifyCurrent(call.token, registrationGenesisEpoch, cebHash, dependencies); err != nil {
		return false, errors.Join(ErrActivationState, err)
	}
	return true, nil
}

// Function returns the protected built-in call of this shard's owner. It
// belongs in the shard's processing built-in container only.
func (s *ActivationState) Function() vmcommon.BuiltinFunction {
	return &activationStateFunction{owner: s}
}

type activationStateFunction struct{ owner *ActivationState }

// SetNewGasConfig does nothing: the call uses no schedule entry.
func (f *activationStateFunction) SetNewGasConfig(*vmcommon.GasCost) {}

// IsActive returns false: the carrier name is off the user-callable built-in
// surface; the shard's native-carrier classifier classifies its native
// delivery (owner entry 331, option C).
func (f *activationStateFunction) IsActive() bool { return false }

// IsDRWANativeCarrier marks the shard carrier (NativeCarrier): its name is off the
// user-callable built-in surface and only its native delivery reaches it.
func (f *activationStateFunction) IsDRWANativeCarrier() bool { return true }

// IsInterfaceNil returns true if there is no value under the interface
func (f *activationStateFunction) IsInterfaceNil() bool { return f == nil }

// ProcessBuiltinFunction applies one replicated activation. Only the
// metachain ESDT system contract can be its caller, only by an asynchronous
// call, and only this shard's system account address its destination. Its
// arguments are the token, the bootstrap phase binding, the Activation
// record, the genesis CEB body, then one material for the manifest/profile
// and for each other dependency of the body, then the leg's retained
// Destination entry (carrierDestinationLimit). Its outcome is what the native
// processor returns to the metachain as the callback of that call, with the
// gas the call was given less what it keeps. A refused call has an error outcome; the
// native processor reverts everything it wrote.
func (f *activationStateFunction) ProcessBuiltinFunction(_, _ vmcommon.UserAccountHandler,
	input *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
	s := f.owner
	if input == nil || input.CallValue == nil || input.CallValue.Sign() != 0 ||
		input.CallType != vmData.AsynchronousCall || len(input.Arguments) < 6 ||
		!bytes.Equal(input.CallerAddr, core.ESDTSCAddress) ||
		!bytes.Equal(input.RecipientAddr, registryDeltaSystemAddress(s.args.Shard)) {
		return nil, ErrActivationState
	}
	// The retained Destination entry is the last argument (DEFECTS item 80).
	a, remaining, ok := carrierDestinationLimit(input)
	if !ok || len(a) < 5 {
		return nil, ErrActivationState
	}
	if err := s.args.Dependencies.requireRegistryHistory(); err != nil {
		return nil, err
	}
	if _, err := s.Apply(activationStateCall{token: a[0], binding: a[1], record: a[2], body: a[3], materials: a[4:]}); err != nil {
		return nil, vm.NewDRWAPublicError(ErrActivationState.Error(), errors.Join(ErrActivationState, err))
	}
	return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: remaining,
		ReturnData: [][]byte{[]byte(ActivationStateFunctionName), bytes.Clone(a[0])}}, nil
}
