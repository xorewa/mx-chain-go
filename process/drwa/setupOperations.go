package drwa

import (
	"bytes"
	"errors"
	"math/big"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// ArgsSetupOperations holds what the two lease-bound setup operations of a
// metachain node need. No value has a default. Registration is the node's
// registration ingress: certificates and authority bodies are read with its
// one set of bounds, in its network domain, and the operations exist on a
// node only where that ingress does.
type ArgsSetupOperations struct {
	Origin       *SetupOrigin
	Registration *RegistrationIngress
	// Coordinator is the metachain node's.
	Coordinator vmcommon.Coordinator
	// NativeAdminHistory is the registration's actual administrative origin.
	// Classified setup binds it to this owner before any complete pre-OPEN
	// inventory can be installed; it supplies neither value nor emergency.
	NativeAdminHistory *AdminEffects
}

// SetupOperations runs the setup seal and the open of a token (Part A 4.1
// Step 5), each as a lease-bound operation of its original transaction
// (LeaseOperation): the call's arguments are the token and the certificate
// frame, one Program Administration certificate. Only the issuer of the
// token's consumed intent may submit either (initial synthetic qualification
// only, owner decision entry 72); a relayed original never reaches a lease
// operation (the lease refuses it, entry 70).
//
//   - Seal: the readiness phase, acknowledged by every execution shard, is
//     completed; the metachain's lifecycle record advances SETUP ->
//     SETUP_SEALED through the setup lifecycle owner; the seal's phase is
//     created; and the seal is replicated to every execution shard, funded
//     before a call is added.
//   - Open: the seal's phase and the quiescence phase are completed; the
//     record advances SETUP_SEALED -> OPEN; OPEN is replicated.
//
// Everything is written through the lease's own operation, in one journal,
// at the lease's evaluated header. A refusal is an error: the native source
// reverts what the operation wrote.
type SetupOperations struct {
	args                     ArgsSetupOperations
	effects                  SetupQuiescenceSource
	admin                    SetupAdminStateVerifier
	emergency                SetupEmergencyHead
	supply                   SetupSupplyStateVerifier
	positions                SetupPositionTrackingVerifier
	fences                   SetupOpenFenceVerifier
	control                  *SetupControlCompletion
	preOpenInventoryRequired bool
	preOpenOwners            *SetupPreOpenEffectOwners
	nativeOpenOwnersRequired bool
	nativeEmergencyHistory   *emergencyReplication
	nativeValueHistory       *nativePreOpenValueHistory
}

// NewSetupOperations creates the owner. It reads no state.
func NewSetupOperations(args ArgsSetupOperations) (*SetupOperations, error) {
	if args.Origin == nil || args.Registration == nil || check.IfNil(args.Coordinator) ||
		args.Coordinator.SelfId() != core.MetachainShardId || args.Origin.args.Seal == nil ||
		args.Coordinator.NumberOfShards() != args.Origin.args.Seal.args.Shards {
		return nil, ErrSetupTransition
	}
	bounds := args.Registration.args
	if check.IfNil(bounds.Marshaller) || check.IfNil(bounds.Hasher) || bounds.Domain == nil || bounds.RecordBytes <= 0 ||
		bounds.MaxMembers <= 0 || bounds.MaxValidity == 0 {
		return nil, ErrSetupTransition
	}
	if admin := args.NativeAdminHistory; admin != nil {
		origin := args.Origin
		if admin.open == nil || admin.open.adminHistory != admin || admin.codec == nil || admin.codec.state == nil ||
			origin.codec == nil || origin.codec.state == nil || origin.args.Seal == nil || origin.args.Funding == nil ||
			admin.codec.state.accounts != origin.codec.state.accounts ||
			admin.args.Funding != origin.args.Funding || admin.args.Block != origin.args.Funding.args.Block ||
			admin.args.Shards != origin.args.Seal.args.Shards || admin.args.Evidence != origin.args.Host {
			return nil, ErrSetupTransition
		}
	}
	return &SetupOperations{args: args}, nil
}

// IsInterfaceNil returns true if there is no value under the interface.
func (s *SetupOperations) IsInterfaceNil() bool { return s == nil }

// SetOpenEffects gives the operations the metachain's own open-effect
// accumulator, once. Without it no token is opened (owner decision entry 69:
// the temporary state until every effect owner of the node maintains it).
func (s *SetupOperations) SetOpenEffects(effects SetupQuiescenceSource) error {
	if check.IfNil(effects) || s.effects != nil ||
		(s.args.NativeAdminHistory != nil && effects != s.args.NativeAdminHistory.open) {
		return ErrSetupTransition
	}
	s.effects = effects
	return nil
}

// SetAdminStateVerifier gives the operations the seal's token-admin
// precondition, once. Without it no token is sealed.
func (s *SetupOperations) SetAdminStateVerifier(admin SetupAdminStateVerifier) error {
	if check.IfNil(admin) || s.admin != nil || s.nativeOpenOwnersRequired {
		return ErrSetupTransition
	}
	s.admin = admin
	return nil
}

// SetSupplyStateVerifier gives the operations the source of the open's
// condition on the SupplyState at the supply origin, once. Without it no
// token is opened.
func (s *SetupOperations) SetSupplyStateVerifier(supply SetupSupplyStateVerifier) error {
	if check.IfNil(supply) || s.supply != nil {
		return ErrSetupTransition
	}
	s.supply = supply
	return nil
}

// SetPositionTrackingVerifier gives the operations the source of the open's
// condition on the PositionTrackingState of a preserve-and-close token, once.
// Without it no preserve-and-close token is opened.
func (s *SetupOperations) SetPositionTrackingVerifier(positions SetupPositionTrackingVerifier) error {
	if check.IfNil(positions) || s.positions != nil {
		return ErrSetupTransition
	}
	s.positions = positions
	return nil
}

// SetOpenFenceVerifier gives the operations the source of the open's
// condition "no prohibited owner/fence" (Part B L960), once. Without it no
// token is opened. The classified factory permits only the existing native
// current CEB, requalification and recovery owner, not a detached reader.
func (s *SetupOperations) SetOpenFenceVerifier(fences SetupOpenFenceVerifier) error {
	if check.IfNil(fences) || s.fences != nil {
		return ErrSetupTransition
	}
	if s.nativeOpenOwnersRequired {
		if err := s.verifyNativeOpenFenceOwner(fences); err != nil {
			return errors.Join(ErrSetupTransition, err)
		}
	}
	s.fences = fences
	return nil
}

// SetEmergencyHead gives the operations the source of the token-scope
// Emergency Restriction head, once. Without it no token is opened.
func (s *SetupOperations) SetEmergencyHead(emergency SetupEmergencyHead) error {
	if check.IfNil(emergency) || s.emergency != nil || s.nativeOpenOwnersRequired {
		return ErrSetupTransition
	}
	s.emergency = emergency
	return nil
}

// SetControlCompletion installs the Q8b A control-funding prerequisite.
// The source and every carrier must belong to this exact setup owner.
func (s *SetupOperations) SetControlCompletion(control *SetupControlCompletion) error {
	if s == nil || control == nil || s.control != nil || control.setup != s.args.Origin {
		return ErrSetupTransition
	}
	s.control = control
	s.args.Origin.openEvidenceRequired = true
	if control.nativeBootstrap {
		// The classified OPEN consumes the exact bootstrap parent in its
		// mandatory full inventory, without repeating that native read.
		s.RequirePreOpenInventory()
	}
	return nil
}

// Seal is the LeaseOperation of the setup seal.
func (s *SetupOperations) Seal(call LeaseOperationCall) (*vmcommon.VMOutput, error) {
	return s.advance(call, "SETUP_SEALED")
}

// Open is the LeaseOperation of the open.
func (s *SetupOperations) Open(call LeaseOperationCall) (*vmcommon.VMOutput, error) {
	return s.advance(call, "OPEN")
}

func (s *SetupOperations) advance(call LeaseOperationCall, next string) (*vmcommon.VMOutput, error) {
	input := call.Input
	seal := s.args.Origin.args.Seal
	if input == nil || call.Operation == nil || call.Context == nil || call.Boundary == nil || check.IfNil(call.Headers) ||
		call.Accounts != seal.codec.state.accounts || input.CallType != vmData.DirectCall || input.CallValue == nil ||
		input.CallValue.Sign() != 0 || len(input.ESDTTransfers) != 0 || !bytes.Equal(input.RecipientAddr, core.ESDTSCAddress) ||
		len(input.Arguments) != 2 || len(input.Arguments[1]) == 0 || len(input.CallerAddr) == 0 {
		return nil, ErrSetupTransition
	}
	token, certificates := input.Arguments[0], input.Arguments[1]
	a := s.args.Registration.args
	domain := a.Domain()
	if len(domain) == 0 {
		return nil, ErrSetupTransition
	}
	epoch, _, cebHash, err := seal.current(token)
	if err != nil {
		return nil, errors.Join(ErrSetupTransition, err)
	}
	// Who may submit (owner decision entry 72: "B for initial synthetic
	// qualification, subject to the same native authentication, independent
	// certificate and fee-payer conditions as entry 68, and the relay
	// limitation in entry 70"): the one submitter rule of the lease
	// operations — the sender the lease verified is the issuer of the token's
	// consumed intent, and no contract. The sender's signature replaces no
	// certificate: the Program Administration certificate is verified below.
	intent, _, err := seal.codec.registeredToken(token)
	if err != nil {
		return nil, errors.Join(ErrSetupTransition, err)
	}
	if !leaseSubmitterIsIssuer(input, intent) {
		return nil, ErrSetupTransition
	}

	// The call's own readers and hosts, over the lease's operation and header.
	admissions, err := newScopedAdmissionRecords(call.Accounts, call.Boundary, a.Marshaller, a.Hasher, domain,
		scopedAdmissionLimits{recordBytes: a.RecordBytes, records: a.Limits.Records, retainedBytes: a.Limits.RetainedBytes,
			newRecordsPerEpoch: a.Limits.NewRecordsPerEpoch}, registrationNoMandate{}, call.Headers)
	if err != nil {
		return nil, errors.Join(ErrSetupTransition, err)
	}
	approvals, err := newRegistrationApprovalCodec(admissions.codec, registrationApprovalBounds{bytes: a.RecordBytes,
		fieldBytes: a.FieldBytes, roleBytes: a.RoleBytes, familyBytes: a.FamilyBytes, maxMembers: a.MaxMembers, maxValidity: a.MaxValidity})
	if err != nil {
		return nil, errors.Join(ErrSetupTransition, err)
	}
	host, err := newSetupTransitionHost(approvals, admissions, call.Headers,
		scopedAuthorityLimits{members: uint64(a.MaxMembers), proofs: 1, bytes: uint64(a.RecordBytes), lifetime: HeaderMilliseconds(a.MaxValidity)},
		input.CallerAddr, s.effects, s.admin, s.emergency)
	if err != nil {
		return nil, err
	}
	host.supply, host.positions, host.fences = s.supply, s.positions, s.fences
	host.preSealOrigin = s.args.Origin
	currentHost, err := newSetupCurrentHost(seal.codec, call.Headers, s.args.Coordinator)
	if err != nil {
		return nil, errors.Join(ErrSetupTransition, err)
	}
	current, err := newCurrentLocalDependencies(call.Accounts, a.Marshaller, a.Hasher, seal.codec.maxBytes, seal.codec.maxBytes/2, currentHost)
	if err != nil {
		return nil, errors.Join(ErrSetupTransition, err)
	}
	reader, err := newCurrentLifecycleReader(current, call.Boundary, call.Headers, s.args.Coordinator)
	if err != nil {
		return nil, errors.Join(ErrSetupTransition, err)
	}
	lifecycle, err := newSetupLifecycle(reader, s.args.Origin.args.Host, host)
	if err != nil {
		return nil, errors.Join(ErrSetupTransition, err)
	}

	lifecycle.preSealRequired = s.args.Origin.preSealRequired
	if next == "OPEN" && s.preOpenInventoryRequired {
		pinnedToken, pinnedHash := bytes.Clone(token), bytes.Clone(cebHash)
		lifecycle.preCommit = func() error { return s.verifyPreOpenInventory(pinnedToken, epoch, pinnedHash) }
	}

	// The phases the transition consumes, from the node's state as it is now.
	origin := s.args.Origin
	var phases []convergenceTransition
	for _, phase := range origin.transitionPhases(next) {
		t, e := origin.transition(token, phase)
		if e != nil {
			return nil, errors.Join(ErrSetupTransition, e)
		}
		phases = append(phases, t)
	}
	if s.control != nil {
		if e := s.control.verify(token, epoch, cebHash, next, phases); e != nil {
			return nil, errors.Join(ErrSetupTransition, e)
		}
	}
	if next == "OPEN" && s.preOpenInventoryRequired {
		if e := s.verifyPreOpenInventory(token, epoch, cebHash); e != nil {
			return nil, errors.Join(ErrSetupTransition, e)
		}
	}
	// A refusal must be an ordinary refused call (Part A L2387: "Native
	// failed-transaction fee/nonce semantics remain applicable"), so every
	// condition is checked first by reading only: a failure inside the
	// operation's write would mark the lease's whole operation as failed
	// instead. The writes below check everything again.
	var evidence []setupPhaseEvidence
	var completed []bool
	for _, t := range phases {
		key, binding, e := lifecycle.phases.encode(t)
		if e != nil {
			return nil, errors.Join(ErrSetupTransition, e)
		}
		progress, e := lifecycle.phases.load(key, binding, len(t.shards))
		if e != nil {
			return nil, errors.Join(ErrSetupTransition, e)
		}
		if !progress.full() {
			return nil, ErrSetupTransition
		}
		evidence = append(evidence, setupPhaseEvidence{binding: binding, commitment: bytes.Clone(progress.commitment)})
		completed = append(completed, progress.status == "COMPLETE")
	}
	_, err = reader.withCurrent(call.Context, token, epoch, cebHash, func(view lifecycleReadView) (*vmcommon.VMOutput, error) {
		if e := host.VerifySetupTransition(call.Context, view, next, evidence, certificates); e != nil {
			return nil, e
		}
		return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, nil
	})
	if err != nil {
		return nil, errors.Join(ErrSetupTransition, err)
	}
	// The call's gas is content of the transaction too: the replication the
	// transition starts is funded from it for every execution shard, and a
	// call that cannot fund it is refused here, before anything is written.
	needed, err := origin.args.Funding.Quote(LifecycleSealCarrierClass, seal.args.Shards)
	if err != nil {
		return nil, errors.Join(ErrSetupTransition, err)
	}
	if input.GasProvided < needed {
		return nil, ErrSetupTransition
	}
	// So is the room left in the chain-global retained-record budget, which
	// earlier transactions determine (DEFECTS item 37; owner decision entry
	// 77, point 2 A): everything the writes below retain is asked for here,
	// reading only, in the order the writes make it, and a batch that does
	// not fit is this call's ordinary refusal.
	retained, effect, err := s.retainedBy(lifecycle.phases, token, epoch, cebHash, next, evidence, completed)
	if err != nil {
		return nil, errors.Join(ErrSetupTransition, err)
	}
	if err = origin.args.Host.admitsRetained(retained...); err != nil {
		return nil, errors.Join(ErrSetupTransition, err)
	}
	// The funding owner charges its record, the last of the batch, with its
	// own limits (a node gives every owner the same three): asked with
	// everything before it as prior, and with the call's gas.
	if err = origin.args.Funding.admitsAccept(LifecycleSealCarrierClass, effect, seal.args.Shards, input.GasProvided, retained[:len(retained)-1]...); err != nil {
		return nil, errors.Join(ErrSetupTransition, err)
	}

	output := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRefund: big.NewInt(0)}
	for _, t := range phases {
		completed, e := lifecycle.phases.completeOwned(call.Operation, t)
		if e != nil {
			return nil, errors.Join(ErrSetupTransition, e)
		}
		if completed != nil {
			output.Logs = append(output.Logs, completed.Logs...)
		}
	}
	if _, err = lifecycle.advanceOwned(call.Operation, call.Context, token, epoch, cebHash, next, phases, certificates); err != nil {
		return nil, errors.Join(ErrSetupTransition, err)
	}

	// The new state is replicated in the same journal; the seal under the
	// binding of its own phase, which is created here.
	var binding []byte
	if next == "SETUP_SEALED" || (next == "OPEN" && origin.openEvidenceRequired) {
		sealed, e := origin.transition(token, next)
		if e != nil {
			return nil, errors.Join(ErrSetupTransition, e)
		}
		e = call.Operation.withWrite(call.Boundary, call.Accounts, func() error {
			create, inner := lifecycle.phases.prepareCreate(sealed)
			if inner != nil {
				return inner
			}
			_, inner = create()
			return inner
		})
		if e != nil {
			return nil, errors.Join(ErrSetupTransition, e)
		}
		if _, binding, e = lifecycle.phases.encode(sealed); e != nil {
			return nil, errors.Join(ErrSetupTransition, e)
		}
	}
	var remaining uint64
	err = call.Operation.withWrite(call.Boundary, call.Accounts, func() error {
		var inner error
		remaining, inner = seal.Replicate(output, token, epoch, next, binding, input.GasProvided)
		return inner
	})
	if err != nil {
		return nil, errors.Join(ErrSetupTransition, err)
	}
	output.GasRemaining = remaining
	return output, nil
}

// retainedBy lists, reading only, every record the writes of a setup
// transition retain under the chain-global budget, in the order advance makes
// them, and returns the funding effect of the replication, whose record is
// the last of the list:
//   - for each consumed phase not yet complete, the parent receipt its
//     completion retains;
//   - for the seal, what the creation of the seal's own phase retains: its
//     receipt and the reservation of its complete progress record;
//   - the funding record of the replication's fan-out to every execution
//     shard.
//
// The lifecycle record is replaced by one of the same size and retains
// nothing. Each entry comes from the owner that makes the write.
func (s *SetupOperations) retainedBy(phases *convergenceRecords, token []byte, epoch uint64, cebHash []byte, next string,
	evidence []setupPhaseEvidence, completed []bool) ([]scopedAdmissionWrite, []byte, error) {
	origin := s.args.Origin
	seal, host := origin.args.Seal, origin.args.Host
	var writes []scopedAdmissionWrite
	for i, phase := range evidence {
		if completed[i] {
			continue
		}
		write, err := host.completionWrite(bytes.Clone(phase.binding))
		if err != nil {
			return nil, nil, err
		}
		writes = append(writes, write)
	}
	if next == "SETUP_SEALED" || (next == "OPEN" && origin.openEvidenceRequired) {
		sealed, err := origin.transitionToCome(token, epoch, cebHash, next)
		if err != nil {
			return nil, nil, err
		}
		_, binding, reserved, err := phases.reservedByCreate(sealed)
		if err != nil {
			return nil, nil, err
		}
		creation, err := host.admissionWrites(binding, reserved)
		if err != nil {
			return nil, nil, err
		}
		writes = append(writes, creation...)
	}
	effect, err := lifecycleSealEffect(seal.codec, token, epoch, next)
	if err != nil {
		return nil, nil, err
	}
	funding, err := origin.args.Funding.acceptWrite(LifecycleSealCarrierClass, effect, seal.args.Shards)
	if err != nil {
		return nil, nil, err
	}
	return append(writes, funding), effect, nil
}
