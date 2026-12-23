package drwa

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// ErrActivationIngress is returned for an activation call the node does not
// admit.
var ErrActivationIngress = errors.New("DRWA activation ingress refused")

// ErrActivationReplicationGasLimit means the configured activation and its
// first complete replication fan-out cannot fit in MaxGasLimitPerTx.
var ErrActivationReplicationGasLimit = errors.New("DRWA activation exceeds MaxGasLimitPerTx")

// ArgsActivationIngress are the parameters of a metachain node's activation
// entry. None has a default.
type ArgsActivationIngress struct {
	// Registration is the node's registration ingress: it binds the admission
	// of a registered token to the lease in execution (AdmissionFor) and
	// holds the node's domain, limits, bounds and role names.
	Registration *RegistrationIngress
	// Phase is the owner of the bootstrap readiness family: the one source
	// of a token's readiness phase.
	Phase *BootstrapReadinessOrigin
	// Coordinator is the same native metachain geometry the readiness owner
	// is constructed for. The CEB cannot select another geometry.
	Coordinator vmcommon.Coordinator
	// Host is the convergence host activation completes the phase on. On a
	// node it is the host with the readiness of the shards' native state
	// bound into completion (BurnBoundConvergenceHost): a phase whose token
	// is not ready in that sense does not complete.
	Host convergenceHost
	// Gas is the price of an activation, undecided by the documents; an
	// activation with less gas is refused.
	Gas uint64
	// Replication is the node's installed activation-state origin, which
	// owns the class price and its initial replication partition.
	// MaxGasLimitPerTx reads the native epoch-specific transaction ceiling.
	Replication      *ActivationStateOrigin
	MaxGasLimitPerTx func(epoch uint32) uint64
	// Total, Ordinary and Protected are the capacities of a token's active
	// governed-action set (D03).
	Total, Ordinary, Protected uint64
	// NativeAdminReader is the original metachain token-admin reader, bound
	// by the native classified factory. It checks the approved FT target
	// against the actual registered record before the first write.
	NativeAdminReader TokenAdminRecordReader
	// Inception is supplied by the classified setup owner with its native evidence.
	Inception *NativeSetupInception
	// RequireNativeInception closes the selected operation until the factory
	// joins its classified setup owner to this activation entry.
	RequireNativeInception bool
	// Synthetic is the explicit classification of this node's configuration
	// as a synthetic qualification configuration (owner decision 61, H-1).
	Synthetic bool
}

// ActivationIngress is the metachain node's entry of DRWAActivateProgram
// (EXPERIMENTAL name and form: evidence ACTIVATION_ENDPOINT.md), a
// lease-bound operation: it runs under the lease of its signed original
// transaction, inside that lease's operation.
//
// The experimental call (owner D1 A) is
// DRWAActivateProgram(token_id, genesis_ceb, certificates, materials_frame),
// to the ESDT system contract, zero value. The existing signed CEB and
// certificates are unchanged. The submitter —
// the natively authenticated sender of the original transaction — must be
// the issuer the token's consumed intent names, and no contract (owner
// decisions 68 and 70; every relayed transaction is refused by the lease
// before this entry). The certificates give no standing to submit.
//
// It builds, for this call, the existing activation owner over the lease's
// store and enters its one entry, activateFromReadinessOwned: activation is
// the completion of the token's bootstrap readiness phase. Every refusal
// leaves the store as it was.
type ActivationIngress struct {
	args ArgsActivationIngress
}

// NewActivationIngress creates the entry. It reads no state.
func NewActivationIngress(args ArgsActivationIngress) (*ActivationIngress, error) {
	if args.Registration == nil || args.Phase == nil || check.IfNil(args.Coordinator) ||
		args.Coordinator.SelfId() != core.MetachainShardId || args.Coordinator.NumberOfShards() != args.Phase.args.Shards ||
		check.IfNil(args.Host) || args.Gas == 0 || args.Total == 0 ||
		args.Ordinary == 0 || args.Protected == 0 || args.Replication == nil || args.Replication.phase == nil ||
		args.Replication.phase.args.Shards != args.Phase.args.Shards || args.Replication.funding == nil || args.MaxGasLimitPerTx == nil {
		return nil, ErrActivationIngress
	}
	if args.Inception != nil && (args.Inception.setup == nil || args.Inception.setup.args.Registration != args.Registration) {
		return nil, ErrActivationIngress
	}
	return &ActivationIngress{args: args}, nil
}

// BindNativeInception is called during factory construction before the
// block processor can publish or execute the selected activation operation.
func (g *ActivationIngress) BindNativeInception(inception *NativeSetupInception) error {
	if g == nil || !g.args.RequireNativeInception || g.args.Inception != nil ||
		inception == nil || inception.setup == nil || inception.setup.args.Registration != g.args.Registration {
		return ErrNativeC7Binding
	}
	g.args.Inception = inception
	return nil
}

// IsInterfaceNil returns true if there is no value under the interface.
func (g *ActivationIngress) IsInterfaceNil() bool { return g == nil }

// Operation is the lease-bound operation to register under
// vm.DRWAActivationFunction.
func (g *ActivationIngress) Operation() LeaseOperation { return g.activate }

func (g *ActivationIngress) activate(call LeaseOperationCall) (*vmcommon.VMOutput, error) {
	refuse := func(err error) (*vmcommon.VMOutput, error) {
		if err == nil {
			return nil, ErrActivationIngress
		}
		return nil, errors.Join(ErrActivationIngress, err)
	}
	if g.args.RequireNativeInception && g.args.Inception == nil {
		return refuse(ErrNativeC7Binding)
	}
	input := call.Input
	if input == nil || input.Function != vm.DRWAActivationFunction || input.CallType != vmData.DirectCall ||
		!bytes.Equal(input.RecipientAddr, core.ESDTSCAddress) || input.CallValue == nil || input.CallValue.Sign() != 0 ||
		len(input.ESDTTransfers) != 0 || len(input.Arguments) != 4 || input.GasProvided < g.args.Gas ||
		call.candidate == nil || call.candidate.writer == nil || call.Operation == nil || call.Context == nil ||
		call.Headers == nil || call.Boundary == nil || call.Accounts == nil {
		return refuse(nil)
	}
	token, genesis, certificates, materials := input.Arguments[0], input.Arguments[1], input.Arguments[2], input.Arguments[3]
	registration := g.args.Registration
	// The admission bound to the token's consumed intent, on the lease's own
	// writer. It refuses a token that is not registered on this node.
	admission, err := registration.AdmissionFor(call, token)
	if err != nil {
		return refuse(err)
	}
	domain := admission.domain
	admissions, approvals, err := registration.recordsOver(call.candidate.writer, call.Headers, domain)
	if err != nil {
		return refuse(err)
	}
	intent, _, err := admissions.codec.registeredToken(token)
	if err != nil {
		return refuse(err)
	}
	if g.args.Inception != nil && g.args.Inception.privateSelection != nil {
		selected := g.args.Inception.privateSelection
		if !bytes.Equal(token, selected.TokenID) || !bytes.Equal(admission.owner.id, selected.IntentID) ||
			!bytes.Equal(registration.args.Hasher.Compute(string(genesis)), selected.CEBHash) {
			return refuse(ErrNativeC7Binding)
		}
	}
	if !leaseSubmitterIsIssuer(input, intent) {
		return refuse(nil)
	}
	r := registration.args
	classes, err := CommittedActionClasses(call.Accounts, r.Marshaller, r.Hasher, r.RecordBytes)
	if err != nil {
		return refuse(err)
	}
	classHost, err := newActivationClassHost(admissions.codec, domain, classes)
	if err != nil {
		return refuse(err)
	}
	actions, err := newGovernedActionRecordsWithSubjects(call.Accounts, call.Boundary, r.Marshaller, r.Hasher, r.RecordBytes, domain,
		g.args.Total, g.args.Ordinary, g.args.Protected, classHost, call.Headers, actionClassSubjects(classes))
	if err != nil {
		return refuse(err)
	}
	host, err := newActivationCallHost(approvals, admissions, call.Headers, g.args.Coordinator, activationRoles{r.AdmissionRole, r.IndependentRole}, classes,
		scopedAuthorityLimits{members: uint64(r.MaxMembers), proofs: uint64(len(activationSlots)), bytes: uint64(r.RecordBytes),
			// One certificate-lifetime bound per node: the registration ingress's.
			lifetime: HeaderMilliseconds(r.MaxValidity)}, g.args.Synthetic)
	if err != nil {
		return refuse(err)
	}
	activation, err := newActivationRecords(admission, actions, host)
	if err != nil {
		return refuse(err)
	}
	// The token's readiness phase, from this node's own state, and the phase
	// records over the lease's store and the node's host.
	phase := g.args.Phase
	if phase.codec.state.accounts != call.Accounts || g.args.Replication.phase.codec.state.accounts != call.Accounts {
		return refuse(nil)
	}
	transition, err := phase.transition(token)
	if err != nil {
		return refuse(err)
	}
	readiness, err := newConvergenceRecords(call.Accounts, call.Boundary, r.Marshaller, r.Hasher, r.RecordBytes, int(phase.args.Shards), g.args.Host)
	if err != nil {
		return refuse(err)
	}
	// Every condition of the activation is checked here, read-only, before
	// the owner's write: a condition that fails inside the lease operation's
	// write fails the whole operation as an execution failure, and a refused
	// activation must be an ordinary denial of the call (Part A L2387: "Native
	// failed-transaction fee/nonce semantics remain applicable"). The owner
	// checks all of it again inside its write.
	var plan *initialActivationPlan
	if err = g.precheck(call, admission, admissions, actions, host, readiness, transition, intent, token, genesis, certificates, materials, &plan); err != nil {
		return refuse(err)
	}
	// The same original's execution gas pays the entire initial fan-out,
	// before the activation's authoritative transition, in its native journal.
	replication := g.args.Replication
	var reservation *CarrierReservation
	err = call.Operation.withWrite(call.Boundary, call.Accounts, func() error {
		var fundErr error
		reservation, fundErr = replication.fundInitial(plan, input.GasProvided-g.args.Gas)
		return fundErr
	})
	if err != nil {
		return refuse(err)
	}
	output, err := activation.activateFromReadinessOwned(call.Operation, call.Context, readiness, transition, genesis, certificates)
	if err != nil || output == nil || output.ReturnCode != vmcommon.Ok {
		// Funding was written in this operation. A subsequent failure cannot
		// be an ordinary refusal that leaves that journal prefix standing.
		if err == nil {
			err = ErrActivationIngress
		}
		failure := err
		return refuse(call.Operation.withWrite(call.Boundary, call.Accounts, func() error { return failure }))
	}
	if g.args.Inception != nil {
		cebHash := admissions.codec.hasher.Compute(string(genesis))
		if err = g.args.Inception.initialize(call, actions, token, cebHash); err != nil {
			return refuse(err)
		}
	}
	err = call.Operation.withWrite(call.Boundary, call.Accounts, func() error {
		return replication.emitInitial(output, token, plan, reservation)
	})
	if err != nil {
		return refuse(err)
	}
	output.GasRemaining = reservation.Remaining
	return output, nil
}

// precheck is the read-only form of every check activateFromReadinessOwned
// makes: the header time against the enforcement epoch; the intent-bound
// admission still current; the activation host's
// whole verification (genesis CEB, token state, plane, installed sets,
// certificates); the closure-plan equality between the genesis CEB and the
// consumed intent (V-1, Part A L2387); no genesis record of the token yet,
// no counter of a class it initializes and no active set of the token;
// the token a registry member in BootstrapDeny under this intent; and the
// readiness phase admitted by its family owner, pending and acknowledged by
// every shard, with the readiness of the shards' native state where the host
// binds it. It writes nothing.
func activationLocalValue(account state.UserAccountHandler, key []byte) ([]byte, error) {
	value, _, err := account.RetrieveValue(key)
	if err != nil {
		return nil, vm.DRWALocalRecordFault("activation local account item", err)
	}
	return value, nil
}

func (g *ActivationIngress) precheck(call LeaseOperationCall, admission *RegistrationAdmission, admissions *scopedAdmissionRecords,
	actions *governedActionRecords, host *activationCallHost, readiness *convergenceRecords, transition convergenceTransition, intent *bootstrapIntentRecord,
	token, genesis, certificates, materials []byte, planned **initialActivationPlan) error {
	r := admissions.codec
	at, epoch, err := scopedAdmissionTime(call.Context)
	if err != nil {
		return err
	}
	intentID := admission.owner.id
	if epoch < admission.enableEpoch || !bytes.Equal(intent.digest, admission.owner.digest) {
		return ErrActivationIngress
	}
	if err = admission.coveredAdmission(call.Context, intent.body); err != nil {
		return err
	}
	decoded, err := host.VerifyActivation(bytes.Clone(admission.domain), bytes.Clone(token), bytes.Clone(intentID), bytes.Clone(intent.encoded),
		bytes.Clone(genesis), bytes.Clone(certificates), at, epoch)
	if err != nil {
		return err
	}
	if decoded.epoch != 1 || !bytes.Equal(decoded.token, token) || !bytes.Equal(decoded.closurePlan, intent.body.closurePlan) ||
		len(decoded.classes) == 0 {
		return ErrActivationIngress
	}
	account, err := r.state.systemAccount()
	if err != nil {
		return err
	}
	if !check.IfNil(g.args.NativeAdminReader) && string(intent.body.requestedTokenFamily) == core.FungibleESDT {
		if err = verifyNativeFTAdminTarget(r, admission.owner.manager, g.args.NativeAdminReader, decoded.body, g.args.Coordinator.NumberOfShards()); err != nil {
			return err
		}
	}
	read := func(key []byte) ([]byte, error) {
		return activationLocalValue(account, key)
	}
	epochBytes := []byte{0, 0, 0, 0, 0, 0, 0, 1}
	tokenKey, err := r.frame(token)
	if err != nil {
		return ErrActivationIngress
	}
	bodyIdentity, err := r.frame(token, epochBytes)
	if err != nil {
		return ErrActivationIngress
	}
	for _, key := range [][]byte{append([]byte(currentLocalBodyPrefix), bodyIdentity...), append([]byte(currentLocalPointerPrefix), tokenKey...),
		append([]byte(lifecycleRecordPrefix), tokenKey...)} {
		value, readErr := read(key)
		if readErr != nil {
			return readErr
		}
		if len(value) != 0 {
			return ErrActivationIngress
		}
	}
	bootstrap, err := r.frame(token, intentID, []byte("BootstrapDeny"))
	if err != nil {
		return ErrActivationIngress
	}
	activationRecord, err := read(append([]byte(registrationActivationPrefix), token...))
	if err != nil {
		return err
	}
	member, err := read(append([]byte(registryMemberKeyPrefix), token...))
	if err != nil {
		return err
	}
	if !bytes.Equal(activationRecord, bootstrap) || !bytes.Equal(member, []byte{1}) {
		return ErrActivationIngress
	}
	// The node's retained-record budget has room for the activation's own
	// records — the genesis body, the pointer, the lifecycle record and the
	// Active record — charged exactly as the owner charges them, without
	// writing (DEFECTS item 24a: a deterministic refusal is a denial of the
	// call). The Active record's commitment is not known before the phase
	// completes; its size is, and the charge depends on sizes only.
	pointer, err := r.frame(epochBytes, r.hasher.Compute(string(genesis)))
	if err != nil {
		return ErrActivationIngress
	}
	lifecycle, err := r.frame(token, epochBytes, []byte("SETUP"))
	if err != nil {
		return ErrActivationIngress
	}
	active, err := r.frameBatch(true, token, intentID, []byte("Active"), make([]byte, r.hasher.Size()))
	if err != nil {
		return ErrActivationIngress
	}
	own := []scopedAdmissionWrite{
		{append([]byte(currentLocalBodyPrefix), bodyIdentity...), genesis},
		{append([]byte(currentLocalPointerPrefix), tokenKey...), pointer},
		{append([]byte(lifecycleRecordPrefix), tokenKey...), lifecycle},
		{append([]byte(registrationActivationPrefix), token...), active}}
	// The complete preflight below charges these same four writes with
	// the dependency and funding writes. chargeRecords only grows the
	// same committed budget and never mutates it on admission, so a
	// successful complete check necessarily admits this subset as well.
	// Do not read the same budget, exemption count and four records twice.
	// Both the complete preflight and original writer still check the budget.
	// No live counter of a class this activation initializes: activation
	// cannot reset one, and none of the token's active set exists yet.
	for _, class := range decoded.classes {
		counterKey, keyErr := actions.key("nonce", actions.domain, class.subject, class.class)
		if keyErr != nil {
			return ErrActivationIngress
		}
		counter, readErr := read(counterKey)
		if readErr != nil {
			return readErr
		}
		if len(counter) != 0 {
			return ErrActivationIngress
		}
	}
	activeKey, err := actions.key("active", actions.domain, token)
	if err != nil {
		return ErrActivationIngress
	}
	activeSet, err := read(activeKey)
	if err != nil {
		return err
	}
	if len(activeSet) != 0 {
		return ErrActivationIngress
	}
	// The phase: admitted by its family owner, pending, every shard credited.
	key, binding, err := readiness.encode(transition)
	if err != nil {
		return err
	}
	if err = g.args.Host.VerifyTransition(bytes.Clone(binding)); err != nil {
		return err
	}
	progress, err := readiness.load(key, binding, len(transition.shards))
	if err != nil {
		return err
	}
	if progress.status != "PENDING" || !progress.full() {
		return ErrActivationIngress
	}
	if bound, binds := g.args.Host.(*BurnBoundConvergenceHost); binds {
		// The installed native owner must establish the registered family
		// against both the original consumed intent and the current native
		// management record, including type materialization. That predicate
		// also runs the existing E10 ACK/history and funding checks.
		if !check.IfNil(g.args.NativeAdminReader) || !check.IfNil(bound.readiness.args.Families) {
			err = bound.readiness.VerifyRegistrationMaterialization(bytes.Clone(token), bytes.Clone(intent.body.requestedTokenFamily))
		} else {
			// Standalone readiness components retain their original check;
			// the native classified factory installs the native readers.
			err = bound.readiness.Verify(bytes.Clone(token))
		}
		if err != nil {
			return err
		}
	}
	// The initial material and funding owners are charged first in this same
	// journal. Check their content and the complete retained budget before
	// the first write, including the activation state and parent receipt.
	if err = g.checkReplicationCapacity(epoch, call.Input.GasProvided); err != nil {
		return err
	}
	view, err := newActivationPreflightReads(r.state.accounts)
	if err != nil {
		return err
	}
	plan, err := g.args.Replication.initialPlanWithReads(token, genesis, materials, call.Input.GasProvided-g.args.Gas, view)
	if err != nil {
		return err
	}
	combined := append(plan.writes(), own...)
	budgetRead, err := view.readFor(r, account)
	if err != nil {
		return err
	}
	if err = admission.resourceBudget(r).admitsRecordsRead(budgetRead, epoch, true, combined...); err != nil {
		return err
	}
	// The last retained write of an activation is the phase's parent receipt,
	// charged by the node's convergence host to the same budget after the
	// activation's own records: room for it, too, is required here.
	// Only the actual installed host types share this native observation.
	// An independently supplied host retains its original completion check.
	switch completing := g.args.Host.(type) {
	case *BurnBoundConvergenceHost:
		err = completing.ConvergenceHost.admitsCompletionWithReads(bytes.Clone(binding), view, combined...)
	case *ConvergenceHost:
		err = completing.admitsCompletionWithReads(bytes.Clone(binding), view, combined...)
	default:
		if old, charges := g.args.Host.(interface {
			admitsCompletion(binding []byte, prior ...scopedAdmissionWrite) error
		}); charges {
			err = old.admitsCompletion(bytes.Clone(binding), combined...)
		}
	}
	if err != nil {
		return errors.Join(ErrActivationIngress, err)
	}
	if err = view.unchanged(); err != nil {
		return err
	}
	*planned = plan
	return nil
}

// checkReplicationCapacity delegates pricing to the installed origin, which
// must describe the same fixed shard fan-out as this activation.
func (g *ActivationIngress) checkReplicationCapacity(epoch uint32, provided uint64) error {
	if g.args.Replication.phase.args.Shards != g.args.Phase.args.Shards {
		return ErrActivationIngress
	}
	return g.args.Replication.admitsInitialCapacity(g.args.MaxGasLimitPerTx(epoch), g.args.Gas, provided)
}

// leaseSubmitterIsIssuer is the one place of the submitter rule of the
// lease-bound operations of a registered token (owner decisions 68 and 70 for
// activation, 72 for the setup seal and open; initial synthetic
// qualification only): the caller of the native call — the sender of the
// original transaction the lease verified, a guarded one included — is the
// issuer the token's consumed intent names, and no contract. Relayed
// transactions never reach a lease-bound operation: the lease refuses them.
// Holding certificates or paying a fee gives no standing to submit.
func leaseSubmitterIsIssuer(input *vmcommon.ContractCallInput, intent *bootstrapIntentRecord) bool {
	return input != nil && intent != nil && len(input.CallerAddr) == len(core.SystemAccountAddress) &&
		bytes.Equal(input.CallerAddr, intent.body.issuer) && !core.IsSmartContractAddress(input.CallerAddr)
}
