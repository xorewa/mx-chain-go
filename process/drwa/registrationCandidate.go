package drwa

import (
	"bytes"
	"errors"
	"reflect"
	"sync"
	"sync/atomic"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// registrationCandidate couples the existing metachain registration writer and
// block-local view (Part A L4863-4888) to the SAME native containment owner. It
// adds no persistence domain or journal. Native executor/factory admission,
// scheduler dependencies and before-first-effect dispatch remain separate work.
// Every participating store must be exclusively owned throughout this handle's life.
// Native constructor dependencies, never transaction-selected providers.
// Their presence is not programme/G6/certificate admission.
type registrationNativeExecution struct {
	source   nativeValidation.NativeValidationSource
	headers  HeaderTimeSource
	physical vmcommon.VMExecutionHandler
}

type registrationCandidate struct {
	native *registrationNativeExecution
	writer *RegistryRegistration
	view   *registryCandidate
	// drivers runs the driver operations of a registration (SP2-38); nil until
	// the row that opens the ingress installs them.
	drivers *RegistrationDrivers
	// ingress admits registrations (SP2-38); nil on a node whose profile does
	// not give every parameter of it, and then every registration is refused.
	ingress *RegistrationIngress
	// operations are the other lease-bound operations registered on this node.
	operations *leaseOperations
	// extensions are the driver operations and carrier outcome readers other
	// owners registered on this node.
	extensions      *dispatchExtensions
	nativeCommitted bool
	committedRoot   []byte
	// rebased is set only by committedRegistry.rebase, after the native block
	// owner reconstructed the projection at another committed root. The next
	// candidate then continues the reconstructed anchor, not this one's.
	rebased bool
	// exclusive is the lease-bound operation that holds this candidate's
	// registry exclusively (executeRegistrationOwned) while the native SC
	// processing of its original runs inside it; nil at any other time.
	// Guarded by writer.boundary.mut, which that operation does not hold.
	exclusive *rollbackOperation
}

// reconstructRegistrationCandidate is only for startup/state-sync/integrity
// reconstruction, never per-block full-set rebuilding. projection is the private
// authenticated transport result, with its sole-producer completeness invariant;
// the executing native store must be at that exact committed root. Stable input
// ownership is required until this call returns, as for registry transport.
func reconstructRegistrationCandidate(accounts state.AccountsAdapter, coordinator sharding.Coordinator,
	maxEver uint64, projection *registryProjection, participating ...state.AccountsAdapter) (*registrationCandidate, error) {
	if projection == nil || projection.members == nil || uint64(len(projection.members)) > maxEver {
		return nil, errInvalidRegistryTransport
	}
	a := &projection.anchor
	if len(a.candidateHash) == 0 || len(a.metaHash) == 0 || len(a.executedHash) == 0 || len(a.root) == 0 {
		return nil, errInvalidMetaContext
	}
	writer, owner, err := NewRegistryRegistration(accounts, coordinator, maxEver, participating...)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(owner.roots[0], a.root) {
		return nil, errInvalidMetaContext
	}
	parent := &committedRegistry{anchor: copyRegistryAnchor(a), members: make(map[string]struct{}, len(projection.members))}
	for id := range projection.members {
		parent.members[id] = struct{}{}
	}
	return attachRegistrationCandidate(writer, owner, parent, a), nil
}

func attachRegistrationCandidate(writer *RegistryRegistration, owner *RollbackContainment,
	parent *committedRegistry, selected *metaRegistryAnchor) *registrationCandidate {
	view := &registryCandidate{parent: parent, before: copyRegistryAnchor(&parent.anchor), after: copyRegistryAnchor(selected),
		added: make(map[string]struct{}), ready: true,
		material: &registryMaterialization{state: writer.state, owner: owner, required: copyRegistryAnchor(selected)}}
	parent.active = view
	return &registrationCandidate{writer: writer, view: view}
}

func (r *registrationCandidate) RegisterToken(create func(state.AccountsAdapter) ([]byte, *vmcommon.VMOutput, error)) error {
	return r.register(r.writer.RegisterToken, create)
}

// BindIntent reuses the complete T19 identity/profile/record owner. Its native
// creator contract is unchanged, but its operation now passes through the same
// candidate publication boundary as RegisterToken. This is not authenticated
// ingress; BindIntent's existing current-authority obligations still apply.
func (r *registrationCandidate) BindIntent(id, digest, manager []byte,
	marshaller marshal.Marshalizer, hasher hashing.Hasher, maxBytes int) (*RegistrationIntentOwner, error) {
	if r == nil || r.writer == nil || r.view == nil {
		return nil, errInvalidRegistrationRecord
	}
	owner, err := r.writer.BindIntent(id, digest, manager, marshaller, hasher, maxBytes)
	if err != nil {
		return nil, err
	}
	owner.registration = r
	return owner, nil
}

func (r *registrationCandidate) IsInterfaceNil() bool { return r == nil }

// fundingWrite is the writer's: what the funding owner will retain for the
// registry delta of the next member (RegistryRegistration.fundingWrite),
// asked by the registration's read-only check through the owner this
// candidate binds (BindIntent sets the owner's registration to the candidate).
func (r *registrationCandidate) fundingWrite(account state.UserAccountHandler, tokenID []byte) ([]scopedAdmissionWrite, error) {
	if r == nil || r.writer == nil {
		return nil, errInvalidRegistrationRecord
	}
	return r.writer.fundingWrite(account, tokenID)
}

// withheldWrite is the writer's, as fundingWrite is.
func (r *registrationCandidate) withheldWrite(tokenID []byte) ([]scopedAdmissionWrite, error) {
	if r == nil || r.writer == nil {
		return nil, errInvalidRegistrationRecord
	}
	return r.writer.withheldWrite(tokenID)
}

// ValidateAccounts binds both native System-SC account dependencies to the
// existing containment store identities, without reading a trie or adding a
// store after its boundary was captured. Equal roots on another adapter do not
// establish journal ownership. Aliased user/validator handles need one owned
// store; distinct handles must both participate. Canonical roots, hook aliases,
// lifetime admission and exclusive native ownership remain the caller's duty.
func (r *registrationCandidate) ValidateAccounts(user, validator state.AccountsAdapter) error {
	if r == nil || r.writer == nil || r.writer.boundary == nil || user != r.writer.state.accounts {
		return errInvalidMetaContext
	}
	for _, store := range r.writer.boundary.stores {
		if store == validator {
			return r.DRWAExecutionError()
		}
	}
	return errInvalidMetaContext
}

// DRWAExecutionError observes the existing owner's failure without classifying
// a token or admitting execution. Healthy contained native work can itself
// query status; its running state is not a failure. Exclusive native ownership,
// canonical recovery and publication admission remain the outer owner's duty.
func (r *registrationCandidate) DRWAExecutionError() error {
	if r == nil || r.writer == nil || r.writer.boundary == nil {
		return errInvalidMetaContext
	}
	owner := r.writer.boundary
	owner.mut.Lock()
	defer owner.mut.Unlock()
	if err := owner.checkAvailable(); err != ErrExecutionBusy {
		return err
	}
	return nil
}

// DRWAExecutionHealthError distinguishes a healthy closed owner from permission
// to execute. Actual work still uses DRWAExecutionError. Recovery never revives
// an old VM, including when that VM did not observe the original failure.
func (r *registrationCandidate) DRWAExecutionHealthError() error {
	if r == nil || r.writer == nil || r.writer.boundary == nil {
		return errInvalidMetaContext
	}
	owner := r.writer.boundary
	owner.mut.Lock()
	defer owner.mut.Unlock()
	if owner.failure != nil {
		return owner.failure
	}
	if owner.recovered {
		return ErrExecutionClosed
	}
	return nil
}

// WithDRWAClassifierReplacement holds the existing projection owner through
// the VM's assignment. It authenticates private lineage/disposition, not the
// canonical context: the native finalizer still owes that admission before use.
// No registry scan, trie access, state publication or output release occurs.
func (r *registrationCandidate) WithDRWAClassifierReplacement(classifier vm.DRWATokenClassifier, replace func()) error {
	next, valid := classifier.(*registrationCandidate)
	if r == nil || r.view == nil || r.writer == nil || r.writer.boundary == nil ||
		!valid || next == nil || next == r || next.view == nil || next.writer == nil ||
		next.writer.boundary == nil || next.view.parent != r.view.parent || replace == nil {
		return errInvalidMetaContext
	}
	c := r.view.parent
	if !c.mut.TryLock() {
		return ErrExecutionBusy
	}
	defer c.mut.Unlock()
	oldOwner, newOwner := r.writer.boundary, next.writer.boundary
	if oldOwner == newOwner {
		return errInvalidMetaContext
	}
	oldOwner.mut.Lock()
	defer oldOwner.mut.Unlock()
	newOwner.mut.Lock()
	defer newOwner.mut.Unlock()
	if oldOwner.failure != nil {
		return oldOwner.failure
	}
	if oldOwner.recovered || !oldOwner.closed || oldOwner.running || r.view.ready || r.view.added != nil ||
		c.active != next.view || !next.view.ready || next.nativeCommitted || newOwner.recovered || next.rebased ||
		(!r.rebased && r.writer.maxEver != next.writer.maxEver) || r.writer.state.accounts != next.writer.state.accounts ||
		len(oldOwner.stores) != len(newOwner.stores) {
		return errInvalidMetaContext
	}
	if err := newOwner.checkAvailable(); err != nil {
		return err
	}
	for i, store := range oldOwner.stores {
		if store != newOwner.stores[i] {
			return errInvalidMetaContext
		}
	}
	if r.rebased {
		// The owner replaced the projection under this registry's lock; only
		// the reconstructed anchor can be continued.
		if !sameRegistryAnchor(&c.anchor, &next.view.before) {
			return errInvalidMetaContext
		}
		replace()
		return nil
	}
	previous := &r.view.before
	if r.nativeCommitted {
		previous = &r.view.after
		if !bytes.Equal(r.committedRoot, previous.root) {
			return errInvalidMetaContext
		}
	}
	if !sameRegistryAnchor(previous, &c.anchor) || !sameRegistryAnchor(previous, &next.view.before) {
		return errInvalidMetaContext
	}
	replace()
	return nil
}

// The three operations below serve the native block owner (MetaClassification),
// which alone persists, resets and moves the participating stores. They never
// touch a store: they only check it and close this handle.

// nativeReusable reports whether this open candidate can serve another block
// execution unchanged: healthy, ready, without tentative additions, and with
// every participating store still at its captured committed root.
func (r *registrationCandidate) nativeReusable(roots [][]byte) (bool, error) {
	c := r.view.parent
	if !c.mut.TryRLock() {
		return false, ErrExecutionBusy
	}
	defer c.mut.RUnlock()
	owner := r.writer.boundary
	owner.mut.Lock()
	defer owner.mut.Unlock()
	if owner.failure != nil {
		return false, owner.failure
	}
	if owner.running {
		return false, ErrExecutionBusy
	}
	if owner.closed || owner.recovered || c.active != r.view || !r.view.ready || r.nativeCommitted ||
		len(r.view.added) != 0 || len(roots) != len(owner.roots) {
		return false, nil
	}
	for i := range roots {
		if !bytes.Equal(roots[i], owner.roots[i]) {
			return false, nil
		}
	}
	return true, nil
}

// closeNative closes a healthy candidate whose block the native owner reset,
// abandoned or moved away from. Its tentative additions are discarded. Every
// participating store must be committed (empty journal). A failed or recovered
// owner cannot take this path.
func (r *registrationCandidate) closeNative() error {
	c := r.view.parent
	if !c.mut.TryLock() {
		return ErrExecutionBusy
	}
	defer c.mut.Unlock()
	owner := r.writer.boundary
	owner.mut.Lock()
	defer owner.mut.Unlock()
	if owner.failure != nil {
		return owner.failure
	}
	if owner.running {
		return ErrExecutionBusy
	}
	if owner.recovered {
		return errInvalidMetaContext
	}
	for _, store := range owner.stores {
		if store.JournalLen() != 0 {
			return ErrUncommittedState
		}
	}
	owner.closed, owner.outputs = true, nil
	if c.active == r.view {
		c.active = nil
	}
	r.view.ready, r.view.added = false, nil
	return nil
}

// invalidateOpen is the fail-closed retirement of a candidate whose discard
// could not complete: the owner's integrity failure is set, so every later
// classification, reuse, close, commit and rebase of this candidate returns it
// and the projection cannot be rebased onto it. A candidate already closed
// refuses on its own and is left as it is. It takes no registry lock and
// never fails.
func (r *registrationCandidate) invalidateOpen(cause error) {
	owner := r.writer.boundary
	owner.mut.Lock()
	defer owner.mut.Unlock()
	if owner.closed || owner.failure != nil {
		return
	}
	owner.failure = errors.Join(ErrExecutionInterrupted, cause)
	owner.outputs = nil
}

// commitNative follows the native owner's successful commit of EVERY
// participating store. It advances the committed projection by exactly this
// candidate's additions and closes the handle; it persists nothing. admitted
// names the committed user-store root the next candidate continues from.
func (r *registrationCandidate) commitNative(admitted *metaRegistryAnchor) (int, error) {
	c := r.view.parent
	if !c.mut.TryLock() {
		return 0, ErrExecutionBusy
	}
	defer c.mut.Unlock()
	owner := r.writer.boundary
	owner.mut.Lock()
	defer owner.mut.Unlock()
	if owner.failure != nil {
		return 0, owner.failure
	}
	if owner.running {
		return 0, ErrExecutionBusy
	}
	if owner.closed || c.active != r.view || !r.view.ready || r.nativeCommitted || !validRegistrationAnchor(admitted) {
		return 0, errInvalidMetaContext
	}
	for _, store := range owner.stores {
		if store.JournalLen() != 0 {
			return 0, ErrUncommittedState
		}
	}
	root, err := owner.stores[0].RootHash()
	if err != nil {
		return 0, err
	}
	if !bytes.Equal(root, admitted.root) {
		return 0, errInvalidMetaContext
	}
	added := len(r.view.added)
	for id := range r.view.added {
		c.members[id] = struct{}{}
	}
	owner.closed, owner.outputs = true, nil
	r.nativeCommitted, r.committedRoot = true, bytes.Clone(root)
	c.anchor = copyRegistryAnchor(admitted)
	r.view.after = copyRegistryAnchor(admitted)
	c.active, r.view.ready, r.view.added = nil, false, nil
	return added, nil
}

// classifyOwn answers from this candidate's own selected identity. It is the
// same memory-only read as WithTokenClassification, for the native built-in
// dispatch of the store this candidate is bound to.
func (r *registrationCandidate) classifyOwn(tokenID []byte) (bool, error) {
	if !r.view.parent.mut.TryRLock() {
		return false, ErrExecutionBusy
	}
	defer r.view.parent.mut.RUnlock()
	return r.view.classifyLocked(r.view.after.candidateHash, tokenID)
}

func (r *registrationCandidate) registerTokenForIntent(records *registrationRecords,
	id, digest, manager []byte, create func(state.AccountsAdapter) ([]byte, *vmcommon.VMOutput, error), guards ...registrationGuard) error {
	return r.register(func(creator func(state.AccountsAdapter) ([]byte, *vmcommon.VMOutput, error)) error {
		return r.writer.registerTokenForIntent(records, id, digest, manager, creator, guards...)
	}, create)
}

func (r *registrationCandidate) registerTokenForIntentOwned(operation *rollbackOperation, records *registrationRecords,
	id, digest, manager []byte, create func(state.AccountsAdapter) ([]byte, *vmcommon.VMOutput, error), guard registrationGuard) (*vmcommon.VMOutput, error) {
	var output *vmcommon.VMOutput
	err := operation.withWrite(r.writer.boundary, r.writer.state.accounts, func() error {
		if operation.registrationCandidate != r || operation.registrationID != "" {
			return errInvalidMetaContext
		}
		var added string
		write, err := r.writer.prepareRegistrationForIntent(records, id, digest, manager,
			func(accounts state.AccountsAdapter) ([]byte, *vmcommon.VMOutput, error) {
				token, out, err := create(accounts)
				added = string(token)
				return bytes.Clone(token), out, err
			}, guard)
		if err != nil {
			return err
		}
		output, err = write()
		if err == nil {
			operation.registrationID = added
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return output, nil
}

// Keep the candidate lock across the original snapshot, its final verdict and
// the tentative view update. Commit and canonical projection stay separate.
func (r *registrationCandidate) executeRegistrationOwned(execute func(*rollbackOperation) ([]*vmcommon.VMOutput, error)) error {
	if !r.view.parent.mut.TryLock() {
		return ErrExecutionBusy
	}
	defer r.view.parent.mut.Unlock()
	if !r.activeNativeView() {
		return errInvalidMetaContext
	}
	var completed *rollbackOperation
	err := r.writer.boundary.executeOwned(func(operation *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		operation.registrationCandidate = r
		completed = operation
		// The original's native SC processing runs inside this operation,
		// under the exclusive hold of the registry taken above. Its account
		// deletion guard reads through that hold (WithDRWAAccountProtection).
		r.setExclusive(operation)
		defer r.setExclusive(nil)
		return execute(operation)
	})
	if err == nil && completed.registrationID != "" {
		r.view.added[completed.registrationID] = struct{}{}
	}
	return err
}

func (r *registrationCandidate) activeNativeView() bool {
	return r.view.parent.active == r.view && r.view.ready && !r.nativeCommitted &&
		r.view.material != nil && r.view.material.owner == r.writer.boundary
}

// register holds the existing view lock over the COMPLETE selected native
// operation. In the intent path, record consumption can fail after creation;
// no memory delta is published until records, token, membership and count all
// succeed inside the unchanged T19 journal. There is no nested Execute here.
func (r *registrationCandidate) register(
	operation func(func(state.AccountsAdapter) ([]byte, *vmcommon.VMOutput, error)) error,
	create func(state.AccountsAdapter) ([]byte, *vmcommon.VMOutput, error)) error {
	if create == nil {
		return ErrInvalidOperation
	}
	if !r.view.parent.mut.TryLock() {
		return ErrExecutionBusy
	}
	defer r.view.parent.mut.Unlock()
	var added []byte
	err := operation(func(accounts state.AccountsAdapter) ([]byte, *vmcommon.VMOutput, error) {
		id, out, err := create(accounts)
		// The writer and view each own their identifier bytes. A creator's
		// retained slice must not change either identity after return.
		added = bytes.Clone(id)
		return bytes.Clone(added), out, err
	})
	if err != nil {
		return err
	}
	// No fallible action follows publication. The existing view mutex hides
	// the interval between the native journal write and this memory delta.
	r.view.added[string(added)] = struct{}{}
	return nil
}

func (r *registrationCandidate) classify(candidateHash, tokenID []byte) (bool, error) {
	// A native creator can reenter classification; never deadlock on its own
	// registration lock or expose a partially written registration as absence.
	if !r.view.parent.mut.TryRLock() {
		return false, ErrExecutionBusy
	}
	defer r.view.parent.mut.RUnlock()
	return r.view.classifyLocked(candidateHash, tokenID)
}

// WithTokenClassification carries the existing view's read dependency through
// actual native System-SC execution. It exposes no membership setter or account
// handle. Admission of this private candidate remains the native owner's duty;
// capturing its selected identity does not establish canonical authority.
func (r *registrationCandidate) WithTokenClassification(accounts state.AccountsAdapter, tokenID []byte,
	execute func(bool) (*vmcommon.VMOutput, error)) (*vmcommon.VMOutput, error) {
	if r == nil || r.writer == nil || r.view == nil || accounts != r.writer.state.accounts || execute == nil {
		return nil, errInvalidMetaContext
	}
	if !r.view.parent.mut.TryRLock() {
		return nil, vm.NewDRWAClassificationUnavailable(ErrExecutionBusy)
	}
	defer r.view.parent.mut.RUnlock()
	regulated, err := r.view.classifyLocked(r.view.after.candidateHash, tokenID)
	if err != nil {
		return nil, err
	}
	return execute(regulated)
}

// HasDRWANativeRegistration reads the immutable association written by the
// atomic DRWARegisterToken path. It is used only when the current projection
// has not yet published that token, before a phase-ACK driver is entered.
// Absence is ordinary; malformed present lineage and read failures are errors.
func (r *registrationCandidate) HasDRWANativeRegistration(accounts state.AccountsAdapter, tokenID []byte) (bool, error) {
	if r == nil || r.writer == nil || r.view == nil || accounts != r.writer.state.accounts {
		return false, errInvalidMetaContext
	}
	if !vmcommon.ValidateToken(tokenID) {
		return false, nil
	}
	if !r.view.parent.mut.TryRLock() {
		return false, vm.NewDRWAClassificationUnavailable(ErrExecutionBusy)
	}
	defer r.view.parent.mut.RUnlock()
	if r.view.parent.active != r.view || r.view.material == nil {
		return false, errInvalidMetaContext
	}
	r.view.material.owner.mut.Lock()
	defer r.view.material.owner.mut.Unlock()
	if err := r.view.checkReadDependencyLocked(r.view.after.candidateHash); err != nil {
		return false, err
	}
	if r.ingress == nil {
		return false, nil
	}
	records, err := newRegistrationRecords(accounts, r.ingress.args.Marshaller, r.ingress.args.Hasher, r.ingress.args.RecordBytes)
	if err != nil {
		return false, err
	}
	account, err := records.state.systemAccount()
	if err != nil {
		return false, err
	}
	encoded, _, err := account.RetrieveValue(append([]byte(registrationAssociationPrefix), tokenID...))
	if err != nil {
		return false, err
	}
	if len(encoded) == 0 {
		return false, nil
	}
	intent, _, err := records.registeredTokenAccount(account, tokenID, records.intent)
	if err != nil {
		return false, err
	}
	return intent != nil, nil
}

// DRWASelectedTransitionDriver is the VM's read-only admission lookup for a
// programme-wide root operation. Its argument is a transition ID, not a token.
// The installed root source selects the one exact transition; the driver still
// checks its complete selected record before any state change.
func (r *registrationCandidate) DRWASelectedTransitionDriver(accounts state.AccountsAdapter, function string, transition []byte) (bool, bool, error) {
	if r == nil || r.writer == nil || accounts != r.writer.state.accounts {
		return false, false, errInvalidMetaContext
	}
	if r.extensions == nil || r.extensions.selectedDrivers[function] == nil {
		return false, false, nil
	}
	// A token-shaped operand always retains the ordinary token path. A root
	// transition is a fixed-size digest, never a token identifier.
	if len(transition) != common.HashSize || vmcommon.ValidateToken(transition) {
		return true, false, nil
	}
	selected, err := r.extensions.selectedDrivers[function](bytes.Clone(transition))
	return true, selected, err
}

// DRWAOpenEffectToken is the VM's read-only token selector for the two admin
// effect drivers, whose first argument is an effect identifier. It reads the
// committed record under the candidate's dependency and owner locks; absent
// content is ordinary, while malformed present content remains deterministic.
func (r *registrationCandidate) DRWAOpenEffectToken(accounts state.AccountsAdapter, effectID []byte) ([]byte, bool, error) {
	if r == nil || r.writer == nil || r.view == nil || accounts != r.writer.state.accounts {
		return nil, false, errInvalidMetaContext
	}
	if r.drivers == nil || r.drivers.args.Effects == nil {
		return nil, false, nil
	}
	effects := r.drivers.args.Effects
	if effects.codec == nil {
		return nil, false, errInvalidMetaContext
	}
	if len(effectID) != effects.codec.hasher.Size() {
		return nil, false, nil
	}
	if !r.view.parent.mut.TryRLock() {
		return nil, false, vm.NewDRWAClassificationUnavailable(ErrExecutionBusy)
	}
	defer r.view.parent.mut.RUnlock()
	if r.view.parent.active != r.view || r.view.material == nil {
		return nil, false, errInvalidMetaContext
	}
	r.view.material.owner.mut.Lock()
	defer r.view.material.owner.mut.Unlock()
	if err := r.view.checkReadDependencyLocked(r.view.after.candidateHash); err != nil {
		return nil, false, err
	}
	_, open, _, err := effects.load(effectID)
	if err != nil {
		return nil, false, err
	}
	if open == nil {
		return nil, false, nil
	}
	if !vmcommon.ValidateToken(open.TokenID) {
		return nil, false, ErrInvalidAdminEffect
	}
	return bytes.Clone(open.TokenID), true, nil
}

// registryAcknowledger is the part of the metachain half that reads a shard's
// acknowledgement (RegistrationEffectsOwner).
type registryAcknowledger interface {
	Acknowledge(input *vmcommon.ContractCallInput) (*RegistryAcknowledgment, CarrierOutcomeResult, error)
}

// AcknowledgeDRWARegistryDelta is vm.DRWARegistryAcknowledger: the callback of
// a member's delta, read by the installed metachain half inside the native
// call in execution, on the store this candidate owns. A candidate without
// that half reads no acknowledgement.
func (r *registrationCandidate) AcknowledgeDRWARegistryDelta(accounts state.AccountsAdapter, input *vmcommon.ContractCallInput) (uint64, error) {
	if r == nil || r.writer == nil || accounts != r.writer.state.accounts {
		return 0, errInvalidMetaContext
	}
	if r.extensions != nil && input != nil && len(input.Arguments) >= 2 {
		// A callback of another carrier function, named by its second argument.
		if outcome := r.extensions.outcomes[string(input.Arguments[1])]; outcome != nil {
			return outcome(input)
		}
	}
	owner, reads := r.writer.effects.(registryAcknowledger)
	if !reads {
		return 0, ErrInvalidRegistryAcknowledgment
	}
	_, result, err := owner.Acknowledge(input)
	if err != nil {
		return 0, err
	}
	return result.Completion, nil
}

// AcknowledgeDRWAEmergencyRefund uses the same installed outcome reader as
// ordinary callback dispatch. Only the retained original's payer can receive
// unused callback gas. The caller presents no beneficiary argument.
func (r *registrationCandidate) AcknowledgeDRWAEmergencyRefund(accounts state.AccountsAdapter,
	input *vmcommon.ContractCallInput) (uint64, []byte, bool, error) {
	if r == nil || r.writer == nil || accounts != r.writer.state.accounts {
		return 0, nil, false, errInvalidMetaContext
	}
	if input == nil || len(input.Arguments) < 2 ||
		!bytes.Equal(input.Arguments[1], []byte(emergencyHeadCarrierFunction)) ||
		r.extensions == nil || r.extensions.emergencyOutcome == nil {
		return 0, nil, false, nil
	}
	outcome := r.extensions.emergencyOutcome
	if len(input.Arguments) != 5 {
		return 0, nil, true, ErrEmergencyHead
	}
	custody, err := outcome.replication.funding.ReadEmergencyReserve(input.Arguments[4])
	if err != nil || custody == nil || !bytes.Equal(custody.OriginalHash, input.OriginalTxHash) ||
		!bytes.Equal(custody.Payer, input.OriginalCallerAddr) || custody.GasPrice != input.GasPrice {
		return 0, nil, true, keepNodeLocalFault(err, ErrEmergencyHead)
	}
	if len(input.CallerAddr) != len(custody.Payer) {
		return 0, nil, true, ErrEmergencyHead
	}
	shard := uint32(input.CallerAddr[len(input.CallerAddr)-1])
	if shard >= custody.Legs || custody.Settled[shard/8]&(1<<(shard%8)) != 0 {
		return 0, nil, true, ErrEmergencyHead
	}
	completion, err := outcome.Outcome(input)
	if err != nil {
		return 0, nil, true, err
	}
	return completion, bytes.Clone(custody.Payer), true, nil
}

// ForeignDRWARegistryAcknowledgment is vm.DRWAForeignAcknowledgment. A refusal
// is foreign exactly when AcknowledgeDRWARegistryDelta did not take the
// callback as a DRWA one: this candidate does not own the store in execution
// (its first check), it has no acknowledgement reader, or the callback is not
// shaped as a registry acknowledgement of a shard (ParseRegistryAcknowledgment).
// ErrInvalidRegistryAcknowledgment is returned only at those last two points.
// A carrier callback taken by its function name, and a well-formed registry
// acknowledgement, are DRWA callbacks whatever their later refusal.
func (r *registrationCandidate) ForeignDRWARegistryAcknowledgment(accounts state.AccountsAdapter, err error) bool {
	return r == nil || r.writer == nil || accounts != r.writer.state.accounts || errors.Is(err, ErrInvalidRegistryAcknowledgment)
}

// drwaRefusalSentinels are the DRWA sentinel errors that the readers of
// AcknowledgeDRWARegistryDelta return (registry acknowledgement, carrier
// funding, setup phase and seal, bootstrap and activation state, admin
// answer) and the shared execution lifecycle errors. Only these names, never
// their callers' text, enter the drwa-q04 diagnostic.
var drwaRefusalSentinels = []struct {
	err  error
	name string
}{
	{ErrInvalidRegistryAcknowledgment, "ErrInvalidRegistryAcknowledgment"}, {ErrInvalidRegistryDelta, "ErrInvalidRegistryDelta"},
	{ErrRegistrationEffects, "ErrRegistrationEffects"}, {ErrCarrierFunding, "ErrCarrierFunding"},
	{ErrCarrierUnderfunded, "ErrCarrierUnderfunded"}, {ErrSetupDriver, "ErrSetupDriver"}, {ErrSetupOrigin, "ErrSetupOrigin"},
	{ErrLifecycleSeal, "ErrLifecycleSeal"}, {ErrBootstrapState, "ErrBootstrapState"}, {ErrActivationState, "ErrActivationState"},
	{ErrInvalidAdminEffect, "ErrInvalidAdminEffect"}, {ErrAdminEffectNotOpen, "ErrAdminEffectNotOpen"},
	{ErrExecutionClosed, "ErrExecutionClosed"}, {ErrExecutionBusy, "ErrExecutionBusy"}, {ErrInvalidOperation, "ErrInvalidOperation"},
	{ErrUncommittedState, "ErrUncommittedState"}, {ErrExecutionInterrupted, "ErrExecutionInterrupted"},
	{errInvalidMetaContext, "errInvalidMetaContext"},
}

// DRWARefusalSentinel is vm.DRWAForeignAcknowledgment: the name of err when
// err is, by identity, one of drwaRefusalSentinels.
func (r *registrationCandidate) DRWARefusalSentinel(err error) (string, bool) {
	for _, sentinel := range drwaRefusalSentinels {
		if err == sentinel.err {
			return sentinel.name, true
		}
	}
	return "", false
}

// IsDRWARegistrationDriver is vm.DRWARegistrationDriver: the names of the
// driver operations, when this node has them installed.
func (r *registrationCandidate) IsDRWARegistrationDriver(function string) bool {
	if r == nil {
		return false
	}
	if r.drivers != nil && IsRegistrationDriver(function) {
		return true
	}
	return r.extensions != nil && r.extensions.drivers[function] != nil
}

// DriveDRWARegistration is vm.DRWARegistrationDriver: one driver operation,
// run by the installed owners inside the native call in execution, on the
// store this candidate owns.
func (r *registrationCandidate) DriveDRWARegistration(accounts state.AccountsAdapter, input *vmcommon.ContractCallInput,
	available uint64) (*vmcommon.VMOutput, uint64, error) {
	if r == nil || r.writer == nil || input == nil || accounts != r.writer.state.accounts {
		return nil, 0, errInvalidMetaContext
	}
	if r.drivers != nil && IsRegistrationDriver(input.Function) {
		return r.drivers.Drive(input, available)
	}
	if r.extensions != nil {
		if operation := r.extensions.drivers[input.Function]; operation != nil {
			return operation(input, available)
		}
	}
	return nil, 0, errInvalidMetaContext
}

// commit releases only the existing containment owner's native receipt. The
// old handle closes; this does not manufacture the next authoritative anchor or
// publish the execution-shard projection with an obsolete metachain root.
// The finalizer must subsequently supply independently admitted native context
// to commitProjection. Local persistence does not establish that authority.
func (r *registrationCandidate) commit() ([][]byte, []*vmcommon.VMOutput, error) {
	if !r.view.parent.mut.TryLock() {
		return nil, nil, ErrExecutionBusy
	}
	defer r.view.parent.mut.Unlock()
	roots, outputs, err := r.writer.boundary.Commit()
	if err != nil {
		return nil, nil, err
	}
	// The user/registry store is first; other native roots remain in the receipt.
	r.nativeCommitted = true
	r.committedRoot = bytes.Clone(roots[0])
	return roots, outputs, nil
}

// commitProjection applies only this candidate's successful additions, after
// native persistence AND the finalizer's independently admitted anchor. This
// field comparison is not canonical context admission. No metadata/version is
// invented at commit, no full registry copy is made, and no output is released
// a second time. Native finalizer/factory installation is still outstanding.
func (r *registrationCandidate) commitProjection(admitted *metaRegistryAnchor) (*committedRegistry, error) {
	c := r.view.parent
	if !c.mut.TryLock() {
		return nil, ErrExecutionBusy
	}
	defer c.mut.Unlock()
	if c.active != r.view || !r.nativeCommitted || !validRegistrationAnchor(admitted) ||
		!bytes.Equal(admitted.root, r.committedRoot) {
		return nil, errInvalidMetaContext
	}
	for id := range r.view.added {
		c.members[id] = struct{}{}
	}
	c.anchor = copyRegistryAnchor(admitted)
	r.view.after = copyRegistryAnchor(admitted)
	c.active, r.view.ready, r.view.added = nil, false, nil
	return c, nil
}

func validRegistrationAnchor(a *metaRegistryAnchor) bool {
	return a != nil && len(a.candidateHash) != 0 && len(a.metaHash) != 0 && len(a.executedHash) != 0 && len(a.root) != 0
}

// beginRegistration reuses this committed projection without enumerating its
// members. The native owner must establish the selected candidate's authority
// and ancestry independently. A later tip may retain the same LastExecutionResult;
// its exact execution identity/root must still match the committed projection.
func (c *committedRegistry) beginRegistration(accounts state.AccountsAdapter, coordinator sharding.Coordinator,
	maxEver uint64, before, selected *metaRegistryAnchor, participating ...state.AccountsAdapter) (*registrationCandidate, error) {
	if c == nil {
		return nil, errInvalidMetaContext
	}
	if !c.mut.TryLock() {
		return nil, ErrExecutionBusy
	}
	defer c.mut.Unlock()
	if c.active != nil || c.members == nil || uint64(len(c.members)) > maxEver ||
		!validRegistrationAnchor(before) || !validRegistrationAnchor(selected) || !sameRegistryAnchor(&c.anchor, before) ||
		!bytes.Equal(selected.root, c.anchor.root) || !bytes.Equal(selected.executedHash, c.anchor.executedHash) ||
		selected.nonce != c.anchor.nonce || selected.round != c.anchor.round || selected.epoch != c.anchor.epoch {
		return nil, errInvalidMetaContext
	}
	writer, owner, err := NewRegistryRegistration(accounts, coordinator, maxEver, participating...)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(owner.roots[0], c.anchor.root) {
		return nil, errInvalidMetaContext
	}
	return attachRegistrationCandidate(writer, owner, c, selected), nil
}

// discard detaches an aborted/recovered candidate only after native containment
// is closed with every participating store at its original root. A successful
// commit cannot take this path.
// The committed map/anchor never acquired this candidate's tentative additions.
func (r *registrationCandidate) discard() (*committedRegistry, error) {
	c := r.view.parent
	if !c.mut.TryLock() {
		return nil, ErrExecutionBusy
	}
	defer c.mut.Unlock()
	if c.active != r.view || r.nativeCommitted {
		return nil, errInvalidMetaContext
	}
	r.writer.boundary.mut.Lock()
	failed, closed := r.writer.boundary.failure, r.writer.boundary.closed
	r.writer.boundary.mut.Unlock()
	if failed != nil {
		return nil, failed
	}
	if !closed {
		return nil, ErrUncommittedState
	}
	for i, store := range r.writer.boundary.stores {
		if store.JournalLen() != 0 {
			return nil, ErrUncommittedState
		}
		root, err := store.RootHash()
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(root, r.writer.boundary.roots[i]) {
			return nil, errInvalidMetaContext
		}
	}
	c.active, r.view.ready, r.view.added = nil, false, nil
	return c, nil
}

func (r *registrationCandidate) abort() error {
	if !r.view.parent.mut.TryLock() {
		return ErrExecutionBusy
	}
	defer r.view.parent.mut.Unlock()
	return r.view.material.abort()
}

func (r *registrationCandidate) recover() error {
	if !r.view.parent.mut.TryLock() {
		return ErrExecutionBusy
	}
	defer r.view.parent.mut.Unlock()
	return r.writer.boundary.Recover()
}

// WithDRWAAccountProtection retains the existing candidate read dependency
// through native deletion. It supplies no canonical/genesis authority and
// never creates a nested Execute or owns another journal.
func (r *registrationCandidate) WithDRWAAccountProtection(accounts state.AccountsAdapter, execute func() error) error {
	if r == nil || r.writer == nil || r.view == nil || r.view.parent == nil || accounts != r.writer.state.accounts || execute == nil {
		return errInvalidMetaContext
	}
	v := r.view
	c := v.parent
	if !c.mut.TryRLock() {
		// A lease-bound operation of this candidate holds the registry
		// exclusively for the whole native SC processing of its original
		// (executeRegistrationOwned), and the native SC processor asks for
		// this guard inside it, after every successful VM output
		// (scProcessor.deleteAccounts, an empty batch included). That
		// exclusive hold is the read dependency this guard takes: the
		// deletion runs under it, inside that operation, after every check
		// below. Any other holder of the registry is refused as before.
		operation := r.exclusiveOperation()
		if operation == nil {
			return ErrExecutionBusy
		}
		return operation.withExclusiveRead(r.writer.boundary, accounts, func() error {
			return r.protectAccounts(accounts, execute)
		})
	}
	defer c.mut.RUnlock()
	return r.protectAccounts(accounts, execute)
}

func (r *registrationCandidate) setExclusive(operation *rollbackOperation) {
	r.writer.boundary.mut.Lock()
	r.exclusive = operation
	r.writer.boundary.mut.Unlock()
}

func (r *registrationCandidate) exclusiveOperation() *rollbackOperation {
	if r.writer.boundary == nil {
		return nil
	}
	r.writer.boundary.mut.Lock()
	defer r.writer.boundary.mut.Unlock()
	return r.exclusive
}

// protectAccounts is called with the registry held: read here, or exclusively
// by this candidate's own lease-bound operation in progress.
func (r *registrationCandidate) protectAccounts(accounts state.AccountsAdapter, execute func() error) error {
	v := r.view
	c := v.parent
	if c.active != v || v.material == nil || v.material.owner != r.writer.boundary || v.material.state.accounts != accounts {
		return errInvalidMetaContext
	}
	v.material.owner.mut.Lock()
	err := v.checkReadDependencyLocked(v.after.candidateHash)
	v.material.owner.mut.Unlock()
	if err != nil {
		return err
	}
	return execute()
}

// registrationNativeLease authenticates native ORIGINAL-transaction input and
// lifetime only. It is not a programme appointment, G6 locator, certificate or
// funding provider. Prepared call bytes come only from native SC preparation.
type registrationNativeLease struct {
	mut           sync.Mutex
	candidate     *registrationCandidate
	binding       *registrationNativeExecution
	operation     *rollbackOperation
	context       *HeaderTimeContext
	original      *nativeTx.Transaction
	frozen        *nativeTx.Transaction
	encoded, hash []byte
	source        nativeValidation.NativeValidationSource
	prepared      *vmcommon.ContractCallInput
	active        atomic.Bool
	verified      bool
}

func (l *registrationNativeLease) IsInterfaceNil() bool { return l == nil }

// WithDRWANativeCall uses the SAME candidate, native header capability and
// original journal. It never commits, recomputes native gas or releases a VM
// output independently of the enclosing native SC operation.
func (r *registrationCandidate) WithDRWANativeCall(tx data.TransactionHandler, validation any, accounts state.AccountsAdapter,
	physical vmcommon.VMExecutionHandler, execute func(vm.DRWANativeCallLease) (vmcommon.ReturnCode, error)) (vmcommon.ReturnCode, error) {
	if r == nil || r.writer == nil || r.writer.state == nil || r.writer.boundary == nil || r.view == nil || r.view.parent == nil || r.native == nil || execute == nil {
		return vmcommon.ExecutionFailed, vm.DRWAConfigFault("WithDRWANativeCall")
	}
	binding := r.native
	original, ok := tx.(*nativeTx.Transaction)
	if !ok || original == nil || accounts != r.writer.state.accounts || check.IfNil(physical) || physical != binding.physical || check.IfNil(binding.headers) || binding.headers.GetAccountsAdapter() != accounts || check.IfNil(binding.source.ProtoMarshalizer) || check.IfNil(binding.source.Hasher) || check.IfNil(binding.source.ArgsParser) || check.IfNil(binding.source.EnableEpochsHandler) {
		return vmcommon.ExecutionFailed, vm.DRWAConfigFault("WithDRWANativeCall")
	}
	if requested, _, _ := bytes.Cut(original.Data, []byte{'@'}); nativeValidation.RequiresDRWANativeValidationReceipt(original) &&
		!r.admitsReserved(string(requested)) {
		// A registration is admitted only on a node with the registration
		// ingress installed, a bootstrap intent only when that ingress has
		// the intent's price.
		return r.rejectUnadmittedNativeRegistration()
	}
	// No relay/SCR/callback positive is inferred from a selected sender address.
	if common.IsRelayedTxV3(original) || len(original.RelayerAddr) != 0 {
		// Refused as before (owner decision 70), in the form of a request
		// this node does not admit: no lease, no journal, the not-executable
		// result. A relayed original is a failed transaction at its
		// destination, never a processing error of its miniblock (DEFECTS 24a).
		return r.rejectUnadmittedNativeRegistration()
	}
	// Construction C of DEFECTS item 25 (owner decision 80: "Approve C as a
	// conditional engineering direction, not as acceptance. Keep the
	// receipt-transport decision open."): every node checks, at execution and
	// under the execution epoch's flag, the signatures of exactly the bytes
	// it holds. The interception's receipt (validation) is not consulted for
	// the outcome, so a node that pooled the original without one decides as
	// every other node does. The receipt's transport is untouched.
	source := binding.source
	if err := source.CheckCompleteForLeaseAuthentication(); err != nil {
		// The node's own validation source lacks a provider: a fault of the
		// node, not of the transaction. The factory forms the source from
		// the node's own components (configureNativeValidationSource).
		return vmcommon.ExecutionFailed, vm.DRWAConfigFault("WithDRWANativeCall", err)
	}
	source.EnableSignedTxWithHash = source.EnableEpochsHandler.IsFlagEnabled(common.TransactionSignedWithTxHashFlag)
	authenticated, err := nativeValidation.AuthenticateLeaseOriginal(source, original)
	if err != nil || authenticated == nil || authenticated.Relayed() {
		// A property of the transaction's bytes: a denial, never the
		// execution fault (owner decision 77, rule A).
		return r.rejectUnadmittedNativeRegistration()
	}
	encoded, err := source.ProtoMarshalizer.Marshal(original)
	if err != nil {
		return vmcommon.ExecutionFailed, vm.DRWAKeepClass(err, err)
	}
	hash := authenticated.Hash()
	frozen := &nativeTx.Transaction{}
	if err = source.ProtoMarshalizer.Unmarshal(frozen, encoded); err != nil {
		return vmcommon.ExecutionFailed, vm.DRWAKeepClass(err, err)
	}
	context, err := binding.headers.EvaluatedHeaderTimeContext()
	if errors.Is(err, ErrHeaderTimeBeforeEnforcement) {
		// The block in evaluation is before DRWA enforcement: the request is
		// one this node does not admit in that block - no lease, no journal,
		// the not-executable result - and never a processing error of its
		// miniblock (DEFECTS item 28, owner decision 77 rule A). The source
		// gives this answer only while that block's evaluation is live on an
		// open hook; after its end, after the next begin, on a closed hook
		// and for an enforced block whose evaluation ended or was invalidated
		// the answer is the plain inactive one and stays the fault below.
		// Known exception (measured by Lane T): a raw header installation by
		// another owner while that evaluation is live does not clear it, so
		// a call made in that window is this denial, not a fault.
		return r.rejectUnadmittedNativeRegistration()
	}
	if err != nil {
		return vmcommon.ExecutionFailed, vm.DRWAConfigFault("WithDRWANativeCall", err)
	}
	function, _, _ := bytes.Cut(frozen.Data, []byte{'@'})
	run := r.writer.boundary.executeOwned
	if vm.IsDRWALeaseOperation(string(function)) {
		// Every lease-bound operation writes the store's records exclusively.
		run = r.executeRegistrationOwned
	} else {
		if !r.view.parent.mut.TryRLock() {
			return vmcommon.ExecutionFailed, ErrExecutionBusy
		}
		defer r.view.parent.mut.RUnlock()
		if !r.activeNativeView() {
			return vmcommon.ExecutionFailed, vm.DRWAContextChanged(nil)
		}
	}
	code := vmcommon.ExecutionFailed
	receiptDenied := false
	err = run(func(operation *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		_, inner := withHeaderTime(binding.headers, context, func() (*vmcommon.VMOutput, error) {
			lease := &registrationNativeLease{candidate: r, binding: binding, operation: operation, context: context, original: original, frozen: frozen, encoded: bytes.Clone(encoded), hash: bytes.Clone(hash), source: source}
			lease.active.Store(true)
			defer lease.active.Store(false)
			admitted, preflightErr := lease.checkNativeReceiptAdmission()
			if preflightErr != nil {
				return nil, preflightErr
			}
			if !admitted {
				receiptDenied = true
				code = vmcommon.UserError
				return nil, nil
			}
			var failure error
			code, failure = execute(lease)
			return nil, failure
		})
		if inner == nil && code != vmcommon.Ok && operation.registrationCandidate == r {
			inner = operation.withWrite(r.writer.boundary, accounts, func() error {
				if operation.registrationID != "" {
					return vm.DRWAConfigFault("invariant: WithDRWANativeCall")
				}
				return nil
			})
		}
		return nil, inner
	})
	if err != nil {
		if r.writer.boundary.failure != nil || errors.Is(err, ErrExecutionBusy) ||
			errors.Is(err, errInvalidMetaContext) || errors.Is(err, ErrInactiveHeaderTime) {
			return vmcommon.ExecutionFailed, vm.DRWAContextChanged(err)
		}
		return vmcommon.ExecutionFailed, vm.DRWAKeepClass(err, err)
	}
	if receiptDenied {
		return code, process.ErrTransactionNotExecutable
	}
	return code, nil
}

// rejectUnadmittedNativeRegistration checks the actual installed owner before
// denying the reserved registration requests. It opens no journal or lease.
func (r *registrationCandidate) rejectUnadmittedNativeRegistration() (vmcommon.ReturnCode, error) {
	if !r.view.parent.mut.TryRLock() {
		return vmcommon.ExecutionFailed, vm.DRWAContextChanged(ErrExecutionBusy)
	}
	defer r.view.parent.mut.RUnlock()
	if !r.activeNativeView() {
		return vmcommon.ExecutionFailed, vm.DRWAContextChanged(nil)
	}
	if err := r.DRWAExecutionError(); err != nil {
		return vmcommon.ExecutionFailed, vm.DRWALocalRecordFault("rejectUnadmittedNativeRegistration", err)
	}
	return vmcommon.UserError, process.ErrTransactionNotExecutable
}

// Called under the lease mutex. withWrite reuses the private original-operation
// liveness/ownership/sticky-failure checks; this callback performs no state write.
func (l *registrationNativeLease) check(execute func() error) error {
	if l == nil || !l.active.Load() || l.candidate == nil || l.binding == nil || l.operation == nil {
		return vm.DRWAContextChanged(nil)
	}
	r := l.candidate
	return l.operation.withWrite(r.writer.boundary, r.writer.state.accounts, func() error {
		if !l.active.Load() || r.native != l.binding || r.view.parent.active != r.view || !r.view.ready {
			return vm.DRWAContextChanged(nil)
		}
		current, err := l.binding.headers.EvaluatedHeaderTimeContext()
		if err != nil {
			return err
		}
		if current != l.context {
			return ErrInactiveHeaderTime
		}
		if _, err = l.context.Milliseconds(); err != nil {
			return err
		}
		if l.source.EnableEpochsHandler.IsFlagEnabled(common.TransactionSignedWithTxHashFlag) != l.source.EnableSignedTxWithHash {
			return vm.DRWAContextChanged(nil)
		}
		raw, err := l.source.ProtoMarshalizer.Marshal(l.original)
		if err != nil {
			return err
		}
		if !bytes.Equal(raw, l.encoded) {
			return vm.DRWAContextChanged(nil)
		}
		return execute()
	})
}

func (l *registrationNativeLease) VerifyTransaction(tx data.TransactionHandler, accounts state.AccountsAdapter, sender, destination state.UserAccountHandler) error {
	if l == nil {
		return vm.DRWAConfigFault("VerifyTransaction")
	}
	l.mut.Lock()
	defer l.mut.Unlock()
	return l.check(func() error {
		if l.verified || tx != l.original || accounts != l.candidate.writer.state.accounts || check.IfNil(destination) || !bytes.Equal(destination.AddressBytes(), l.frozen.RcvAddr) {
			return vm.DRWAConfigFault("invariant: VerifyTransaction")
		}
		local := l.source.Coordinator.ComputeId(l.frozen.SndAddr) == l.source.Coordinator.SelfId()
		if local {
			if check.IfNil(sender) || !bytes.Equal(sender.AddressBytes(), l.frozen.SndAddr) {
				return vm.DRWAConfigFault("invariant: VerifyTransaction")
			}
		} else if !check.IfNil(sender) {
			return vm.DRWAConfigFault("invariant: VerifyTransaction")
		}
		// Address equality is a locus check only: the sealed native crypto receipt
		// already authenticated the ORIGINAL EOA, with the factory-owned providers.
		l.verified = true
		return nil
	})
}

func (l *registrationNativeLease) BindCall(input *vmcommon.ContractCallInput) error {
	if l == nil {
		return vm.DRWAConfigFault("BindCall")
	}
	l.mut.Lock()
	defer l.mut.Unlock()
	return l.check(func() error {
		if !l.verified || l.prepared != nil || input == nil || input.CallValue == nil || input.CallType != vmData.DirectCall || len(input.RelayerAddr) != 0 || len(input.ESDTTransfers) != 0 || input.GasLocked != 0 || input.ReturnCallAfterError || input.AllowInitFunction {
			return vm.DRWAConfigFault("invariant: BindCall")
		}
		tx := l.frozen
		if !bytes.Equal(input.CallerAddr, tx.SndAddr) || (len(input.OriginalCallerAddr) != 0 && !bytes.Equal(input.OriginalCallerAddr, tx.SndAddr)) || !bytes.Equal(input.RecipientAddr, tx.RcvAddr) || input.CallValue.Cmp(tx.Value) != 0 || input.GasPrice != tx.GasPrice || !bytes.Equal(input.TxGuardian, tx.GuardianAddr) || !bytes.Equal(input.CurrentTxHash, l.hash) || !bytes.Equal(input.OriginalTxHash, l.hash) || !bytes.Equal(input.PrevTxHash, l.hash) {
			return vm.DRWAConfigFault("BindCall")
		}
		if a := input.AsyncArguments; a != nil && (len(a.CallID) != 0 || len(a.CallerCallID) != 0 || len(a.CallbackAsyncInitiatorCallID) != 0 || a.GasAccumulated != 0) {
			return vm.DRWAConfigFault("invariant: BindCall")
		}
		function, arguments, err := l.source.ArgsParser.ParseCallData(string(tx.Data))
		if err != nil {
			return err
		}
		if function != input.Function || len(arguments) != len(input.Arguments) {
			return vm.DRWAConfigFault("invariant: BindCall")
		}
		for i := range arguments {
			if !bytes.Equal(arguments[i], input.Arguments[i]) {
				return vm.DRWAConfigFault("invariant: BindCall")
			}
		}
		// Native origin and prepared bytes alone cannot enable DRWA ingress: a
		// registration is bound only on a node with the registration ingress
		// installed (its verifier checks the admission before the token is
		// created), and the bootstrap intent has no admitted ingress.
		if vm.IsDRWALeaseOperation(input.Function) && !l.candidate.admitsReserved(input.Function) {
			return vm.DRWAConfigFault("invariant: BindCall")
		}
		// Ownership of this independent copy transferred from physical SystemVM's
		// prepared-call binding. VerifyCall never accepts its own expected bytes.
		l.prepared = input
		return nil
	})
}

func (l *registrationNativeLease) VerifyCall(input *vmcommon.ContractCallInput) error {
	if l == nil {
		return vm.DRWAConfigFault("VerifyCall")
	}
	l.mut.Lock()
	defer l.mut.Unlock()
	return l.check(func() error {
		if !l.verified || l.prepared == nil || !reflect.DeepEqual(l.prepared, input) {
			return vm.DRWAContextChanged(nil)
		}
		return nil
	})
}

// DRWARegistration is vm.DRWARegistrationLease: the request of the
// registration call this lease verified, derived by the node's registration
// ingress inside the lease's operation.
func (l *registrationNativeLease) DRWARegistration(input *vmcommon.ContractCallInput) (*vm.DRWARegistrationRequest, error) {
	if l == nil {
		return nil, vm.DRWAConfigFault("DRWARegistration")
	}
	l.mut.Lock()
	defer l.mut.Unlock()
	err := l.check(func() error {
		if !l.verified || l.prepared == nil || !reflect.DeepEqual(l.prepared, input) || l.candidate.ingress == nil {
			return vm.DRWAContextChanged(nil)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err = l.verifyNativeMetaInitialPlane(); err != nil {
		return nil, err
	}
	// The request is derived and checked read-only after the lease's own
	// check has released the operation, still under the lease's lock: a
	// refused registration leaves the operation as it was, so the call ends
	// as an ordinary denial (DEFECTS item 24).
	return l.candidate.ingress.request(l, input)
}

// admitsReserved says whether this node admits a reserved registration
// request: the registration with the ingress installed, the bootstrap intent
// when that ingress also has the intent's price.
func (r *registrationCandidate) admitsReserved(function string) bool {
	if r == nil {
		return false
	}
	switch function {
	case vm.DRWARegistrationFunction:
		return r.ingress != nil
	case vm.DRWABootstrapIntentFunction:
		return r.ingress != nil && r.ingress.args.IntentGas != 0
	}
	// Any other lease-bound operation: only when registered on this node.
	return r.operations != nil && r.operations.run[function] != nil
}

// RetainDRWABootstrapIntent is vm.DRWABootstrapIntentLease: the bootstrap
// intent of the call this lease verified, checked and retained by the node's
// ingress inside the lease's operation.
func (l *registrationNativeLease) RetainDRWABootstrapIntent(input *vmcommon.ContractCallInput) (uint64, error) {
	if l == nil {
		return 0, vm.DRWAConfigFault("RetainDRWABootstrapIntent")
	}
	l.mut.Lock()
	defer l.mut.Unlock()
	err := l.check(func() error {
		if !l.verified || l.prepared == nil || !reflect.DeepEqual(l.prepared, input) || !l.candidate.admitsReserved(vm.DRWABootstrapIntentFunction) {
			return vm.DRWAContextChanged(nil)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	if err = l.verifyNativeMetaInitialPlane(); err != nil {
		return 0, err
	}
	// The retention takes the operation's write itself, so it runs after the
	// lease's own check has released it, still under the lease's lock.
	return l.candidate.ingress.intent(l, input)
}
