package drwa

import (
	"bytes"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// ErrHolderDecisionAdmission is the refusal of the F07 admission predicate. A
// refusal writes nothing.
var ErrHolderDecisionAdmission = errors.New("DRWA holder decision is not admitted")

// HolderDecisionClass names one of the two positive holder record classes F07
// admits: Part A 4.4 (EligibilityDecision) and 4.5 (FinancialCrimeDecision).
type HolderDecisionClass string

const (
	// HolderEligibilityDecision is Part A 4.4's record.
	HolderEligibilityDecision HolderDecisionClass = "EligibilityDecision"
	// HolderFinancialCrimeDecision is Part A 4.5's record.
	HolderFinancialCrimeDecision HolderDecisionClass = "FinancialCrimeDecision"
)

// HolderDecisionKeyPrefix begins the logical record key of a holder decision
// in the pending/final namespaces (Part A 6.1). EXPERIMENTAL, as the other
// protected layouts are, until Part B fixes the formats; the writer's record
// class registers this prefix with the finality import.
const HolderDecisionKeyPrefix = "DRWA@holderDecision@experimental1@"

// HolderDecisionKey is the one definition of a holder decision's logical
// record key: the prefix and the frame (class, token, holder). Part A L5208:
// "At most one live pending successor is permitted per logical record key".
// The predicate derives the key itself, so a record cannot be filed under the
// key of another class, token or holder.
func HolderDecisionKey(class HolderDecisionClass, token, holder []byte) ([]byte, error) {
	if !knownHolderDecisionClass(class) || !vmcommon.ValidateToken(token) || len(holder) != len(core.SystemAccountAddress) {
		return nil, ErrHolderDecisionAdmission
	}
	// The native Batch encoding of byte fields; its error, if any, is returned.
	framed, err := batch.New([]byte(class), token, holder).Marshal()
	return append([]byte(HolderDecisionKeyPrefix), framed...), err
}

func knownHolderDecisionClass(class HolderDecisionClass) bool {
	return class == HolderEligibilityDecision || class == HolderFinancialCrimeDecision
}

// HolderDecisionRequest is what the writer's record class has decoded from a
// submitted decision. The schema of Body and Certificate is the writer's
// (SP2-42; T23/DECISIONS); the predicate passes them, unread, to the typed
// inputs that own their meaning.
type HolderDecisionRequest struct {
	Class    HolderDecisionClass
	Token    []byte
	Holder   []byte
	CEBEpoch uint64
	Version  uint64
	// Predecessor is the commitment of the current final head of the record
	// key (pendingFinalRecords.final), empty when the key has none.
	Predecessor []byte
	Body        []byte
	Certificate []byte
}

// HolderDecisionView is what the predicate established, inside one native
// call, for an admitted request. It is not a capability: a consumer that
// writes must write inside the same call.
type HolderDecisionView struct {
	Class          HolderDecisionClass
	Token, Holder  []byte
	Key            []byte
	CEBEpoch       uint64
	CEBHash        []byte
	DependencyHash []byte
	Activation     string
	Lifecycle      string
	Version        uint64
	Predecessor    []byte
	// Private native authority observation; not caller-provided admission
	// or canonical origin evidence. Only the actual holder writer sets it.
	verifiedAuthority *nativeHolderVerifiedAuthority
}

func (v HolderDecisionView) clone() HolderDecisionView {
	v.Token, v.Holder, v.Key = bytes.Clone(v.Token), bytes.Clone(v.Holder), bytes.Clone(v.Key)
	v.CEBHash, v.DependencyHash, v.Predecessor = bytes.Clone(v.CEBHash), bytes.Clone(v.DependencyHash), bytes.Clone(v.Predecessor)
	v.verifiedAuthority = v.verifiedAuthority.clone()
	return v
}

// The typed inputs below are the parts of the predicate whose producers are
// other rows. None has a default: without one, every request that needs it is
// refused (brief SP2-41 r2, item 4).

// HolderDecisionAuthority verifies the complete purpose-specific certificate
// set and its exact wallet/token/CEB/version binding against the current
// authority bundle (Part A 7.5 ingress step 3; 4.9 rule 9: "Authority resolves
// against the new current CEB"), including the certificate's replay control.
// Owner: SP2-42 (P03 holder writers) with SP2-27's decision-writer row and
// SP2-64/SP2-78's certificate binding.
type HolderDecisionAuthority interface {
	VerifyHolderDecisionAuthority(view HolderDecisionView, body, certificate []byte) error
	IsInterfaceNil() bool
}

// HolderDecisionAccount verifies the holder's account: B3 (EOA, no contract
// code) and the HolderProfileState compatibility epoch the decision must
// match (Part A 7.5 ingress step 4; L2022-2030). It writes nothing; the
// first-write CAS is the writer's. Owner: SP2-42.
type HolderDecisionAccount interface {
	VerifyHolderDecisionAccount(view HolderDecisionView, body []byte) error
	IsInterfaceNil() bool
}

// HolderDecisionPlane refuses while this shard's plane for the token is not
// one that admits a positive decision (Part A L5689-5690: "New positive
// decisions deny in ... FAIL_SAFE"). Owner: SP2-58 (P12 FAIL_SAFE fan-out).
type HolderDecisionPlane interface {
	VerifyHolderDecisionPlane(token []byte, cebEpoch uint64) error
	IsInterfaceNil() bool
}

// HolderDecisionFence refuses while the token's Recovery Rebind Fence is
// active on this shard (Part A 7.5: "While that fence is active, new positive
// decision writes are not admitted"). Owner: SP2-55 (P11 RecoveryRebindFence).
type HolderDecisionFence interface {
	VerifyHolderDecisionFence(token []byte, cebEpoch uint64) error
	IsInterfaceNil() bool
}

// HolderDecisionRequalification admits a decision in REQUALIFYING only once
// this shard has applied the requalification's target as its current CEB
// (Part A 7.5: "Active + REQUALIFYING, only after local currentization to the
// target epoch"; 4.9 rule 8-9). Before that, and in a cancelled continuation,
// it refuses. Owner: SP2-52 (P07 closed requalification).
type HolderDecisionRequalification interface {
	VerifyCurrentizedTarget(token []byte, cebEpoch uint64, cebHash []byte) error
	IsInterfaceNil() bool
}

// HolderDecisionClosureNeed admits a decision in WIND_DOWN only when the
// immutable closure plan still needs it (Part A 7.5: "WindDownDeny +
// WIND_DOWN, only for holder decisions still required by the immutable
// closure plan"). Owner: SP2-61 (P16 terminal profiles).
type HolderDecisionClosureNeed interface {
	VerifyClosurePlanNeed(view HolderDecisionView, body []byte) error
	IsInterfaceNil() bool
}

// HolderDecisionSetupReadiness is this shard's own setup readiness (Part A
// 7.5: "Active + SETUP, only after that holder shard has applied setup-ready
// dependency state"). SetupShard implements it.
type HolderDecisionSetupReadiness interface {
	VerifySetupReadiness(token []byte, epoch uint64) error
	IsInterfaceNil() bool
}

// HolderDecisionAdmitter is the typed form in which every F07 consumer takes
// the predicate: the writers (SP2-42), the requalification flow (SP2-52) and
// the observation APIs (SP2-65).
type HolderDecisionAdmitter interface {
	Admit(request HolderDecisionRequest) (HolderDecisionView, error)
	IsInterfaceNil() bool
}

// ArgsHolderDecisionAdmission holds the native dependencies of one execution
// shard's predicate. No value has a default.
type ArgsHolderDecisionAdmission struct {
	Accounts    state.AccountsAdapter
	Marshaller  marshal.Marshalizer
	Hasher      hashing.Hasher
	Coordinator vmcommon.Coordinator
	RecordBytes int
	// Dependencies is this shard's SP2-26 gate, with the CEB decoder.
	Dependencies *LocalDependencyGate
	// Setup is this shard's setup owner.
	Setup HolderDecisionSetupReadiness
	// AuthorityMaterialLimits are the pinned native classified startup decoder
	// bounds, not a programme, roster, appointment or member-rule selection.
	AuthorityMaterialLimits *InitialProgrammeLimits
}

// HolderDecisionAdmission is the one F07 admission predicate (Part A E.16.4:
// "one admission predicate shared by the writer, lifecycle matrix,
// requalification flow, APIs and qualification expectations") on one
// execution shard, the holder's. Inside the journal of the native call that
// depends on it, before that call's first write, it establishes:
//
//   - the holder's shard is this shard, an execution shard;
//   - the token's current CEB is of exactly the decision's epoch, with its body
//     and complete dependency set local and hash-bound: SP2-26's gate
//     (VerifyCurrentEpoch) and the one CEB decoder, nothing computed here;
//   - the Activation/LRC pair admits a positive decision (Part A 7.5 L5672-
//     5690), each conditional row through its own input;
//   - the plane and the recovery fence admit it (inputs);
//   - the request's predecessor is the record key's current final head
//     (Part A L5210), read by the pending/final records' own reader;
//   - the authority and the account (inputs).
//
// The current-lifecycle reader revalidates every state it read after these
// checks, so a change during the call refuses. It reads no other shard, no
// history and no clock beyond the evaluated header, and writes nothing. It
// waits for no other shard (Part A L7541-7543: "No additional global writer
// condition selected").
type HolderDecisionAdmission struct {
	args         ArgsHolderDecisionAdmission
	codec        *registrationRecords
	heads        *pendingFinalRecords
	mut          sync.RWMutex
	source       HeaderTimeSource
	finality     *FinalityImport
	nativePolicy *NativeHolderPolicy

	nonInitialPlane atomic.Bool

	authority     HolderDecisionAuthority
	account       HolderDecisionAccount
	plane         HolderDecisionPlane
	fence         HolderDecisionFence
	requalify     HolderDecisionRequalification
	closure       HolderDecisionClosureNeed
	nativeCurrent *holderNativeCurrentControl
}

// holderDecisionHeadHost lets the predicate use the pending/final records'
// reader of final heads. It stages nothing: every write callback refuses.
type holderDecisionHeadHost struct{}

func (h *holderDecisionHeadHost) Admit([]byte) error { return ErrHolderDecisionAdmission }
func (h *holderDecisionHeadHost) Initialize([]byte) (*vmcommon.VMOutput, error) {
	return nil, ErrHolderDecisionAdmission
}
func (h *holderDecisionHeadHost) Canonical([]byte, []byte) error { return ErrHolderDecisionAdmission }
func (h *holderDecisionHeadHost) Observe([]byte) (*vmcommon.VMOutput, error) {
	return nil, ErrHolderDecisionAdmission
}
func (h *holderDecisionHeadHost) IsInterfaceNil() bool { return h == nil }

// NewHolderDecisionAdmission creates the predicate. It reads no state. A
// metachain coordinator is refused: the holder's shard is an execution shard.
func NewHolderDecisionAdmission(args ArgsHolderDecisionAdmission) (*HolderDecisionAdmission, error) {
	if check.IfNil(args.Accounts) || check.IfNil(args.Coordinator) || args.Coordinator.NumberOfShards() == 0 ||
		args.Coordinator.SelfId() >= args.Coordinator.NumberOfShards() ||
		args.Dependencies == nil || args.Dependencies.codec == nil || args.Dependencies.codec.state.accounts != args.Accounts ||
		check.IfNil(args.Setup) {
		return nil, ErrHolderDecisionAdmission
	}
	// The pending/final records' reader of final heads, and its codec of the
	// shard's records.
	heads, err := newPendingFinalRecords(args.Accounts, &RollbackContainment{stores: []state.AccountsAdapter{args.Accounts}},
		args.Marshaller, args.Hasher, args.RecordBytes, &holderDecisionHeadHost{})
	if err != nil {
		return nil, err
	}
	args.AuthorityMaterialLimits = args.AuthorityMaterialLimits.Clone()
	return &HolderDecisionAdmission{args: args, codec: heads.codec, heads: heads}, nil
}

// IsInterfaceNil returns true if there is no value under the interface
func (a *HolderDecisionAdmission) IsInterfaceNil() bool { return a == nil }

// install sets one input under the lock, once: a nil input and a second one
// are refused.
func (a *HolderDecisionAdmission) install(input interface{ IsInterfaceNil() bool }, assign func() bool) error {
	if a == nil || check.IfNil(input) {
		return ErrHolderDecisionAdmission
	}
	a.mut.Lock()
	defer a.mut.Unlock()
	if !assign() {
		return ErrHolderDecisionAdmission
	}
	return nil
}

// SetHeaderTimeSource gives the predicate the node's time source, once: the
// block-chain hook of the processing VM factory. Without it every request is
// refused.
func (a *HolderDecisionAdmission) SetHeaderTimeSource(source HeaderTimeSource) error {
	if !check.IfNil(source) && source.GetAccountsAdapter() != a.args.Accounts {
		return ErrHolderDecisionAdmission
	}
	return a.install(source, func() bool {
		if a.source != nil {
			return false
		}
		a.source = source
		return true
	})
}

// BindLocalFinality joins the original shard block processor's finality owner
// once. A class can remain unregistered; binding alone admits no holder fact.
func (a *HolderDecisionAdmission) BindLocalFinality(owner *FinalityImport) error {
	return a.bindLocalFinality(owner, nil)
}

func (a *HolderDecisionAdmission) bindLocalFinality(owner *FinalityImport, policy *NativeHolderPolicy) error {
	if a == nil || owner == nil || owner.args.Accounts != a.args.Accounts ||
		owner.args.SelfShardID != a.args.Coordinator.SelfId() ||
		owner.args.Marshaller != a.args.Marshaller || owner.args.Hasher != a.args.Hasher ||
		owner.args.MaxRecordBytes != a.args.RecordBytes || owner.args.Activation == nil {
		return ErrHolderDecisionAdmission
	}
	return a.install(owner, func() bool {
		if a.finality != nil {
			return false
		}
		a.nativePolicy = policy
		a.finality = owner
		return true
	})
}

// SetAuthority installs the authority input, once.
func (a *HolderDecisionAdmission) SetAuthority(input HolderDecisionAuthority) error {
	return a.install(input, func() bool {
		if a.authority != nil {
			return false
		}
		a.authority = input
		return true
	})
}

// SetAccount installs the account input, once.
func (a *HolderDecisionAdmission) SetAccount(input HolderDecisionAccount) error {
	return a.install(input, func() bool {
		if a.account != nil {
			return false
		}
		a.account = input
		return true
	})
}

// SetPlane installs the plane input, once.
func (a *HolderDecisionAdmission) SetPlane(input HolderDecisionPlane) error {
	return a.install(input, func() bool {
		if a.plane != nil {
			return false
		}
		a.nonInitialPlane.Store(true)
		a.plane = input
		return true
	})
}

// SetFence installs the recovery-fence input, once.
func (a *HolderDecisionAdmission) SetFence(input HolderDecisionFence) error {
	return a.install(input, func() bool {
		if a.fence != nil {
			return false
		}
		a.fence = input
		return true
	})
}

// SetRequalification installs the requalification input, once.
func (a *HolderDecisionAdmission) SetRequalification(input HolderDecisionRequalification) error {
	return a.install(input, func() bool {
		if a.requalify != nil {
			return false
		}
		a.requalify = input
		return true
	})
}

// SetClosureNeed installs the wind-down closure-plan input, once.
func (a *HolderDecisionAdmission) SetClosureNeed(input HolderDecisionClosureNeed) error {
	return a.install(input, func() bool {
		if a.closure != nil {
			return false
		}
		a.closure = input
		return true
	})
}

type holderDecisionInputs struct {
	source        HeaderTimeSource
	finality      *FinalityImport
	authority     HolderDecisionAuthority
	account       HolderDecisionAccount
	plane         HolderDecisionPlane
	fence         HolderDecisionFence
	requalify     HolderDecisionRequalification
	closure       HolderDecisionClosureNeed
	nativeCurrent *holderNativeCurrentControl
}

func (a *HolderDecisionAdmission) inputs() holderDecisionInputs {
	a.mut.RLock()
	defer a.mut.RUnlock()
	return holderDecisionInputs{a.source, a.finality, a.authority, a.account, a.plane, a.fence, a.requalify, a.closure, a.nativeCurrent}
}

// Admit is the predicate. It returns the view it established, or a refusal;
// either way it has written nothing.
func (a *HolderDecisionAdmission) Admit(request HolderDecisionRequest) (HolderDecisionView, error) {
	none := HolderDecisionView{}
	if a == nil {
		return none, ErrHolderDecisionAdmission
	}
	in := a.inputs()
	coordinator := a.args.Coordinator
	if in.source == nil || in.authority == nil || in.account == nil || in.plane == nil || in.fence == nil ||
		request.CEBEpoch == 0 || len(request.Token) > a.codec.maxBytes {
		return none, ErrHolderDecisionAdmission
	}
	key, err := HolderDecisionKey(request.Class, request.Token, request.Holder)
	if err != nil {
		return none, err
	}
	if coordinator.ComputeId(request.Holder) != coordinator.SelfId() ||
		len(request.Predecessor) != 0 && len(request.Predecessor) != a.codec.hasher.Size() {
		return none, ErrHolderDecisionAdmission
	}
	token, holder, epoch := bytes.Clone(request.Token), bytes.Clone(request.Holder), request.CEBEpoch
	predecessor, body, certificate := bytes.Clone(request.Predecessor), bytes.Clone(request.Body), bytes.Clone(request.Certificate)
	context, err := in.source.EvaluatedHeaderTimeContext()
	if err != nil {
		return none, err
	}
	// SP2-26: the current CEB of exactly this epoch, complete and hash-bound.
	cebHash, dependencyHash, err := a.args.Dependencies.VerifyCurrentEpoch(token, epoch)
	if err != nil {
		return none, err
	}
	host, err := newSetupCurrentHost(a.codec, in.source, coordinator)
	if err != nil {
		return none, err
	}
	current, err := newCurrentLocalDependencies(a.args.Accounts, a.codec.marshaller, a.codec.hasher, a.codec.maxBytes, a.codec.maxBytes/2, host)
	if err != nil {
		return none, err
	}
	// The containment of this check only: it writes nothing.
	boundary := &RollbackContainment{stores: []state.AccountsAdapter{a.args.Accounts}, nativeOwned: true}
	reader, err := newCurrentLifecycleReader(current, boundary, in.source, coordinator)
	if err != nil {
		return none, err
	}
	var view HolderDecisionView
	err = boundary.Execute(func() (*vmcommon.VMOutput, error) {
		return reader.withBoundCurrentAndApply(context, token, epoch, cebHash, dependencyHash, func(v lifecycleReadView) (*vmcommon.VMOutput, error) {
			view = HolderDecisionView{Class: request.Class, Token: bytes.Clone(token), Holder: bytes.Clone(holder), Key: bytes.Clone(key),
				CEBEpoch: epoch, CEBHash: bytes.Clone(v.cebHash), DependencyHash: bytes.Clone(dependencyHash),
				Activation: v.activation, Lifecycle: v.lifecycle, Version: request.Version, Predecessor: bytes.Clone(predecessor)}
			// All fact providers are read-only participants. Check the entire
			// owned native journal, not just the current head and lifecycle
			// records: independent account/fence/authority facts may be stored
			// at other local loci. The existing boundary reverts a refusal.
			e := verifyReadOnlyNativeState(boundary.stores, func() error {
				if e := a.lifecycle(in, view, body); e != nil {
					return e
				}
				// The actual native writer consumes the same checked P12 binding
				// at its authority checkpoint. Keep the plane check at this
				// existing pre-fence point, without a second plane acquisition.
				writer, native := in.authority.(*HolderNativeWriter)
				var checkedPlane *HolderAppliedPlaneBinding
				if native {
					binding, e := a.verifyNativeHolderPlane(in, context, token, epoch, cebHash, dependencyHash, nil)
					if e != nil {
						return e
					}
					checkedPlane = &binding
				} else if e := a.verifyHolderPlane(in, context, token, epoch, cebHash, dependencyHash, nil); e != nil {
					return e
				}
				if e := in.fence.VerifyHolderDecisionFence(bytes.Clone(token), epoch); e != nil {
					return e
				}
				if e := a.predecessor(key, predecessor); e != nil {
					return e
				}
				if native {
					var verified nativeHolderVerifiedAuthority
					if e := writer.verifyHolderDecisionAuthority(view.clone(), bytes.Clone(body), bytes.Clone(certificate), &verified, context, checkedPlane); e != nil {
						return e
					}
					view.verifiedAuthority = &verified
				} else if e := in.authority.VerifyHolderDecisionAuthority(view.clone(), bytes.Clone(body), bytes.Clone(certificate)); e != nil {
					return e
				}
				if e := in.account.VerifyHolderDecisionAccount(view.clone(), bytes.Clone(body)); e != nil {
					return e
				}
				// An input may not have changed the head it was asked about.
				if e := a.predecessor(key, predecessor); e != nil {
					return e
				}
				return nil
			}, ErrHolderDecisionAdmission)
			if e != nil {
				return nil, e
			}
			return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, nil
		}, nil)
	})
	if err != nil {
		return none, err
	}
	return view.clone(), nil
}

// lifecycle is Part A 7.5's matrix for a positive decision (L5672-5690). The
// reader has already refused BootstrapDeny, RetiredDeny and every pair that is
// not a valid current one (RETIRED among them).
func (a *HolderDecisionAdmission) lifecycle(in holderDecisionInputs, view HolderDecisionView, body []byte) error {
	return holderLifecycleRefusal(a.lifecycleMatrix(in, view, body))
}

// holderLifecycleRefusal decides the class of the lifecycle matrix's answer
// at its source (error class rules r1 §1.2): its readers (setup readiness,
// requalification target, closure need) answer from committed state, so a
// cause without a node-local or pending class is the decision's ordinary
// refusal (ErrHolderDecisionAdmission, cause kept), never a raw sentinel
// that processorV2 would join to the block-failing class. A node-local or
// pending cause keeps its class.
func holderLifecycleRefusal(err error) error {
	if err == nil {
		return nil
	}
	return keepNodeLocalFault(err, fmt.Errorf("%w: lifecycle: %w", ErrHolderDecisionAdmission, err))
}

func (a *HolderDecisionAdmission) lifecycleMatrix(in holderDecisionInputs, view HolderDecisionView, body []byte) error {
	switch {
	case view.Activation == "Active" && view.Lifecycle == "SETUP":
		return a.args.Setup.VerifySetupReadiness(bytes.Clone(view.Token), view.CEBEpoch)
	case view.Activation == "Active" && (view.Lifecycle == "SETUP_SEALED" || view.Lifecycle == "OPEN"):
		return nil
	case view.Activation == "Active" && view.Lifecycle == "REQUALIFYING":
		if in.requalify == nil {
			return ErrHolderDecisionAdmission
		}
		return in.requalify.VerifyCurrentizedTarget(bytes.Clone(view.Token), view.CEBEpoch, bytes.Clone(view.CEBHash))
	case view.Activation == "WindDownDeny" && view.Lifecycle == "WIND_DOWN":
		if in.closure == nil {
			return ErrHolderDecisionAdmission
		}
		return in.closure.VerifyClosurePlanNeed(view.clone(), bytes.Clone(body))
	default:
		// WindDownDeny + WIND_DOWN_SEALED (L5689-5690).
		return ErrHolderDecisionAdmission
	}
}

// predecessor requires the request to bind the record key's current final
// head: its commitment, or nothing when the key has none (Part A L5210). The
// empty pending slot is the pending/final records' own staging rule.
func (a *HolderDecisionAdmission) predecessor(key, predecessor []byte) error {
	encoded, commitment, err := a.heads.final(key)
	if err != nil {
		return err
	}
	if len(encoded) == 0 {
		if len(predecessor) != 0 {
			return ErrHolderDecisionAdmission
		}
		return nil
	}
	if !bytes.Equal(commitment, predecessor) {
		return ErrHolderDecisionAdmission
	}
	return nil
}
