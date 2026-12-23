package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"math/bits"
	"reflect"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// SP2-54 experimental logical key. No release discriminator, mask-bit
// allocation, initial version, authority allocation or price is selected.
const EmergencyHeadKeyPrefix = "DRWA@emergencyHead@experimental1@"

const (
	EmergencyTokenScope  = "TOKEN"
	EmergencyHolderScope = "HOLDER"
	EmergencyInitialize  = "initialize"
	EmergencyAdd         = "add"
	EmergencyRelease     = "release"
)

var ErrEmergencyHead = errors.New("DRWA emergency head refused")
var ErrEmergencyCrossingUnsupported = errors.New("DRWA emergency head crossing not admitted")

// EmergencyHeadSubject is the exact object key, at the metachain for TOKEN
// or at the holder's execution shard for HOLDER.
type EmergencyHeadSubject struct {
	Token, Subject []byte
	Scope          string
}

// EmergencyHeadProfile is an explicitly provided interpretation, including
// the admitted first version. The owner allocates neither bits nor versions.
type EmergencyHeadProfile struct {
	ID                    []byte
	TokenBits, HolderBits uint64
	FirstVersion          uint64
}

// EmergencyHeadContext is a read of the actual locally applied CEB, lifecycle,
// and plane. It is not a proposed/caller-selected authority or plane.
type EmergencyHeadContext struct {
	CEBHash, Profile []byte
	CEBEpoch         uint64
	Lifecycle, Plane string
}

type EmergencyHead struct {
	EmergencyHeadSubject
	Profile, RestrictionID, AuthorityVersion []byte
	Version, Mask                            uint64
	Active                                   bool
	// Times are optional, exact native header milliseconds (empty or 8 bytes).
	ActivatedAt, LiftedAt []byte
}

// EmergencyHeadProposal is a decoded request, not native authorization.
// PreviousVersion and PreviousID name the canonical head the signer saw.
type EmergencyHeadProposal struct {
	EmergencyHeadSubject
	Operation                                   string
	PreviousVersion                             uint64
	PreviousID, AuthorityVersion, Authorization []byte
	Mask                                        uint64
}

// EmergencyHeadPolicy is the owning native policy/authority interface.
// ReadProfile resolves the persisted interpretation, not the latest default.
// VerifyEmergencyAuthorization must use the class-specific current scoped
// authority and native authenticated route; for initialization it must prove
// lawful inception, never-established state and exact current setup binding.
// No reader is installed until the unresolved owner choices are admitted.
type EmergencyHeadPolicy interface {
	ReadEmergencyProfile(id []byte) (EmergencyHeadProfile, error)
	CurrentEmergencyContext(subject EmergencyHeadSubject) (EmergencyHeadContext, error)
	VerifyEmergencyAuthorization(proposal EmergencyHeadProposal, context EmergencyHeadContext, commitment []byte) error
	FinalizationGas(encodedLength, registeredItems int) uint64
	IsInterfaceNil() bool
}

type EmergencyReplicaAuthority interface {
	// Verify the exact canonical-final metachain head and predecessor, with
	// the native carrier route. Arrival alone is not canonical local apply.
	VerifyEmergencyReplica(head EmergencyHead, operation string, previousVersion uint64, previousID, evidence []byte) error
	IsInterfaceNil() bool
}

type ArgsEmergencyHeadOwner struct {
	Accounts         state.AccountsAdapter
	Marshaller       marshal.Marshalizer
	Hasher           hashing.Hasher
	Coordinator      vmcommon.Coordinator
	RecordBytes      int
	Domain           []byte
	Policy           EmergencyHeadPolicy
	ReplicaAuthority EmergencyReplicaAuthority
	ScopedAuthority  *emergencyScopedAuthority
}

// EmergencyHeadOwner is the emergency record class. All current-head reads
// and transitions use the existing pending/final namespace/importer. It owns
// no separate lifecycle, queue, historical-head index, or finality oracle.
type EmergencyHeadOwner struct {
	args     ArgsEmergencyHeadOwner
	codec    *registrationRecords
	heads    *pendingFinalRecords
	importer *FinalityImport
	history  *emergencyReplication
	// Installed only with the admitted shard resource bound. The emergency
	// class remains the sole replica-history writer.
	replicaHistory    *emergencyReplicaHistory
	firstHeadSource   SetupEmergencyFirstHeadSource
	firstHeadRequired bool
}

func NewEmergencyHeadOwner(args ArgsEmergencyHeadOwner) (*EmergencyHeadOwner, error) {
	if check.IfNil(args.Coordinator) || args.Coordinator.NumberOfShards() == 0 ||
		(args.Coordinator.SelfId() != core.MetachainShardId && args.Coordinator.SelfId() >= args.Coordinator.NumberOfShards()) ||
		len(args.Domain) == 0 || len(args.Domain) > args.RecordBytes || check.IfNil(args.Policy) {
		return nil, ErrEmergencyHead
	}
	heads, err := newPendingFinalRecords(args.Accounts, &RollbackContainment{stores: []state.AccountsAdapter{args.Accounts}},
		args.Marshaller, args.Hasher, args.RecordBytes, &holderDecisionHeadHost{})
	if err != nil {
		return nil, err
	}
	args.Domain = bytes.Clone(args.Domain)
	return &EmergencyHeadOwner{args: args, codec: heads.codec, heads: heads}, nil
}

func (o *EmergencyHeadOwner) IsInterfaceNil() bool { return o == nil }

// RequireNativeFirstHeadAdmission closes the experimental unprovisioned
// initialize path when the factory selects this owner for a native route.
func (o *EmergencyHeadOwner) RequireNativeFirstHeadAdmission() error {
	if o == nil || o.importer != nil {
		return ErrEmergencyHead
	}
	o.firstHeadRequired = true
	return nil
}

// MatchesNativeFactoryIdentity confines an explicitly supplied emergency
// class to the exact factory store and native dependencies. A class built on
// another node, with another record width, or already bound to an importer
// cannot be installed as this node's canonical head writer.
func (o *EmergencyHeadOwner) MatchesNativeFactoryIdentity(accounts state.AccountsAdapter,
	marshaller marshal.Marshalizer, hasher hashing.Hasher, coordinator vmcommon.Coordinator, recordBytes int) bool {
	if o == nil || o.importer != nil || o.history != nil || o.codec == nil || o.codec.maxBytes != recordBytes ||
		!sameEmergencyNativeDependency(o.args.Accounts, accounts) ||
		!sameEmergencyNativeDependency(o.args.Marshaller, marshaller) ||
		!sameEmergencyNativeDependency(o.args.Hasher, hasher) ||
		!sameEmergencyNativeDependency(o.args.Coordinator, coordinator) {
		return false
	}
	if coordinator.SelfId() == core.MetachainShardId {
		a := o.args.ScopedAuthority
		return a != nil && !check.IfNil(a.source) && !check.IfNil(a.reader) &&
			len(a.domain) != 0 && len(a.scope) != 0 && len(a.owner) != 0 &&
			a.limits.members != 0 && a.limits.proofs != 0 && a.limits.bytes != 0 && a.limits.lifetime != 0
	}
	return !check.IfNil(o.args.ReplicaAuthority)
}

func sameEmergencyNativeDependency(a, b any) bool {
	left, right := reflect.ValueOf(a), reflect.ValueOf(b)
	return left.IsValid() && right.IsValid() && left.Type() == right.Type() &&
		left.Kind() == reflect.Pointer && right.Kind() == reflect.Pointer &&
		!left.IsNil() && !right.IsNil() && left.Pointer() == right.Pointer()
}

// BindFinalityImport binds the sole importer for the exact same native store
// and class. Registration takes place at construction, never during execution.
func (o *EmergencyHeadOwner) BindFinalityImport(importer *FinalityImport) error {
	if o == nil || o.importer != nil || importer == nil || importer.args.Accounts != o.args.Accounts ||
		importer.args.SelfShardID != o.args.Coordinator.SelfId() || importer.args.Classes[EmergencyHeadKeyPrefix] != o {
		return ErrEmergencyHead
	}
	o.importer = importer
	return nil
}

func (o *EmergencyHeadOwner) key(s EmergencyHeadSubject) ([]byte, error) {
	if !vmcommon.ValidateToken(s.Token) || len(s.Token) > o.codec.maxBytes ||
		!(s.Scope == EmergencyTokenScope && bytes.Equal(s.Subject, s.Token) ||
			s.Scope == EmergencyHolderScope && len(s.Subject) == len(core.SystemAccountAddress)) {
		return nil, ErrEmergencyHead
	}
	raw, err := o.codec.frame(s.Token, []byte(s.Scope), s.Subject)
	return append([]byte(EmergencyHeadKeyPrefix), raw...), err
}

func (o *EmergencyHeadOwner) locus(s EmergencyHeadSubject, replica bool) bool {
	self := o.args.Coordinator.SelfId()
	if s.Scope == EmergencyTokenScope {
		return (self == core.MetachainShardId && !replica) || (self < o.args.Coordinator.NumberOfShards() && replica)
	}
	return !replica && self < o.args.Coordinator.NumberOfShards() && o.args.Coordinator.ComputeId(s.Subject) == self
}

func (o *EmergencyHeadOwner) profile(id []byte) (EmergencyHeadProfile, error) {
	if len(id) == 0 || len(id) > o.codec.maxBytes {
		return EmergencyHeadProfile{}, ErrEmergencyHead
	}
	p, err := o.args.Policy.ReadEmergencyProfile(bytes.Clone(id))
	if err != nil {
		if vm.ClassOfDRWAError(err) == vm.DRWADeterministic {
			return EmergencyHeadProfile{}, ErrEmergencyHead
		}
		return EmergencyHeadProfile{}, errors.Join(ErrEmergencyHead, vm.DRWAKeepClass(err, err))
	}
	if !bytes.Equal(p.ID, id) || bits.OnesCount64(p.TokenBits) != 6 ||
		bits.OnesCount64(p.HolderBits) != 3 || p.TokenBits&p.HolderBits != 0 {
		return EmergencyHeadProfile{}, keepNodeLocalFault(err, ErrEmergencyHead)
	}
	return p, nil
}

func (o *EmergencyHeadOwner) restrictionID(key []byte, h EmergencyHead) ([]byte, error) {
	raw, err := o.codec.frame(o.args.Domain, key, binary.BigEndian.AppendUint64(nil, h.Version),
		binary.BigEndian.AppendUint64(nil, h.Mask), h.AuthorityVersion)
	if err != nil {
		return nil, err
	}
	return o.codec.hasher.Compute(string(raw)), nil
}

func (o *EmergencyHeadOwner) encodeHead(h EmergencyHead) ([]byte, error) {
	key, err := o.key(h.EmergencyHeadSubject)
	if err != nil {
		return nil, err
	}
	profile, err := o.profile(h.Profile)
	if err != nil {
		return nil, err
	}
	allowed := profile.TokenBits
	if h.Scope == EmergencyHolderScope {
		allowed = profile.HolderBits
	}
	if h.Mask & ^allowed != 0 || h.Active != (h.Mask != 0) || h.Version < profile.FirstVersion ||
		len(h.AuthorityVersion) == 0 || (len(h.ActivatedAt) != 0 && len(h.ActivatedAt) != 8) ||
		(len(h.LiftedAt) != 0 && len(h.LiftedAt) != 8) {
		return nil, ErrEmergencyHead
	}
	id, err := o.restrictionID(key, h)
	if err != nil {
		return nil, errors.Join(ErrEmergencyHead, vm.DRWAKeepClass(err, err))
	}
	if !bytes.Equal(id, h.RestrictionID) {
		return nil, ErrEmergencyHead
	}
	active := byte(0)
	if h.Active {
		active = 1
	}
	return o.codec.frame(h.Token, []byte(h.Scope), h.Subject, h.Profile, binary.BigEndian.AppendUint64(nil, h.Version),
		h.RestrictionID, binary.BigEndian.AppendUint64(nil, h.Mask), []byte{active}, h.AuthorityVersion, h.ActivatedAt, h.LiftedAt)
}

func (o *EmergencyHeadOwner) decodeHead(raw []byte) (EmergencyHead, error) {
	f, err := o.codec.unframe(raw, 11)
	if err != nil {
		return EmergencyHead{}, errors.Join(ErrEmergencyHead, vm.DRWAKeepClass(err, err))
	}
	if len(f[4]) != 8 || len(f[6]) != 8 || len(f[7]) != 1 || f[7][0] > 1 {
		return EmergencyHead{}, ErrEmergencyHead
	}
	h := EmergencyHead{EmergencyHeadSubject: EmergencyHeadSubject{Token: f[0], Scope: string(f[1]), Subject: f[2]},
		Profile: f[3], Version: binary.BigEndian.Uint64(f[4]), RestrictionID: f[5], Mask: binary.BigEndian.Uint64(f[6]),
		Active: f[7][0] == 1, AuthorityVersion: f[8], ActivatedAt: f[9], LiftedAt: f[10]}
	canonical, err := o.encodeHead(h)
	if err != nil {
		if err == ErrEmergencyHead {
			return EmergencyHead{}, err
		}
		return EmergencyHead{}, errors.Join(ErrEmergencyHead, vm.DRWAKeepClass(err, err))
	}
	if !bytes.Equal(canonical, raw) {
		return EmergencyHead{}, ErrEmergencyHead
	}
	return h, nil
}

// emergencyCandidate retains the exact admission binding, separately from
// the head's persistent profile/meaning. It does not become gate state until
// native finality promotion. Replica bodies carry the exact same head bytes.
type emergencyCandidate struct {
	head                      EmergencyHead
	context                   EmergencyHeadContext
	operation                 string
	previousID, authorization []byte
	previousVersion           uint64
}

func (o *EmergencyHeadOwner) encodeCandidate(c emergencyCandidate) ([]byte, error) {
	head, err := o.encodeHead(c.head)
	if err != nil {
		return nil, err
	}
	return o.codec.frame(head, []byte(c.operation), binary.BigEndian.AppendUint64(nil, c.previousVersion), c.previousID,
		binary.BigEndian.AppendUint64(nil, c.context.CEBEpoch), c.context.CEBHash, c.context.Profile,
		[]byte(c.context.Lifecycle), []byte(c.context.Plane), c.authorization)
}

func (o *EmergencyHeadOwner) decodeCandidate(raw []byte) (emergencyCandidate, error) {
	f, err := o.codec.unframe(raw, 10)
	if err != nil {
		return emergencyCandidate{}, errors.Join(ErrEmergencyHead, vm.DRWAKeepClass(err, err))
	}
	if len(f[2]) != 8 || len(f[4]) != 8 {
		return emergencyCandidate{}, ErrEmergencyHead
	}
	head, err := o.decodeHead(f[0])
	if err != nil {
		return emergencyCandidate{}, err
	}
	c := emergencyCandidate{head: head, operation: string(f[1]), previousVersion: binary.BigEndian.Uint64(f[2]), previousID: f[3],
		context: EmergencyHeadContext{CEBEpoch: binary.BigEndian.Uint64(f[4]), CEBHash: f[5], Profile: f[6], Lifecycle: string(f[7]), Plane: string(f[8])}, authorization: f[9]}
	canonical, err := o.encodeCandidate(c)
	if err != nil {
		if err == ErrEmergencyHead {
			return emergencyCandidate{}, err
		}
		return emergencyCandidate{}, errors.Join(ErrEmergencyHead, vm.DRWAKeepClass(err, err))
	}
	if !bytes.Equal(canonical, raw) {
		return emergencyCandidate{}, ErrEmergencyHead
	}
	return c, nil
}

func (o *EmergencyHeadOwner) currentCandidate(s EmergencyHeadSubject) (*emergencyCandidate, []byte, error) {
	key, err := o.key(s)
	if err != nil {
		return nil, nil, err
	}
	raw, commitment, err := o.heads.final(key)
	if err != nil || len(raw) == 0 {
		return nil, nil, err
	}
	c, err := o.decodeFinalCandidate(key, raw)
	if err != nil {
		return nil, nil, err
	}
	return &c, commitment, nil
}

// decodeFinalCandidate also validates remotely proven final records.
func (o *EmergencyHeadOwner) decodeFinalCandidate(key, raw []byte) (emergencyCandidate, error) {
	if err := o.heads.decode(raw, key); err != nil {
		return emergencyCandidate{}, err
	}
	f, err := o.codec.unframe(raw, 5)
	if err != nil {
		return emergencyCandidate{}, err
	}
	c, err := o.decodeCandidate(f[3])
	if err != nil || binary.BigEndian.Uint64(f[1]) != c.head.Version || len(c.authorization) == 0 ||
		!validEmergencyContext(c.context, o.codec.hasher.Size(), c.operation) {
		return emergencyCandidate{}, ErrEmergencyHead
	}
	actual, err := o.key(c.head.EmergencyHeadSubject)
	if err != nil || !bytes.Equal(actual, key) {
		return emergencyCandidate{}, ErrEmergencyHead
	}
	switch c.operation {
	case EmergencyInitialize, EmergencyAdd, EmergencyRelease:
	default:
		return emergencyCandidate{}, ErrEmergencyHead
	}
	return c, nil
}

func (o *EmergencyHeadOwner) current(s EmergencyHeadSubject) (*EmergencyHead, []byte, error) {
	c, commitment, err := o.currentCandidate(s)
	if c == nil {
		return nil, nil, err
	}
	return &c.head, commitment, nil
}

func (o *EmergencyHeadOwner) isReplica(s EmergencyHeadSubject) bool {
	return s.Scope == EmergencyTokenScope && o.args.Coordinator.SelfId() != core.MetachainShardId
}

func (o *EmergencyHeadOwner) CurrentHead(s EmergencyHeadSubject) (*EmergencyHead, error) {
	if o == nil || !o.locus(s, o.isReplica(s)) {
		return nil, ErrEmergencyHead
	}
	h, _, err := o.current(s)
	return h, err
}

// StageToken admits a token-control candidate on meta. The native owner
// must bind this to the approved direct ingress and its independent funding
// obligation before registration. No production consumer is installed here.
func (o *EmergencyHeadOwner) StageToken(p EmergencyHeadProposal, charge func(uint64) error) error {
	if p.Scope != EmergencyTokenScope {
		return ErrEmergencyHead
	}
	return o.stageProposal(p, charge)
}

// The read-only proposal is within the same outer journal boundary as
// Stage. The nested importer owns its own bounded pending/final write set.
func (o *EmergencyHeadOwner) stageProposal(p EmergencyHeadProposal, charge func(uint64) error) error {
	if o == nil {
		return ErrEmergencyHead
	}
	boundary := &RollbackContainment{stores: o.heads.boundary.stores, nativeOwned: true}
	return boundary.Execute(func() (*vmcommon.VMOutput, error) {
		var c emergencyCandidate
		var predecessor []byte
		err := verifyRegistrationState(o.heads.boundary.stores, func() error {
			var e error
			c, predecessor, e = o.proposal(p)
			return e
		})
		if err != nil {
			return nil, err
		}
		if o.history != nil && p.Scope == EmergencyTokenScope {
			if err = o.history.retainPrevious(p.EmergencyHeadSubject); err != nil {
				return nil, err
			}
		}
		return nil, o.stage(c, predecessor, charge)
	})
}

// StageReplica stages only an authenticated exact-next head. Replay of the
// exact current head is a read-only success after authentication; a different
// encoding at that version (even with the same restriction ID) is refused.
func (o *EmergencyHeadOwner) StageReplica(h EmergencyHead, operation string, previousVersion uint64, previousID, evidence []byte, charge func(uint64) error) error {
	if o == nil || !o.isReplica(h.EmergencyHeadSubject) || check.IfNil(o.args.ReplicaAuthority) || len(evidence) == 0 {
		return ErrEmergencyHead
	}
	boundary := &RollbackContainment{stores: o.heads.boundary.stores, nativeOwned: true}
	return boundary.Execute(func() (*vmcommon.VMOutput, error) {
		return nil, o.stageReplica(h, operation, previousVersion, previousID, evidence, charge)
	})
}

func (o *EmergencyHeadOwner) stageReplica(h EmergencyHead, operation string, previousVersion uint64, previousID, evidence []byte, charge func(uint64) error) error {
	source, err := o.encodeHead(h)
	if err != nil {
		return err
	}
	prior, predecessor, err := o.currentCandidate(h.EmergencyHeadSubject)
	if err != nil {
		return err
	}
	if prior != nil && prior.head.Version == h.Version {
		raw, e := o.encodeHead(prior.head)
		if e != nil || !bytes.Equal(raw, source) || prior.operation != operation ||
			prior.previousVersion != previousVersion || !bytes.Equal(prior.previousID, previousID) {
			return ErrEmergencyHead
		}
		return verifyRegistrationState(o.heads.boundary.stores, func() error {
			return o.args.ReplicaAuthority.VerifyEmergencyReplica(h, operation, previousVersion, previousID, evidence)
		})
	}
	var ctx EmergencyHeadContext
	err = verifyRegistrationState(o.heads.boundary.stores, func() error {
		var e error
		ctx, e = o.args.Policy.CurrentEmergencyContext(h.EmergencyHeadSubject)
		return e
	})
	if err != nil {
		return err
	}
	c := emergencyCandidate{head: h, context: ctx, operation: operation, previousVersion: previousVersion, previousID: previousID, authorization: evidence}
	if o.replicaHistory != nil {
		if err = o.replicaHistory.precommit(c, predecessor); err != nil {
			return err
		}
	}
	return o.stage(c, predecessor, charge)
}

// CurrentTokenEmergencyHead implements the independent OPEN reader. Missing
// (even with an initial pending candidate), malformed and historical heads
// never read as explicit inactive. Holder restrictions are not a census.
func (o *EmergencyHeadOwner) CurrentTokenEmergencyHead(token []byte) (*CurrentEmergencyHead, error) {
	if o == nil || o.args.Coordinator.SelfId() != core.MetachainShardId {
		return nil, ErrEmergencyHead
	}
	h, _, err := o.current(EmergencyHeadSubject{Token: token, Scope: EmergencyTokenScope, Subject: token})
	if err != nil || h == nil {
		return nil, err
	}
	return &CurrentEmergencyHead{Token: bytes.Clone(h.Token), Subject: bytes.Clone(h.Subject), Scope: h.Scope, Active: h.Active, MaskEmpty: h.Mask == 0}, nil
}

func validEmergencyContext(c EmergencyHeadContext, hashBytes int, operation string) bool {
	if c.CEBEpoch == 0 || len(c.CEBHash) != hashBytes || len(c.Profile) == 0 {
		return false
	}
	switch c.Lifecycle {
	case "SETUP", "SETUP_SEALED", "OPEN", "REQUALIFYING", "WIND_DOWN":
	default:
		return false
	}
	return c.Plane == "NORMAL" || c.Plane == "FAIL_SAFE" && operation == EmergencyAdd
}

func sameEmergencyContext(a, b EmergencyHeadContext) bool {
	return a.CEBEpoch == b.CEBEpoch && bytes.Equal(a.CEBHash, b.CEBHash) && bytes.Equal(a.Profile, b.Profile) &&
		a.Lifecycle == b.Lifecycle && a.Plane == b.Plane
}

func (o *EmergencyHeadOwner) checkSuccessor(c emergencyCandidate, prior *EmergencyHead) error {
	p, err := o.profile(c.head.Profile)
	if err != nil {
		return err
	}
	if prior == nil {
		if c.operation != EmergencyInitialize ||
			c.head.Version != p.FirstVersion || c.previousVersion != 0 || len(c.previousID) != 0 || c.head.Active {
			return ErrEmergencyHead
		}
		return nil
	}
	if c.operation == EmergencyInitialize || prior.Version == math.MaxUint64 || c.previousVersion != prior.Version ||
		!bytes.Equal(c.previousID, prior.RestrictionID) || !bytes.Equal(c.head.Profile, prior.Profile) || c.head.Version != prior.Version+1 {
		return ErrEmergencyHead
	}
	switch c.operation {
	case EmergencyAdd:
		if !c.head.Active || c.head.Mask&prior.Mask != prior.Mask {
			return ErrEmergencyHead
		}
	case EmergencyRelease:
		if !prior.Active || c.head.Mask == prior.Mask || c.head.Mask&prior.Mask != c.head.Mask {
			return ErrEmergencyHead
		}
	default:
		return ErrEmergencyHead
	}
	return nil
}

// Admit is the finality importer class hook, before any head write. The authority provider sees a hash of the complete head,
// predecessor and local binding, excluding only the proof over those bytes.
func (o *EmergencyHeadOwner) Admit(key []byte, version uint64, predecessor, body []byte) error {
	c, err := o.decodeCandidate(body)
	if err != nil || c.head.Version != version || len(c.authorization) == 0 {
		return ErrEmergencyHead
	}
	actual, err := o.key(c.head.EmergencyHeadSubject)
	if err != nil || !bytes.Equal(key, actual) || !o.locus(c.head.EmergencyHeadSubject, o.isReplica(c.head.EmergencyHeadSubject)) {
		return ErrEmergencyHead
	}
	pendingKey, err := o.heads.key("pending", key)
	if err != nil {
		return err
	}
	pending, err := o.heads.read(pendingKey)
	if err != nil || len(pending) != 0 {
		return keepNodeLocalFault(err, ErrEmergencyHead)
	}
	held, commitment, err := o.current(c.head.EmergencyHeadSubject)
	if err != nil || !bytes.Equal(commitment, predecessor) {
		return keepNodeLocalFault(err, ErrEmergencyHead)
	}
	if err = o.checkSuccessor(c, held); err != nil {
		return err
	}
	return verifyRegistrationState(o.heads.boundary.stores, func() error {
		ctx, e := o.args.Policy.CurrentEmergencyContext(c.head.EmergencyHeadSubject)
		if e != nil || !sameEmergencyContext(ctx, c.context) || !validEmergencyContext(ctx, o.codec.hasher.Size(), c.operation) ||
			(held == nil && !bytes.Equal(ctx.Profile, c.head.Profile)) {
			return keepNodeLocalFault(e, ErrEmergencyHead)
		}
		if c.operation == EmergencyInitialize && c.head.Scope == EmergencyTokenScope && (ctx.Lifecycle != "SETUP" || ctx.CEBEpoch != 1) {
			return ErrEmergencyHead
		}
		if c.operation == EmergencyInitialize && c.head.Scope == EmergencyTokenScope &&
			(o.firstHeadRequired || o.firstHeadSource != nil) {
			first, e := o.firstHeadAdmission(c.head.Token, &c)
			if e != nil || first.CEBEpoch != ctx.CEBEpoch || !bytes.Equal(first.CEBHash, ctx.CEBHash) ||
				!bytes.Equal(first.AuthorityVersion, c.head.AuthorityVersion) || !bytes.Equal(first.Authorization, c.authorization) {
				return keepNodeLocalFault(e, ErrEmergencyHead)
			}
		}
		if o.isReplica(c.head.EmergencyHeadSubject) {
			if check.IfNil(o.args.ReplicaAuthority) {
				return ErrEmergencyHead
			}
			return o.args.ReplicaAuthority.VerifyEmergencyReplica(c.head, c.operation, c.previousVersion, c.previousID, c.authorization)
		}
		proof := c.authorization
		c.authorization = nil
		raw, e := o.encodeCandidate(c)
		if e != nil {
			return e
		}
		proposal := EmergencyHeadProposal{EmergencyHeadSubject: c.head.EmergencyHeadSubject,
			Operation: c.operation, PreviousVersion: c.previousVersion, PreviousID: c.previousID, AuthorityVersion: c.head.AuthorityVersion,
			Mask: c.head.Mask, Authorization: proof}
		digest := o.codec.hasher.Compute(string(raw))
		if err := o.args.Policy.VerifyEmergencyAuthorization(proposal, ctx, digest); err != nil {
			return err
		}
		if c.operation == EmergencyInitialize {
			return nil
		}
		return o.args.ScopedAuthority.verify(o.codec, key, proposal, digest, o.args.Coordinator.SelfId(), ctx)
	})
}

func (o *EmergencyHeadOwner) FinalizationGas(length, registered int) uint64 {
	return o.args.Policy.FinalizationGas(length, registered)
}

// VerifyPromotion supports only same-binding/same-plane/same-lifecycle
// application. Q54.3 selects investigation of retention/resumption, not a
// completed crossing proof. Refuse unsupported composition without disposing
// of the retained candidate; no pending release in Fail-Safe.
func (o *EmergencyHeadOwner) VerifyPromotion(key []byte, version uint64, predecessor, body []byte) error {
	c, err := o.decodeCandidate(body)
	if err != nil || c.head.Version != version {
		return ErrEmergencyHead
	}
	actual, err := o.key(c.head.EmergencyHeadSubject)
	if err != nil || !bytes.Equal(actual, key) {
		return ErrEmergencyHead
	}
	held, commitment, err := o.current(c.head.EmergencyHeadSubject)
	if err != nil || !bytes.Equal(predecessor, commitment) {
		return keepNodeLocalFault(err, ErrEmergencyHead)
	}
	if err = o.checkSuccessor(c, held); err != nil {
		return err
	}
	return verifyRegistrationState(o.heads.boundary.stores, func() error {
		ctx, e := o.args.Policy.CurrentEmergencyContext(c.head.EmergencyHeadSubject)
		if e != nil {
			return keepNodeLocalFault(e, ErrEmergencyCrossingUnsupported)
		}
		if !sameEmergencyContext(c.context, ctx) || !validEmergencyContext(ctx, o.codec.hasher.Size(), c.operation) {
			return ErrEmergencyCrossingUnsupported
		}
		return nil
	})
}

// proposal builds an exact successor using the canonical predecessor and
// the current applied binding, not a supplied predecessor digest.
func (o *EmergencyHeadOwner) proposal(p EmergencyHeadProposal) (emergencyCandidate, []byte, error) {
	if o == nil || !o.locus(p.EmergencyHeadSubject, false) || len(p.Authorization) == 0 {
		return emergencyCandidate{}, nil, ErrEmergencyHead
	}
	key, err := o.key(p.EmergencyHeadSubject)
	if err != nil {
		return emergencyCandidate{}, nil, err
	}
	ctx, err := o.args.Policy.CurrentEmergencyContext(p.EmergencyHeadSubject)
	if err != nil || !validEmergencyContext(ctx, o.codec.hasher.Size(), p.Operation) {
		return emergencyCandidate{}, nil, keepNodeLocalFault(err, ErrEmergencyHead)
	}
	profile, err := o.profile(ctx.Profile)
	if err != nil {
		return emergencyCandidate{}, nil, err
	}
	held, commitment, err := o.current(p.EmergencyHeadSubject)
	if err != nil {
		return emergencyCandidate{}, nil, err
	}
	version := profile.FirstVersion
	if held != nil {
		if held.Version == math.MaxUint64 {
			return emergencyCandidate{}, nil, ErrEmergencyHead
		}
		version = held.Version + 1
		ctxProfile := held.Profile
		profile, err = o.profile(ctxProfile)
		if err != nil {
			return emergencyCandidate{}, nil, err
		}
	}
	h := EmergencyHead{EmergencyHeadSubject: p.EmergencyHeadSubject, Profile: profile.ID, Version: version, Mask: p.Mask, Active: p.Mask != 0, AuthorityVersion: p.AuthorityVersion}
	h.RestrictionID, err = o.restrictionID(key, h)
	if err != nil {
		return emergencyCandidate{}, nil, err
	}
	c := emergencyCandidate{head: h, context: ctx, operation: p.Operation, previousVersion: p.PreviousVersion, previousID: p.PreviousID, authorization: p.Authorization}
	if err = o.checkSuccessor(c, held); err != nil {
		return emergencyCandidate{}, nil, err
	}
	return c, commitment, nil
}

func (o *EmergencyHeadOwner) stage(c emergencyCandidate, predecessor []byte, charge func(uint64) error) error {
	if o == nil || o.importer == nil || charge == nil {
		return ErrEmergencyHead
	}
	key, err := o.key(c.head.EmergencyHeadSubject)
	if err != nil {
		return err
	}
	body, err := o.encodeCandidate(c)
	if err != nil {
		return err
	}
	return o.importer.Stage(key, c.head.Version, predecessor, body, charge)
}

// StageLocal stages holder-local proposals through the native importer.
func (o *EmergencyHeadOwner) StageLocal(p EmergencyHeadProposal, charge func(uint64) error) error {
	if p.Scope != EmergencyHolderScope {
		return ErrEmergencyHead
	}
	return o.stageProposal(p, charge)
}

var _ FinalityRecordClass = (*EmergencyHeadOwner)(nil)
var _ CurrentTokenEmergencyHeadReader = (*EmergencyHeadOwner)(nil)
