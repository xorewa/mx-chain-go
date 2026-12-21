package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// Experimental private storage. No production key allocation or dispatcher.
const requalificationPrefix = core.ProtectedKeyPrefix + "DRWA@requalification@"

var errRequalification = errors.New("invalid DRWA requalification transition")

// A plan is committed as the full GAS payload, not supplied anew to a driver.
// An admin step binds its complete semantic operation, subject and ACK_SET.
type requalificationStep struct {
	operation, subject, before, after, ackSet []byte
}

type requalificationPlan struct {
	sourceEpoch, targetEpoch uint64
	sourceHash, targetBody   []byte
	steps                    []requalificationStep
}

func decodeRequalificationPlan(c *registrationRecords, raw []byte) (requalificationPlan, error) {
	f, err := c.unframe(raw, 3)
	if err != nil || len(f[0]) != 8 || len(f[1]) != c.hasher.Size() {
		return requalificationPlan{}, errRequalification
	}
	p := requalificationPlan{sourceEpoch: binary.BigEndian.Uint64(f[0]), sourceHash: f[1]}
	body, err := c.unframe(f[2], 2)
	if err != nil {
		return p, err
	}
	p.targetBody = body[0]
	entries, err := cebList(c, body[1], 5)
	if err != nil {
		return p, err
	}
	for _, e := range entries {
		if len(e[0]) == 0 || len(e[1]) == 0 || len(e[2]) != c.hasher.Size() || len(e[3]) != c.hasher.Size() ||
			bytes.Equal(e[2], e[3]) || len(e[4]) != c.hasher.Size() {
			return p, errRequalification
		}
		p.steps = append(p.steps, requalificationStep{e[0], e[1], e[2], e[3], e[4]})
	}
	return p, nil
}

// Structural early rejection covers the complete ordered plan, not just its
// next leg. Reachability, schema edge, EOA proof, cap and native role semantics
// are independent authenticated host inputs (52-Q4), not inferred from hashes.
func validateRequalificationPlan(c *registrationRecords, p requalificationPlan, oldBody []byte, coordinator vmcommon.Coordinator) (*cebBody, error) {
	old, err := decodeCEB(c, oldBody)
	if err != nil {
		return nil, err
	}
	next, err := decodeCEB(c, p.targetBody)
	if err != nil || p.sourceEpoch != old.epoch || !bytes.Equal(p.sourceHash, c.hasher.Compute(string(oldBody))) ||
		next.epoch <= old.epoch || !bytes.Equal(old.token, next.token) ||
		!bytes.Equal(old.programID, next.programID) || old.tokenType != next.tokenType ||
		!bytes.Equal(old.closurePlan, next.closurePlan) ||
		old.supplyOriginShard != next.supplyOriginShard || coordinator.ComputeId(next.supplyOrigin) != old.supplyOriginShard {
		return nil, errRequalification
	}
	prior := old.expectedTokenAdminStateHash
	for _, step := range p.steps {
		if !bytes.Equal(prior, step.before) {
			return nil, errRequalification
		}
		prior = step.after
	}
	if !bytes.Equal(prior, next.expectedTokenAdminStateHash) {
		return nil, errRequalification
	}
	return next, nil
}

// The protected head contains one exact originating action and source LRC.
// History is retained separately when a consumed entitlement is superseded.
type requalificationHead struct {
	token, action, digest, payload, receipt    []byte
	sourceHash, targetHash, dependencies       []byte
	sourceEpoch, targetEpoch, generation, step uint64
	sourceLRC, phase, outcome                  string
}

func (h requalificationHead) current() (uint64, []byte) {
	if h.phase == "CURRENT" || h.outcome == "EXECUTED" {
		return h.targetEpoch, h.targetHash
	}
	return h.sourceEpoch, h.sourceHash
}

func (h requalificationHead) encode(c *registrationRecords) ([]byte, error) {
	u := func(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }
	return c.frame(h.token, u(h.generation), []byte(h.phase), []byte(h.outcome), []byte(h.sourceLRC),
		u(h.sourceEpoch), h.sourceHash, h.targetHash, h.dependencies, h.action, h.digest, h.payload, u(h.step), h.receipt, u(h.targetEpoch))
}

func decodeRequalificationHead(c *registrationRecords, raw, token []byte) (requalificationHead, error) {
	f, err := c.unframe(raw, 15)
	if err != nil || !vmcommon.ValidateToken(token) || !bytes.Equal(f[0], token) || len(f[1]) != 8 || len(f[5]) != 8 || len(f[12]) != 8 ||
		len(f[6]) != c.hasher.Size() || len(f[14]) != 8 {
		return requalificationHead{}, errRequalification
	}
	h := requalificationHead{token: f[0], generation: binary.BigEndian.Uint64(f[1]), phase: string(f[2]), outcome: string(f[3]),
		sourceLRC: string(f[4]), sourceEpoch: binary.BigEndian.Uint64(f[5]), sourceHash: f[6], targetHash: f[7],
		dependencies: f[8], action: f[9], digest: f[10], payload: f[11], step: binary.BigEndian.Uint64(f[12]), receipt: f[13], targetEpoch: binary.BigEndian.Uint64(f[14])}
	if h.phase == "IDLE" {
		if h.generation != 0 || h.sourceEpoch != 1 || h.targetEpoch != 0 || h.step != 0 || h.sourceLRC != "SETUP" || h.outcome != "" ||
			len(h.targetHash)+len(h.dependencies)+len(h.action)+len(h.digest)+len(h.payload)+len(h.receipt) != 0 {
			return h, errRequalification
		}
		return h, nil
	}
	if h.generation == 0 || h.sourceEpoch == 0 || h.targetEpoch <= h.sourceEpoch ||
		(h.sourceLRC != "SETUP" && h.sourceLRC != "SETUP_SEALED" && h.sourceLRC != "OPEN") {
		return h, errRequalification
	}
	for _, hash := range [][]byte{h.targetHash, h.dependencies, h.action, h.digest, h.receipt} {
		if len(hash) != c.hasher.Size() {
			return h, errRequalification
		}
	}
	p, err := decodeRequalificationPlan(c, h.payload)
	if err != nil || p.sourceEpoch != h.sourceEpoch || !bytes.Equal(p.sourceHash, h.sourceHash) ||
		!bytes.Equal(c.hasher.Compute(string(p.targetBody)), h.targetHash) || h.step > uint64(len(p.steps)) {
		return h, errRequalification
	}
	target, err := decodeCEB(c, p.targetBody)
	if err != nil || target.epoch != h.targetEpoch || !bytes.Equal(target.token, token) {
		return h, errRequalification
	}
	switch h.phase {
	case "CLOSING", "CLOSED", "DRAINED":
		if h.step != 0 || h.outcome != "" {
			return h, errRequalification
		}
	case "PREPARED":
		if h.outcome != "" {
			return h, errRequalification
		}
	case "ADMIN_DRAINED", "READY", "CURRENT":
		if h.step != uint64(len(p.steps)) || h.outcome != "" {
			return h, errRequalification
		}
	case "EXECUTED":
		if h.step != uint64(len(p.steps)) || h.outcome != "EXECUTED" {
			return h, errRequalification
		}
	case "CANCELLED", "CANCEL_FENCED", "CANCEL_CLOSED", "CANCEL_DRAINED", "CANCEL_CONVERGED":
		if h.step != 0 || h.outcome != "CANCELLED" {
			return h, errRequalification
		}
	case "RESUMED":
		if !(h.outcome == "EXECUTED" && h.step == uint64(len(p.steps)) || h.outcome == "CANCELLED" && h.step == 0) {
			return h, errRequalification
		}
	default:
		return h, errRequalification
	}
	return h, nil
}

// The exclusive canonical owner must supply ALL premises, with no default:
// Verify checks exact phase, immutable action/plan, frozen/current authority,
// plane, canonical origin/step/finality, competing owners, and source/outcome
// rules, including positive cancellation fencing and exclusion of effects.
// For proposal/start and preparation it verifies the complete plan against
// native admin baseline, reachability, schemas, EOA, cap and work bounds.
// For CURRENT it establishes prepared finality, complete dependency bundle,
// admin and supply/position continuity. For RESUME it establishes fresh
// convergence, NORMAL, PA and fresh setup generation where required, with
// independently re-read root/recovery and token emergency predicates. On shards it authenticates the
// exact canonical metachain predecessor/successor projection. No requester
// can nominate a host. Reserve co-journals retained/fan-out/ACK costs.
type requalificationHost interface {
	Verify(context *HeaderTimeContext, prior, next, evidence []byte) error
	Reserve(prior, next []byte) error
	ReserveEpoch(token, prior, reservation []byte) error
	CurrentPlane() (string, error)
	CurrentFences(token []byte, epoch uint64, hash []byte) (bool, [][]byte, error)
	CurrentRoot(lineage []byte) (*SetupCurrentRootFence, error)
	IsInterfaceNil() bool
}

type requalificationRecords struct {
	recovery  *programmeRecoveryRecords
	current   *currentLifecycleReader
	gate      *LocalDependencyGate
	host      requalificationHost
	gas       *governedActionRecords
	phases    *convergenceRecords
	class     []byte
	emergency SetupEmergencyHead
}

func newRequalificationRecords(current *currentLifecycleReader, host requalificationHost, gas *governedActionRecords, class []byte, phaseHost convergenceHost) (*requalificationRecords, error) {
	if current == nil || check.IfNil(host) || len(class) == 0 || current.coordinator.SelfId() == core.MetachainShardId &&
		(gas == nil || gas.boundary != current.boundary || gas.codec.state.accounts != current.current.codec.state.accounts) {
		return nil, errRequalification
	}
	r := &requalificationRecords{current: current, gate: &LocalDependencyGate{codec: current.current.codec, current: current.current}, host: host, gas: gas, class: bytes.Clone(class)}
	if current.coordinator.SelfId() == core.MetachainShardId {
		if gas.requalification != nil || check.IfNil(phaseHost) {
			return nil, errRequalification
		}
		c := current.current.codec
		phases, err := newConvergenceRecords(c.state.accounts, current.boundary, c.marshaller, c.hasher, c.maxBytes, int(current.coordinator.NumberOfShards()), phaseHost)
		if err != nil {
			return nil, err
		}
		r.phases = phases
		gas.requalification = r
	} else if gas != nil {
		return nil, errRequalification
	}
	return r, nil
}

func (r *requalificationRecords) IsInterfaceNil() bool { return r == nil }

func requalificationRecordKey(codec *registrationRecords, token []byte) ([]byte, error) {
	if !vmcommon.ValidateToken(token) {
		return nil, errRequalification
	}
	id, err := codec.frame(token)
	return append([]byte(requalificationPrefix), id...), err
}

func (r *requalificationRecords) key(token []byte) ([]byte, error) {
	return requalificationRecordKey(r.gate.codec, token)
}

func readRequalificationHead(codec *registrationRecords, current *currentLocalDependencies, token []byte) (requalificationHead, []byte, error) {
	key, err := requalificationRecordKey(codec, token)
	if err != nil {
		return requalificationHead{}, nil, err
	}
	raw, err := current.read(key)
	if err != nil {
		return requalificationHead{}, nil, err
	}
	h, err := decodeRequalificationHead(codec, raw, token)
	return h, raw, err
}

func (r *requalificationRecords) read(token []byte) (requalificationHead, []byte, error) {
	return readRequalificationHead(r.gate.codec, r.current.current, token)
}

// Explicit genesis head: missing state is not absence of a live owner.
func (r *requalificationRecords) initialize(context *HeaderTimeContext, token, hash, evidence []byte) error {
	return executeWithHeaderTime(r.current.boundary, r.current.source, context, func() (*vmcommon.VMOutput, error) {
		return r.initializeInOperation(context, token, hash, evidence)
	})
}

func (r *requalificationRecords) initializeInOperation(context *HeaderTimeContext, token, hash, evidence []byte) (*vmcommon.VMOutput, error) {
	h := requalificationHead{token: bytes.Clone(token), sourceEpoch: 1, sourceHash: bytes.Clone(hash), sourceLRC: "SETUP", phase: "IDLE"}
	return r.write(context, requalificationHead{}, h, nil, "SETUP", "SETUP", evidence, nil)
}

// A proposal owner must call this before admitting the immutable GAS, and the
// start owner repeats it before closure. No positive proposal admission here.
func (r *requalificationRecords) checkPlan(token, payload []byte) error {
	_, _, err := r.planForCurrent(token, payload)
	return err
}

func (r *requalificationRecords) planForCurrent(token, payload []byte) (p requalificationPlan, deps []byte, err error) {
	err = verifyRegistrationState(r.current.boundary.stores, func() error {
		var e error
		p, e = decodeRequalificationPlan(r.gate.codec, payload)
		if e != nil {
			return e
		}
		v, e := r.current.current.resolve(token, p.sourceEpoch, p.sourceHash)
		if e != nil {
			return e
		}
		target, e := validateRequalificationPlan(r.gate.codec, p, v.body, r.current.coordinator)
		if e != nil {
			return e
		}
		// Prove the longest prospective retained shape fits before closure.
		size := r.gate.codec.hasher.Size()
		dummy := make([]byte, size)
		h := requalificationHead{token: token, action: dummy, digest: dummy, receipt: dummy,
			sourceEpoch: p.sourceEpoch, targetEpoch: target.epoch, sourceHash: p.sourceHash, targetHash: dummy, dependencies: dummy,
			sourceLRC: "SETUP_SEALED", generation: 1, step: uint64(len(p.steps)), phase: "CANCEL_CONVERGED", outcome: "CANCELLED", payload: payload}
		if _, e = h.encode(r.gate.codec); e != nil {
			return e
		}
		p.targetEpoch = target.epoch
		deps, e = LocalDependencyCommitment(r.gate.codec.hasher, target.references())
		return e
	})
	return
}

// The proposed reservation contract (52-Q7, not a release allocation)
// spends the next explicit high-water epoch at accepted proposal time.
// Every reservation is retained under its token/epoch with its exact GAS
// identity/digest and target hash. Rejection/expiry/cancellation NEVER
// lowers the high-water mark or makes a reserved epoch reusable.
func (r *requalificationRecords) epochKeys(token []byte, epoch uint64) (highKey, reservationKey []byte, err error) {
	c := r.gate.codec
	id, err := c.frame(token)
	if err != nil {
		return nil, nil, err
	}
	highKey = append([]byte(requalificationPrefix+"epoch-high@"), id...)
	reservationKey = append([]byte(requalificationPrefix+"epoch-reservation@"), id...)
	reservationKey = binary.BigEndian.AppendUint64(reservationKey, epoch)
	return
}

func (r *requalificationRecords) targetBodyKey(token []byte, epoch uint64) ([]byte, error) {
	id, err := r.gate.codec.frame(token, binary.BigEndian.AppendUint64(nil, epoch))
	return append([]byte(currentLocalBodyPrefix), id...), err
}

func (r *requalificationRecords) checkProposedEpoch(token, payload []byte) (requalificationPlan, []byte, []byte, []byte, error) {
	p, _, err := r.planForCurrent(token, payload)
	if err != nil {
		return p, nil, nil, nil, err
	}
	highKey, reservationKey, err := r.epochKeys(token, p.targetEpoch)
	if err != nil {
		return p, nil, nil, nil, err
	}
	high, err := r.current.current.read(highKey)
	if err != nil || len(high) != 8 || binary.BigEndian.Uint64(high) == ^uint64(0) ||
		binary.BigEndian.Uint64(high)+1 != p.targetEpoch {
		return p, nil, nil, nil, keepNodeLocalFault(err, errRequalification)
	}
	_, held, err := r.gate.replica(reservationKey)
	if err != nil || len(held) != 0 {
		return p, nil, nil, nil, keepNodeLocalFault(err, errRequalification)
	}
	bodyKey, err := r.targetBodyKey(token, p.targetEpoch)
	if err != nil {
		return p, nil, nil, nil, err
	}
	_, held, err = r.gate.replica(bodyKey)
	if err != nil || len(held) != 0 {
		return p, nil, nil, nil, keepNodeLocalFault(err, errRequalification)
	}
	return p, highKey, reservationKey, high, nil
}

func (r *requalificationRecords) reserveEpoch(a *governedActionRecord) error {
	p, highKey, key, prior, err := r.checkProposedEpoch(a.proposal.token, a.proposal.payload)
	if err != nil {
		return err
	}
	value, err := r.reservationValue(a, p)
	if err != nil {
		return err
	}
	if err = r.host.ReserveEpoch(bytes.Clone(a.proposal.token), bytes.Clone(prior), bytes.Clone(value)); err != nil {
		return err
	}
	_, hk, rk, held, err := r.checkProposedEpoch(a.proposal.token, a.proposal.payload)
	if err != nil || !bytes.Equal(hk, highKey) || !bytes.Equal(rk, key) || !bytes.Equal(held, prior) {
		return keepNodeLocalFault(err, errRequalification)
	}
	return r.gas.save(governedActionWrite{highKey, binary.BigEndian.AppendUint64(nil, p.targetEpoch)}, governedActionWrite{key, value})
}

func (r *requalificationRecords) reservationValue(a *governedActionRecord, p requalificationPlan) ([]byte, error) {
	return r.gate.codec.frame(a.id, a.digest, binary.BigEndian.AppendUint64(nil, p.targetEpoch), r.gate.codec.hasher.Compute(string(p.targetBody)))
}

func (r *requalificationRecords) verifyReservation(a *governedActionRecord, p requalificationPlan) error {
	highKey, key, err := r.epochKeys(a.proposal.token, p.targetEpoch)
	if err != nil {
		return err
	}
	high, err := r.current.current.read(highKey)
	if err != nil || len(high) != 8 || binary.BigEndian.Uint64(high) < p.targetEpoch {
		return keepNodeLocalFault(err, errRequalification)
	}
	raw, err := r.current.current.read(key)
	if err != nil {
		return err
	}
	expected, err := r.reservationValue(a, p)
	if err != nil || !bytes.Equal(raw, expected) {
		return errRequalification
	}
	return nil
}

// This is not generic higher-version catch-up. The owning transition proved
// the exact source pointer and the exact reserved target of this one GAS.
// A shard missing a *current* predecessor cannot apply it. Only never-current
// reserved epoch gaps can be crossed by this proposed class-specific rule
// (52-Q7/owner question 26-C). The generic replica writer stays unchanged.
func (r *requalificationRecords) installBoundCurrent(h requalificationHead) error {
	if h.sourceEpoch != ^uint64(0) && h.targetEpoch == h.sourceEpoch+1 {
		return r.gate.installCurrent(h.token, h.targetEpoch, h.targetHash)
	}
	c := r.gate.codec
	if h.targetEpoch <= h.sourceEpoch {
		return errRequalification
	}
	id, err := c.frame(h.token)
	if err != nil {
		return err
	}
	key := append([]byte(currentLocalPointerPrefix), id...)
	account, held, err := r.gate.replica(key)
	if err != nil {
		return err
	}
	old, err := c.frame(binary.BigEndian.AppendUint64(nil, h.sourceEpoch), h.sourceHash)
	if err != nil || !bytes.Equal(held, old) {
		return errRequalification
	}
	next, err := c.frame(binary.BigEndian.AppendUint64(nil, h.targetEpoch), h.targetHash)
	if err != nil {
		return err
	}
	if err = account.SaveKeyValue(key, next); err != nil {
		return err
	}
	return c.state.accounts.SaveAccount(account)
}

// begin is called only by the exact class's authorized GAS start, in the
// existing GAS journal (which writes IN_PROGRESS after this first mutation).
func (r *requalificationRecords) begin(context *HeaderTimeContext, id, evidence []byte) (*vmcommon.VMOutput, error) {
	if r.gas == nil {
		return nil, errRequalification
	}
	a, _, _, err := r.gas.load(id)
	if err != nil || a.status != "EXECUTABLE" || !bytes.Equal(a.proposal.class, r.class) {
		return nil, keepNodeLocalFault(err, errRequalification)
	}
	if err = a.window.mayStart(context); err != nil {
		return nil, err
	}
	old, raw, err := r.read(a.proposal.token)
	if err != nil || old.phase != "IDLE" && old.phase != "RESUMED" || old.generation == ^uint64(0) {
		return nil, keepNodeLocalFault(err, errRequalification)
	}
	p, deps, err := r.planForCurrent(a.proposal.token, a.proposal.payload)
	if err != nil {
		return nil, err
	}
	epoch, hash := old.current()
	if r.recovery != nil {
		if err = r.recovery.inactiveAt(a.proposal.token, epoch, hash); err != nil {
			return nil, keepNodeLocalFault(err, errRequalification)
		}
	}
	if epoch != p.sourceEpoch || !bytes.Equal(hash, p.sourceHash) || p.targetEpoch <= old.targetEpoch {
		return nil, errRequalification
	}
	if err = r.verifyReservation(a, p); err != nil {
		return nil, keepNodeLocalFault(err, errRequalification)
	}
	bodyKey, err := r.targetBodyKey(a.proposal.token, p.targetEpoch)
	if err != nil {
		return nil, err
	}
	_, body, err := r.gate.replica(bodyKey)
	if err != nil || len(body) != 0 {
		return nil, keepNodeLocalFault(err, errRequalification)
	}
	key, err := r.gate.codec.frame(a.proposal.token)
	if err != nil {
		return nil, err
	}
	lrc, err := r.current.current.read(append([]byte(lifecycleRecordPrefix), key...))
	if err != nil {
		return nil, err
	}
	fields, err := r.gate.codec.unframe(lrc, 3)
	if err != nil {
		return nil, err
	}
	source := string(fields[2])
	if source != "SETUP" && source != "SETUP_SEALED" && source != "OPEN" {
		return nil, errRequalification
	}
	next := requalificationHead{token: a.proposal.token, action: a.id, digest: a.digest, payload: a.proposal.payload,
		sourceEpoch: p.sourceEpoch, targetEpoch: p.targetEpoch, sourceHash: p.sourceHash, sourceLRC: source, generation: old.generation + 1, phase: "CLOSING",
		targetHash: r.gate.codec.hasher.Compute(string(p.targetBody)), dependencies: deps, receipt: a.digest}
	return r.write(context, old, next, raw, source, "REQUALIFYING", evidence, nil)
}

// replicateStart takes the exact canonical meta head only on an execution
// shard; the mandatory host authenticates the canonical result and lineage.
func (r *requalificationRecords) replicateStart(context *HeaderTimeContext, raw, evidence []byte, token []byte) error {
	if r.gas != nil {
		return errRequalification
	}
	return executeWithHeaderTime(r.current.boundary, r.current.source, context, func() (*vmcommon.VMOutput, error) {
		old, prior, err := r.read(token)
		if err != nil || old.phase != "IDLE" && old.phase != "RESUMED" || old.generation == ^uint64(0) {
			return nil, keepNodeLocalFault(err, errRequalification)
		}
		next, err := decodeRequalificationHead(r.gate.codec, raw, token)
		epoch, hash := old.current()
		if r.recovery != nil {
			if e := r.recovery.inactiveAt(token, epoch, hash); e != nil {
				return nil, keepNodeLocalFault(e, errRequalification)
			}
		}
		if err != nil || next.phase != "CLOSING" || next.generation != old.generation+1 ||
			next.sourceEpoch != epoch || next.targetEpoch <= old.targetEpoch || !bytes.Equal(next.sourceHash, hash) || !bytes.Equal(next.receipt, next.digest) {
			return nil, errRequalification
		}
		if err = r.checkPlan(token, next.payload); err != nil {
			return nil, err
		}
		return r.write(context, old, next, prior, next.sourceLRC, "REQUALIFYING", evidence, nil)
	})
}

// phaseEvidence consumes existing all-execution-shard canonical phase state
// and parent receipt on meta; the parent verifies meta's own zero-effect
// evidence where required. Version/lineage construction is experimental
// pending 52-Q3; no caller can choose a different family or phase.
func (r *requalificationRecords) phaseEvidence(old, next requalificationHead, t *convergenceTransition) error {
	if r.phases == nil {
		if t != nil {
			return errRequalification
		}
		return nil // local replica proof is checked by the mandatory host
	}
	family, phase := ConvergenceFamilyCEB, ""
	switch next.phase {
	case "CLOSED":
		phase = "CLOSURE_ACK"
	case "DRAINED":
		phase = "DRWAQuiescenceAck"
	case "PREPARED":
		if old.phase == "PREPARED" {
			phase = "REQUALIFICATION_ADMIN"
		}
	case "ADMIN_DRAINED":
		phase = "ADMIN_QUIESCENCE_ACK"
	case "READY":
		phase = "PREPARED_ACK"
	case "EXECUTED":
		phase = "CURRENT_ACK"
	case "CANCEL_FENCED":
		family, phase = ConvergenceFamilyContinuation, "cancellation-fence"
	case "CANCEL_CLOSED":
		family, phase = ConvergenceFamilyContinuation, "CLOSURE_ACK"
	case "CANCEL_DRAINED":
		family, phase = ConvergenceFamilyContinuation, "DRWAQuiescenceAck"
	case "CANCEL_CONVERGED":
		family, phase = ConvergenceFamilyContinuation, "CURRENT_ACK"
	}
	if phase == "" {
		if t != nil {
			return errRequalification
		}
		return nil
	}
	if t == nil || !bytes.Equal(t.action, old.action) || !bytes.Equal(t.digest, old.digest) ||
		!bytes.Equal(t.token, old.token) {
		return errRequalification
	}
	// The experimental ACK_SET is the existing G3 required-set commitment.
	// Admin legs may name subsets; only the full-fence phases require every
	// execution shard. The native parent separately proves required meta work.
	if phase == "REQUALIFICATION_ADMIN" {
		p, err := decodeRequalificationPlan(r.gate.codec, old.payload)
		if err != nil || old.step >= uint64(len(p.steps)) || !bytes.Equal(t.requiredSet, p.steps[old.step].ackSet) {
			return errRequalification
		}
		for _, shard := range t.shards {
			if shard >= r.current.coordinator.NumberOfShards() {
				return errRequalification
			}
		}
	} else {
		if len(t.shards) != int(r.current.coordinator.NumberOfShards()) {
			return errRequalification
		}
		for i, shard := range t.shards {
			if shard != uint32(i) {
				return errRequalification
			}
		}
	}
	target, deps, epoch := old.targetHash, old.dependencies, old.targetEpoch
	if family == ConvergenceFamilyContinuation {
		var err error
		target, deps, err = r.gate.VerifyCurrentEpoch(old.token, old.sourceEpoch)
		if err != nil {
			return err
		}
		epoch = old.sourceEpoch
	}
	if t.version != epoch || !bytes.Equal(t.target, target) || !bytes.Equal(t.dependencies, deps) {
		return errRequalification
	}
	if family == ConvergenceFamilyCEB && phase == "CURRENT_ACK" {
		if t.context != nil {
			return errRequalification
		}
	} else {
		lineage, err := r.gate.codec.frame(old.action, binary.BigEndian.AppendUint64(nil, old.generation))
		if err != nil {
			return err
		}
		if phase == "REQUALIFICATION_ADMIN" {
			lineage, err = r.gate.codec.frame(lineage, binary.BigEndian.AppendUint64(nil, old.step))
			if err != nil {
				return err
			}
		}
		if t.context == nil || string(t.context.family) != family || string(t.context.phase) != phase ||
			!bytes.Equal(t.context.lineage, lineage) || !bytes.Equal(t.context.predecessor, old.receipt) {
			return errRequalification
		}
	}
	key, binding, err := r.phases.encode(*t)
	if err != nil {
		return err
	}
	if err = r.phases.host.VerifyTransition(bytes.Clone(binding)); err != nil {
		return err
	}
	progress, err := r.phases.load(key, binding, len(t.shards))
	if err != nil || progress.status != "COMPLETE" || !progress.full() || !bytes.Equal(progress.commitment, next.receipt) {
		return keepNodeLocalFault(err, errRequalification)
	}
	return r.phases.verifyParent(key, binding, len(t.shards), progress)
}

// transition derives the only legal successor from protected state. An admin
// step consumes the exact canonical result for the indexed plan leg; the
// semantic effect and outstanding permissions belong to the native admin owner.
func (r *requalificationRecords) transition(old requalificationHead, nextPhase string, receipt []byte) (requalificationHead, error) {
	n := old
	n.phase, n.receipt = nextPhase, bytes.Clone(receipt)
	p, err := decodeRequalificationPlan(r.gate.codec, old.payload)
	if err != nil || len(receipt) != r.gate.codec.hasher.Size() || bytes.Equal(receipt, old.receipt) {
		return n, errRequalification
	}
	switch nextPhase {
	case "CLOSED":
		if old.phase == "CLOSING" {
			return n, nil
		}
	case "DRAINED":
		if old.phase == "CLOSED" {
			return n, nil
		}
	case "PREPARED":
		if old.phase == "DRAINED" {
			return n, nil
		}
		if old.phase == "PREPARED" && old.step < uint64(len(p.steps)) {
			n.step++
			return n, nil
		}
	case "ADMIN_DRAINED":
		if old.phase == "PREPARED" && old.step == uint64(len(p.steps)) {
			return n, nil
		}
	case "READY":
		if old.phase == "ADMIN_DRAINED" {
			return n, nil
		}
	case "CURRENT":
		if old.phase == "READY" {
			return n, nil
		}
	case "EXECUTED":
		if old.phase == "CURRENT" {
			n.outcome = "EXECUTED"
			return n, nil
		}
	case "CANCELLED":
		if old.step == 0 && (old.phase == "CLOSING" || old.phase == "CLOSED" || old.phase == "DRAINED" ||
			old.phase == "PREPARED" || old.phase == "ADMIN_DRAINED" || old.phase == "READY") {
			n.outcome = "CANCELLED"
			return n, nil
		}
	case "CANCEL_FENCED":
		if old.phase == "CANCELLED" {
			return n, nil
		}
	case "CANCEL_CLOSED":
		if old.phase == "CANCEL_FENCED" {
			return n, nil
		}
	case "CANCEL_DRAINED":
		if old.phase == "CANCEL_CLOSED" {
			return n, nil
		}
	case "CANCEL_CONVERGED":
		if old.phase == "CANCEL_DRAINED" {
			return n, nil
		}
	case "RESUMED":
		if old.phase == "EXECUTED" || old.phase == "CANCEL_CONVERGED" {
			return n, nil
		}
	}
	return n, errRequalification
}

// An exact retry of the most recently completed indexed admin leg is
// authenticated under its same durable receipt; it never reapplies a role
// mutation, increments a step, reserves resources or writes the head.
func (r *requalificationRecords) retryAdmin(context *HeaderTimeContext, h requalificationHead, raw, evidence []byte, phase *convergenceTransition) (*vmcommon.VMOutput, error) {
	if len(evidence) == 0 || len(evidence) > r.gate.codec.maxBytes {
		return nil, errRequalification
	}
	prior := h
	prior.step--
	if r.phases != nil {
		if phase == nil || phase.context == nil {
			return nil, errRequalification
		}
		// The independently retained commitment binds the complete binding,
		// including the previous receipt; no different predecessor has it.
		prior.receipt = phase.context.predecessor
	}
	return r.current.withCurrent(context, h.token, h.sourceEpoch, h.sourceHash, func(v lifecycleReadView) (*vmcommon.VMOutput, error) {
		if v.activation != "Active" || v.lifecycle != "REQUALIFYING" {
			return nil, errRequalification
		}
		err := verifyRegistrationState(r.current.boundary.stores, func() error {
			if err := r.phaseEvidence(prior, h, phase); err != nil {
				return err
			}
			if r.gas != nil {
				if err := r.checkGAS(h, h); err != nil {
					return err
				}
			}
			return r.host.Verify(context, bytes.Clone(raw), bytes.Clone(raw), bytes.Clone(evidence))
		})
		if err != nil {
			return nil, err
		}
		return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, nil
	})
}

func (r *requalificationRecords) advance(context *HeaderTimeContext, token, action []byte, nextPhase string, receipt, evidence []byte, phase *convergenceTransition) error {
	return executeWithHeaderTime(r.current.boundary, r.current.source, context, func() (*vmcommon.VMOutput, error) {
		old, raw, err := r.read(token)
		if err != nil || !bytes.Equal(action, old.action) {
			return nil, keepNodeLocalFault(err, errRequalification)
		}
		if r.recovery != nil {
			epoch, hash := old.current()
			if e := r.recovery.inactiveAt(token, epoch, hash); e != nil {
				return nil, keepNodeLocalFault(e, errRequalification)
			}
		}
		if nextPhase == "PREPARED" && old.phase == "PREPARED" && old.step > 0 && bytes.Equal(old.receipt, receipt) {
			return r.retryAdmin(context, old, raw, evidence, phase)
		}
		next, err := r.transition(old, nextPhase, receipt)
		if err != nil {
			return nil, err
		}
		lrc := "REQUALIFYING"
		if nextPhase == "RESUMED" {
			lrc = "SETUP"
			if old.sourceLRC == "OPEN" {
				lrc = "OPEN"
			}
		}
		return r.write(context, old, next, raw, "REQUALIFYING", lrc, evidence, phase)
	})
}

func (r *requalificationRecords) verifyPrepared(h requalificationHead) ([]byte, error) {
	c := r.gate.codec
	key, err := r.targetBodyKey(h.token, h.targetEpoch)
	if err != nil {
		return nil, err
	}
	body, err := r.current.current.read(key)
	if err != nil || !bytes.Equal(c.hasher.Compute(string(body)), h.targetHash) {
		return nil, keepNodeLocalFault(err, errRequalification)
	}
	target, err := decodeCEB(c, body)
	if err != nil || target.epoch != h.targetEpoch || !bytes.Equal(target.token, h.token) {
		return nil, errRequalification
	}
	refs := target.references()
	actual, err := LocalDependencyCommitment(c.hasher, refs)
	if err != nil || !bytes.Equal(actual, h.dependencies) {
		return nil, errRequalification
	}
	for _, ref := range refs {
		identity, err := c.frame(ref.Kind, ref.ID, ref.Version)
		if err != nil {
			return nil, err
		}
		material, err := r.current.current.read(append([]byte(currentLocalDependencyPrefix), identity...))
		if err != nil || len(material) == 0 || !bytes.Equal(c.hasher.Compute(string(material)), ref.Hash) {
			return nil, keepNodeLocalFault(err, errRequalification)
		}
		if err = r.current.host.VerifyDependency(currentLocalReference{bytes.Clone(ref.Kind), bytes.Clone(ref.ID), bytes.Clone(ref.Version), bytes.Clone(ref.Hash)}, bytes.Clone(material)); err != nil {
			return nil, err
		}
	}
	return body, nil
}

// Reuse the independent current root/recovery observations that Q11 reads.
// The originating entitlement is still closed here; its own released
// prepared ownership is checked by the exact predecessor and GAS outcome.
func (r *requalificationRecords) verifyResumeFences(h requalificationHead) error {
	epoch, hash := h.current()
	if r.recovery != nil {
		if err := r.recovery.inactiveAt(h.token, epoch, hash); err != nil {
			return keepNodeLocalFault(err, errRequalification)
		}
	}
	inactive, roots, err := r.host.CurrentFences(bytes.Clone(h.token), epoch, bytes.Clone(hash))
	if err != nil || !inactive || roots == nil {
		return keepNodeLocalFault(err, errRequalification)
	}
	if _, err = r.gate.codec.frame(roots...); err != nil {
		return err
	}
	roster := make([][]byte, len(roots))
	for i, root := range roots {
		roster[i] = bytes.Clone(root)
	}
	for i, root := range roster {
		if len(root) == 0 || i > 0 && bytes.Compare(roster[i-1], root) >= 0 {
			return errRequalification
		}
		state, err := r.host.CurrentRoot(bytes.Clone(root))
		if err != nil || state == nil || !bytes.Equal(state.Lineage, root) || !state.Inactive {
			return keepNodeLocalFault(err, errRequalification)
		}
	}
	if h.sourceLRC == "OPEN" {
		if check.IfNil(r.emergency) {
			return errRequalification
		}
		return r.emergency.VerifyTokenRestrictionInactive(bytes.Clone(h.token))
	}
	return nil
}

func (r *requalificationRecords) write(context *HeaderTimeContext, old, next requalificationHead, prior []byte, priorLRC, nextLRC string, evidence []byte, phase *convergenceTransition) (*vmcommon.VMOutput, error) {
	c := r.gate.codec
	if len(evidence) == 0 || len(evidence) > c.maxBytes {
		return nil, errRequalification
	}
	encoded, err := next.encode(c)
	if err != nil {
		return nil, err
	}
	if _, err = decodeRequalificationHead(c, encoded, next.token); err != nil {
		return nil, err
	}
	key, err := r.key(next.token)
	if err != nil {
		return nil, err
	}
	epoch, hash := old.current()
	if len(prior) == 0 {
		epoch, hash = next.current()
	}
	// Start from the exact current pointer (including a prior consumed target).
	if next.phase == "CLOSING" {
		epoch, hash = next.sourceEpoch, next.sourceHash
	}
	verify := func() error {
		return verifyRegistrationState(r.current.boundary.stores, func() error {
			if next.phase == "READY" || next.phase == "CURRENT" {
				if _, err := r.verifyPrepared(next); err != nil {
					return err
				}
			}
			if err := r.phaseEvidence(old, next, phase); err != nil {
				return err
			}
			if r.gas != nil {
				plane, err := r.host.CurrentPlane()
				if err != nil {
					return err
				}
				if plane != "NORMAL" {
					// The first truthful committed admin receipt can arrive after
					// FAIL_SAFE begins. This consumes COMPLETE evidence, not a
					// permission to issue a new effect; Verify must establish the
					// independent native commit and safety predicates.
					firstReceipt := old.phase == "PREPARED" && next.phase == "PREPARED" && old.step == 0 && next.step == 1
					if plane != "FAIL_SAFE" || (old.step == 0 && old.phase != "CURRENT" && !firstReceipt) ||
						next.phase == "CANCELLED" || next.phase == "RESUMED" || next.phase == "CLOSING" {
						return errRequalification
					}
				}
			}
			if r.gas != nil && next.phase == "RESUMED" {
				if err := r.verifyResumeFences(old); err != nil {
					return err
				}
			}
			return r.host.Verify(context, bytes.Clone(prior), bytes.Clone(encoded), bytes.Clone(evidence))
		})
	}
	return r.current.withCurrentAndApply(context, next.token, epoch, hash, func(v lifecycleReadView) (*vmcommon.VMOutput, error) {
		if v.activation != "Active" || v.lifecycle != priorLRC {
			return nil, errRequalification
		}
		if err := verify(); err != nil {
			return nil, err
		}
		if err := r.host.Reserve(bytes.Clone(prior), bytes.Clone(encoded)); err != nil {
			return nil, err
		}
		return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, nil
	}, func() error {
		if err := verify(); err != nil {
			return err
		}
		_, held, err := r.gate.replica(key)
		if err != nil || !bytes.Equal(held, prior) {
			return keepNodeLocalFault(err, errRequalification)
		}
		if next.phase == "CLOSING" && old.phase == "RESUMED" {
			history := append([]byte(requalificationPrefix+"history@"), key[len(requalificationPrefix):]...)
			history = binary.BigEndian.AppendUint64(history, old.generation)
			if err = r.gate.install(history, prior); err != nil {
				return err
			}
		}
		if next.phase == "PREPARED" && old.phase == "DRAINED" {
			p, _, err := r.planForCurrent(next.token, next.payload)
			if err != nil {
				return err
			}
			hash, err := r.gate.installBody(next.token, next.targetEpoch, p.targetBody)
			if err != nil || !bytes.Equal(hash, next.targetHash) {
				return keepNodeLocalFault(err, errRequalification)
			}
		}
		if next.phase == "CURRENT" {
			// The immediately preceding read-only verify checked the
			// complete prepared bundle. Do not call a foreign verifier
			// again outside its read-only guard.
			bodyKey, err := r.targetBodyKey(next.token, next.targetEpoch)
			if err != nil {
				return err
			}
			body, err := r.current.current.read(bodyKey)
			if err != nil || !bytes.Equal(c.hasher.Compute(string(body)), next.targetHash) {
				return keepNodeLocalFault(err, errRequalification)
			}
			if err = r.installBoundCurrent(next); err != nil {
				return err
			}
			if err = verifyRegistrationState(r.current.boundary.stores, func() error {
				return r.gate.VerifyCurrent(next.token, next.targetEpoch, next.targetHash, next.dependencies)
			}); err != nil {
				return err
			}
		}
		if r.gas != nil && next.phase != "IDLE" && next.phase != "CLOSING" {
			if err = r.checkGAS(old, next); err != nil {
				return err
			}
		}
		newEpoch, _ := next.current()
		tokenKey, err := c.frame(next.token)
		if err != nil {
			return err
		}
		lrcKey := append([]byte(lifecycleRecordPrefix), tokenKey...)
		lrc, err := c.frame(next.token, binary.BigEndian.AppendUint64(nil, newEpoch), []byte(nextLRC))
		if err != nil {
			return err
		}
		account, err := c.state.systemAccount()
		if err != nil {
			return err
		}
		if next.phase == "IDLE" && r.gas != nil {
			highKey, _, err := r.epochKeys(next.token, 1)
			if err != nil {
				return err
			}
			held, _, err := account.RetrieveValue(highKey)
			if err != nil {
				return keepNodeLocalFault(err, errRequalification)
			} else if len(held) != 0 {
				return errRequalification
			}
			if err = account.SaveKeyValue(highKey, binary.BigEndian.AppendUint64(nil, 1)); err != nil {
				return err
			}
		}
		if err = account.SaveKeyValue(key, encoded); err != nil {
			return err
		}
		if err = account.SaveKeyValue(lrcKey, lrc); err != nil {
			return err
		}
		return c.state.accounts.SaveAccount(account)
	})
}

// checkGAS keeps class-specific terminalization in the SAME journal. It does
// not expose an IN_PROGRESS cleanup path on the shared record owner.
func (r *requalificationRecords) checkGAS(old, next requalificationHead) error {
	g := r.gas
	a, key, raw, err := g.load(old.action)
	if err != nil || !bytes.Equal(a.proposal.class, r.class) || !bytes.Equal(a.digest, old.digest) ||
		!bytes.Equal(a.proposal.token, old.token) || !bytes.Equal(a.proposal.payload, old.payload) || a.expiry != 0 {
		return keepNodeLocalFault(err, errRequalification)
	}
	p, err := decodeRequalificationPlan(g.codec, a.proposal.payload)
	if err != nil {
		return err
	}
	p.targetEpoch = old.targetEpoch
	if err = r.verifyReservation(a, p); err != nil {
		return err
	}
	status := "IN_PROGRESS"
	if old.outcome != "" {
		status = old.outcome
	}
	if a.status != status {
		return errRequalification
	}
	if old.outcome != "" {
		return nil
	}
	members, activeKey, activeRaw, err := g.active(a)
	if err != nil {
		return err
	}
	if next.outcome == "" {
		return nil
	}
	counter, err := g.counterSnapshot(a)
	if err != nil {
		return err
	}
	if err = g.unchanged(governedActionWrite{key, raw}, governedActionWrite{activeKey, activeRaw}, counter); err != nil {
		return err
	}
	a.status = next.outcome
	if a.status == "CANCELLED" {
		a.reason = "DISCRETIONARY"
	}
	encoded, err := g.encode(a)
	if err != nil {
		return err
	}
	remaining := make([]governedActionMember, 0, len(members)-1)
	for _, m := range members {
		if !bytes.Equal(m.id, a.id) {
			remaining = append(remaining, m)
		}
	}
	aggregate, err := g.aggregate(remaining)
	if err != nil {
		return err
	}
	return g.save(governedActionWrite{key, encoded}, governedActionWrite{activeKey, aggregate})
}

// F07 checks exact locally currentized target, never a merely prepared body,
// old-current cancellation or an inferred global barrier. Independent holder
// admission checks current authority, plane, account and decision state.
func (r *requalificationRecords) VerifyCurrentizedTarget(token []byte, epoch uint64, hash []byte) error {
	return verifyCurrentizedTargetAt(r.gate, r.current.boundary.stores, token, epoch, hash)
}

// verifyCurrentizedTargetAt is the shared owning record predicate. The shard
// reader and the writer use the same typed head and complete local current
// dependency commitment. A read installs neither phase nor proof.
func verifyCurrentizedTargetAt(gate *LocalDependencyGate, stores []state.AccountsAdapter, token []byte, epoch uint64, hash []byte) error {
	return verifyRegistrationState(stores, func() error {
		h, _, err := readRequalificationHead(gate.codec, gate.current, token)
		if err != nil || h.phase != "CURRENT" && h.phase != "EXECUTED" ||
			epoch != h.targetEpoch || !bytes.Equal(hash, h.targetHash) {
			return keepNodeLocalFault(err, errRequalification)
		}
		return gate.VerifyCurrent(token, epoch, hash, h.dependencies)
	})
}

func (r *requalificationRecords) CurrentSetupFenceBinding(token []byte) (*SetupCurrentFenceBinding, error) {
	var result *SetupCurrentFenceBinding
	err := verifyRegistrationState(r.current.boundary.stores, func() error {
		h, _, err := r.read(token)
		if err != nil {
			return err
		}
		epoch, hash := h.current()
		if r.recovery != nil {
			recovery, _, e := r.recovery.read(token)
			if e != nil {
				return e
			}
			if recovery.phase != "IDLE" {
				epoch, hash = recovery.current()
			}
		}
		if _, err = r.current.current.resolve(token, epoch, hash); err != nil {
			return err
		}
		inactive, roots, err := r.host.CurrentFences(bytes.Clone(token), epoch, bytes.Clone(hash))
		if err != nil {
			return err
		}
		if r.recovery != nil {
			// A read fault of this node is never an active recovery fence.
			if e := r.recovery.inactiveAt(token, epoch, hash); e != nil {
				if !deterministicCause(e) {
					return e
				}
				inactive = false
			}
		}
		var roster [][]byte
		if roots != nil {
			roster = make([][]byte, len(roots))
			for i, root := range roots {
				roster[i] = bytes.Clone(root)
			}
		}
		result = &SetupCurrentFenceBinding{Token: bytes.Clone(token), CEBEpoch: epoch, CEBHash: bytes.Clone(hash),
			PreparedOwnerAbsent: h.phase == "IDLE" || h.phase == "RESUMED", RecoveryFenceInactive: inactive, RootLineages: roster}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (r *requalificationRecords) CurrentSetupRootFence(lineage []byte) (*SetupCurrentRootFence, error) {
	var result *SetupCurrentRootFence
	err := verifyRegistrationState(r.current.boundary.stores, func() error {
		root, err := r.host.CurrentRoot(bytes.Clone(lineage))
		if err != nil {
			return err
		}
		if root == nil {
			return errRequalification
		}
		result = &SetupCurrentRootFence{Lineage: bytes.Clone(root.Lineage), Inactive: root.Inactive}
		return nil
	})
	return result, err
}

// The legacy setup readiness item and seal phase are keyed only by CEB
// epoch. A cancelled continuation can return to that SAME epoch; neither
// old item is a fresh-generation proof. The experimental setup consumers
// must share this owner. Until the qualified generation producer and current
// PA reader (52-Q5) are admitted, keep those consumers closed, without
// resetting SupplyState or PositionTrackingState. The existing production
// setup carrier is not wired to this experimental owner (unchanged work and
// gas schedule); installation requires a coordinated reviewed binding.
func (r *requalificationRecords) verifySetupGeneration(c *registrationRecords, token []byte) error {
	if r.gate.codec.state.accounts != c.state.accounts {
		return errRequalification
	}
	h, _, err := r.read(token)
	if err != nil {
		return err
	}
	if h.phase != "IDLE" {
		return errRequalification
	}
	if r.recovery != nil {
		recovery, _, e := r.recovery.read(token)
		if e != nil || recovery.phase != "IDLE" {
			return keepNodeLocalFault(e, errRequalification)
		}
	}
	return nil
}

var _ SetupCurrentFenceReader = (*requalificationRecords)(nil)
var _ HolderDecisionRequalification = (*requalificationRecords)(nil)
