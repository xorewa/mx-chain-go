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

const recoveryPrefix = core.ProtectedKeyPrefix + "DRWA@programme-recovery@"

var errProgrammeRecovery = errors.New("invalid DRWA programme recovery")

// Private experimental owner. The pre-established role-purpose mapping and
// native evidence are mandatory construction inputs, not executable defaults.
type programmeRecoveryHost interface {
	// Verify establishes the exact loss, successor proof, scoped driver/start
	// authority, longest timelock, NORMAL, native retirement/continuation owner,
	// canonical local application and all independent phase safety predicates.
	// For refresh it verifies the full terminal seal/attestation requirements.
	Verify(*HeaderTimeContext, []byte, []byte, []byte) error
	Reserve([]byte, []byte) error
	IsInterfaceNil() bool
}

type recoveryHead struct {
	token, action, digest, payload, sourceHash, targetHash, dependencies, receipt, predecessor []byte
	sourceEpoch, targetEpoch                                                                   uint64
	sourceLRC, phase                                                                           string
}

func (h recoveryHead) current() (uint64, []byte) {
	switch h.phase {
	case "CURRENT", "CONVERGED", "CLEARING", "EXECUTED", "ATTESTED":
		return h.targetEpoch, h.targetHash
	default:
		return h.sourceEpoch, h.sourceHash
	}
}

func (h recoveryHead) inactive() bool {
	return h.phase == "IDLE" || h.phase == "EXECUTED" || h.phase == "ATTESTED"
}

func (h recoveryHead) encode(c *registrationRecords) ([]byte, error) {
	return c.frame(h.token, h.action, h.digest, h.payload, h.sourceHash, h.targetHash, h.dependencies, h.receipt, h.predecessor,
		binary.BigEndian.AppendUint64(nil, h.sourceEpoch), binary.BigEndian.AppendUint64(nil, h.targetEpoch), []byte(h.sourceLRC), []byte(h.phase))
}

func decodeRecoveryHead(c *registrationRecords, token, raw []byte) (recoveryHead, error) {
	f, e := c.unframe(raw, 13)
	if e != nil || !bytes.Equal(f[0], token) || !vmcommon.ValidateToken(token) || len(f[9]) != 8 || len(f[10]) != 8 || len(f[4]) != c.hasher.Size() {
		return recoveryHead{}, errProgrammeRecovery
	}
	h := recoveryHead{token: f[0], action: f[1], digest: f[2], payload: f[3], sourceHash: f[4], targetHash: f[5], dependencies: f[6], receipt: f[7], predecessor: f[8],
		sourceEpoch: binary.BigEndian.Uint64(f[9]), targetEpoch: binary.BigEndian.Uint64(f[10]), sourceLRC: string(f[11]), phase: string(f[12])}
	if h.phase == "IDLE" {
		if h.sourceEpoch != 1 || h.targetEpoch != 0 || h.sourceLRC != "SETUP" || len(h.action)+len(h.digest)+len(h.payload)+len(h.targetHash)+len(h.dependencies)+len(h.receipt)+len(h.predecessor) != 0 {
			return h, errProgrammeRecovery
		}
		return h, nil
	}
	for _, v := range [][]byte{h.action, h.digest, h.targetHash, h.dependencies, h.receipt, h.predecessor} {
		if len(v) != c.hasher.Size() {
			return h, errProgrammeRecovery
		}
	}
	if h.sourceEpoch == 0 || h.targetEpoch <= h.sourceEpoch {
		return h, errProgrammeRecovery
	}
	f, e = c.unframe(h.payload, 2)
	if e != nil {
		return h, errProgrammeRecovery
	}
	plan, e := decodeRequalificationPlan(c, f[1])
	if e != nil || len(plan.steps) != 0 || h.sourceEpoch != plan.sourceEpoch || !bytes.Equal(h.sourceHash, plan.sourceHash) ||
		!bytes.Equal(h.targetHash, c.hasher.Compute(string(plan.targetBody))) {
		return h, errProgrammeRecovery
	}
	target, e := decodeCEB(c, plan.targetBody)
	if e != nil || target.epoch != h.targetEpoch || !bytes.Equal(target.token, token) {
		return h, errProgrammeRecovery
	}
	deps, e := LocalDependencyCommitment(c.hasher, target.references())
	if e != nil || !bytes.Equal(deps, h.dependencies) {
		return h, errProgrammeRecovery
	}
	switch h.sourceLRC {
	case "SETUP", "SETUP_SEALED", "OPEN", "REQUALIFYING", "WIND_DOWN", "WIND_DOWN_SEALED":
	default:
		return h, errProgrammeRecovery
	}
	switch h.phase {
	case "FENCED", "CLOSED", "DRAINED", "PREPARED", "READY", "CURRENT", "CONVERGED", "CLEARING", "EXECUTED":
	case "ATTESTED":
		if h.sourceLRC != "WIND_DOWN_SEALED" {
			return h, errProgrammeRecovery
		}
	default:
		return h, errProgrammeRecovery
	}
	return h, nil
}

type programmeRecoveryRecords struct {
	requal   *requalificationRecords
	host     programmeRecoveryHost
	classes  recoveryClasses
	purposes map[string][]byte
}

// Class allocations are supplied by the reviewed profile. PR-loss is
// deliberately distinct from PA-loss and from the combined loss ceremony.
type recoveryClasses struct{ pa, pr, both []byte }

func (p *programmeRecoveryRecords) isClass(class []byte) bool {
	return bytes.Equal(class, p.classes.pa) || bytes.Equal(class, p.classes.pr) || bytes.Equal(class, p.classes.both)
}

type programmeRecoveryPayload struct {
	roles        [][]byte
	plan, parent []byte
}

// Linked documents retain their exact third field in the immutable envelope.
// This decoder does not install another recovery head or confer authority.
func decodeProgrammeRecoveryPayload(c *registrationRecords, payload []byte) (programmeRecoveryPayload, error) {
	fields, err := registrationBoundedFields(c, payload, 2, 3, c.maxBytes)
	if err != nil || len(fields[1]) == 0 {
		return programmeRecoveryPayload{}, errProgrammeRecovery
	}
	roles, err := registrationBoundedFields(c, fields[0], 1, 2, c.maxBytes)
	if err != nil {
		return programmeRecoveryPayload{}, errProgrammeRecovery
	}
	body := programmeRecoveryPayload{roles: roles, plan: fields[1]}
	if len(fields) == 3 {
		if len(roles) != 1 || len(fields[2]) != c.hasher.Size() {
			return programmeRecoveryPayload{}, errProgrammeRecovery
		}
		body.parent = fields[2]
	}
	return body, nil
}

func (p *programmeRecoveryRecords) classForRoles(roles [][]byte) ([]byte, error) {
	if len(roles) == 1 {
		switch string(roles[0]) {
		case scopedPA:
			return bytes.Clone(p.classes.pa), nil
		case scopedPR:
			return bytes.Clone(p.classes.pr), nil
		}
	} else if len(roles) == 2 && string(roles[0]) == scopedPA && string(roles[1]) == scopedPR {
		return bytes.Clone(p.classes.both), nil
	}
	return nil, errProgrammeRecovery
}

func (p *programmeRecoveryRecords) classForPayload(payload []byte) ([]byte, error) {
	body, err := decodeProgrammeRecoveryPayload(p.requal.gate.codec, payload)
	if err != nil {
		return nil, err
	}
	return p.classForRoles(body.roles)
}

func (p *programmeRecoveryRecords) matchesClass(class, payload []byte) bool {
	body, err := decodeProgrammeRecoveryPayload(p.requal.gate.codec, payload)
	// Owner decision 246 keeps P11-in-P11 refused. The P11 writer
	// remains serialized; the selected nested bound does not fit its
	// full immutable CEB plan even for an independently eligible other parent.
	// Read-only linked plan consumption is not installation of a successor.
	if err != nil || len(body.parent) != 0 {
		return false
	}
	expected, err := p.classForRoles(body.roles)
	return err == nil && bytes.Equal(class, expected)
}

func newProgrammeRecoveryRecords(r *requalificationRecords, host programmeRecoveryHost, classes recoveryClasses, purposes map[string][]byte) (*programmeRecoveryRecords, error) {
	if r == nil || check.IfNil(host) || r.recovery != nil || len(purposes) != 2 ||
		len(purposes[scopedPA]) == 0 || len(purposes[scopedPR]) == 0 || bytes.Equal(purposes[scopedPA], purposes[scopedPR]) {
		return nil, errProgrammeRecovery
	}
	seen := map[string]bool{}
	for _, class := range [][]byte{classes.pa, classes.pr, classes.both} {
		if len(class) == 0 || bytes.Equal(class, r.class) || seen[string(class)] {
			return nil, errProgrammeRecovery
		}
		seen[string(class)] = true
		if r.gas != nil {
			h, ok := r.gas.host.(*protectedAdmissionHost)
			if !ok || r.gas.recovery != nil {
				return nil, errProgrammeRecovery
			}
			if _, ok = h.classes[string(class)]; !ok {
				return nil, errProgrammeRecovery
			}
		}
	}
	p := &programmeRecoveryRecords{r, host, recoveryClasses{bytes.Clone(classes.pa), bytes.Clone(classes.pr), bytes.Clone(classes.both)}, map[string][]byte{scopedPA: bytes.Clone(purposes[scopedPA]), scopedPR: bytes.Clone(purposes[scopedPR])}}
	r.recovery = p
	if r.gas != nil {
		r.gas.recovery = p
	}
	return p, nil
}

func (p *programmeRecoveryRecords) IsInterfaceNil() bool { return p == nil }

func recoveryRecordKey(codec *registrationRecords, token []byte) ([]byte, error) {
	k, e := requalificationRecordKey(codec, token)
	if e != nil {
		return nil, e
	}
	return append([]byte(recoveryPrefix), k[len(requalificationPrefix):]...), nil
}

func (p *programmeRecoveryRecords) key(token []byte) ([]byte, error) {
	return recoveryRecordKey(p.requal.gate.codec, token)
}

func readRecoveryHead(codec *registrationRecords, current *currentLocalDependencies, token []byte) (recoveryHead, []byte, error) {
	k, e := recoveryRecordKey(codec, token)
	if e != nil {
		return recoveryHead{}, nil, e
	}
	raw, e := current.read(k)
	if e != nil {
		return recoveryHead{}, nil, e
	}
	h, e := decodeRecoveryHead(codec, token, raw)
	return h, raw, e
}

func (p *programmeRecoveryRecords) read(token []byte) (recoveryHead, []byte, error) {
	return readRecoveryHead(p.requal.gate.codec, p.requal.current.current, token)
}

// Payload uses the D03 target-role frame followed by an exact no-admin CEB
// plan. Only the selected unavailable binding(s) may differ. For this
// conservative experiment all non-authority dependencies remain identical.
func (p *programmeRecoveryRecords) plan(token, payload []byte) (plan requalificationPlan, deps, raw []byte, err error) {
	err = verifyRegistrationState(p.requal.current.boundary.stores, func() error {
		var e error
		plan, deps, raw, e = p.planRead(token, payload)
		return e
	})
	return
}

func (p *programmeRecoveryRecords) planRead(token, payload []byte) (requalificationPlan, []byte, []byte, error) {
	r := p.requal
	c := r.gate.codec
	body, e := decodeProgrammeRecoveryPayload(c, payload)
	if e != nil {
		return requalificationPlan{}, nil, nil, e
	}
	want := map[string]bool{}
	for i, role := range body.roles {
		purpose, ok := p.purposes[string(role)]
		if !ok || i > 0 && bytes.Compare(body.roles[i-1], role) >= 0 {
			return requalificationPlan{}, nil, nil, errProgrammeRecovery
		}
		want[string(purpose)] = true
	}
	plan, deps, e := r.planForCurrent(token, body.plan)
	if e != nil || len(plan.steps) != 0 {
		return plan, nil, nil, keepNodeLocalFault(e, errProgrammeRecovery)
	}
	v, e := r.current.current.resolve(token, plan.sourceEpoch, plan.sourceHash)
	if e != nil {
		return plan, nil, nil, e
	}
	old, e := decodeCEB(c, v.body)
	if e != nil {
		return plan, nil, nil, e
	}
	next, e := decodeCEB(c, plan.targetBody)
	if e != nil || len(old.authorities) != len(next.authorities) {
		return plan, nil, nil, errProgrammeRecovery
	}
	for i, a := range old.authorities {
		b := next.authorities[i]
		if !bytes.Equal(a.purpose, b.purpose) {
			return plan, nil, nil, errProgrammeRecovery
		}
		changed := !bytes.Equal(a.setID, b.setID) || a.version != b.version || !bytes.Equal(a.hash, b.hash)
		if changed != want[string(a.purpose)] || changed && (b.version <= a.version || bytes.Equal(a.hash, b.hash)) {
			return plan, nil, nil, errProgrammeRecovery
		}
		delete(want, string(a.purpose))
	}
	if len(want) != 0 {
		return plan, nil, nil, errProgrammeRecovery
	}
	// Re-encode exact predecessor, substituting only allowed fields; includes
	// terminal_semantics_hash, sink, policies, admin, supply, schema and manifest.
	old.epoch, old.authorities = next.epoch, next.authorities
	expected, e := encodeCEB(c, old)
	if e != nil || !bytes.Equal(expected, plan.targetBody) {
		return plan, nil, nil, errProgrammeRecovery
	}
	return plan, deps, body.plan, nil
}

func (p *programmeRecoveryRecords) reserve(a *governedActionRecord) error {
	if !a.protected || !p.matchesClass(a.proposal.class, a.proposal.payload) {
		return errProgrammeRecovery
	}
	plan, deps, raw, e := p.plan(a.proposal.token, a.proposal.payload)
	if e != nil {
		return e
	}
	c := p.requal.gate.codec
	probe := recoveryHead{token: a.proposal.token, action: a.id, digest: a.digest, payload: a.proposal.payload, sourceHash: plan.sourceHash,
		targetHash: c.hasher.Compute(string(plan.targetBody)), dependencies: deps, receipt: a.digest, predecessor: a.digest,
		sourceEpoch: plan.sourceEpoch, targetEpoch: plan.targetEpoch, sourceLRC: "WIND_DOWN_SEALED", phase: "CONVERGED"}
	if _, e = probe.encode(c); e != nil {
		return e
	}
	copy := *a
	copy.proposal.payload = raw
	return p.requal.reserveEpoch(&copy)
}

func (p *programmeRecoveryRecords) initialize(ctx *HeaderTimeContext, token, hash, evidence []byte) error {
	r := p.requal
	return executeWithHeaderTime(r.current.boundary, r.current.source, ctx, func() (*vmcommon.VMOutput, error) {
		return p.initializeInOperation(ctx, token, hash, evidence)
	})
}

func (p *programmeRecoveryRecords) initializeInOperation(ctx *HeaderTimeContext, token, hash, evidence []byte) (*vmcommon.VMOutput, error) {
	h := recoveryHead{token: token, sourceEpoch: 1, sourceHash: hash, sourceLRC: "SETUP", phase: "IDLE"}
	return p.write(ctx, recoveryHead{}, h, nil, evidence, nil)
}

// Start only after protected admission, current execution-floor recheck and
// exact GAS authorization. Retain the predecessor entitlement byte-for-byte.
func (p *programmeRecoveryRecords) begin(ctx *HeaderTimeContext, id, evidence []byte) (*vmcommon.VMOutput, error) {
	r := p.requal
	g := r.gas
	if g == nil {
		return nil, errProgrammeRecovery
	}
	a, _, _, e := g.load(id)
	if e != nil || !a.protected || a.status != "EXECUTABLE" || !p.matchesClass(a.proposal.class, a.proposal.payload) {
		return nil, keepNodeLocalFault(e, errProgrammeRecovery)
	}
	if e = a.window.mayStart(ctx); e != nil {
		return nil, e
	}
	if _, _, _, e = g.active(a); e != nil {
		return nil, e
	}
	if e = verifyRegistrationState(r.current.boundary.stores, func() error {
		return g.host.Authorize(bytes.Clone(a.id), bytes.Clone(a.digest), bytes.Clone(a.envelope), bytes.Clone(evidence))
	}); e != nil {
		return nil, e
	}
	plan, deps, _, e := p.plan(a.proposal.token, a.proposal.payload)
	if e != nil {
		return nil, e
	}
	if e = r.verifyReservation(a, plan); e != nil {
		return nil, e
	}
	old, raw, e := p.read(a.proposal.token)
	if e != nil || !old.inactive() {
		return nil, keepNodeLocalFault(e, errProgrammeRecovery)
	}
	if e = p.inactiveAt(a.proposal.token, plan.sourceEpoch, plan.sourceHash); e != nil {
		return nil, keepNodeLocalFault(e, errProgrammeRecovery)
	}
	h, e := p.startHead(a.proposal.token, a.id, a.digest, a.proposal.payload, plan, deps)
	if e != nil {
		return nil, e
	}
	return p.write(ctx, old, h, raw, evidence, nil)
}

func (p *programmeRecoveryRecords) startHead(token, id, digest, payload []byte, plan requalificationPlan, deps []byte) (recoveryHead, error) {
	r := p.requal
	c := r.gate.codec
	predecessor, raw, e := r.read(token)
	if e != nil || predecessor.phase != "IDLE" && predecessor.phase != "RESUMED" && predecessor.phase != "EXECUTED" && predecessor.phase != "CANCELLED" && predecessor.phase != "CANCEL_CONVERGED" {
		return recoveryHead{}, keepNodeLocalFault(e, errProgrammeRecovery)
	}
	if r.gas != nil && predecessor.phase != "IDLE" {
		if e = r.checkGAS(predecessor, predecessor); e != nil {
			return recoveryHead{}, e
		}
	}
	k, e := c.frame(token)
	if e != nil {
		return recoveryHead{}, e
	}
	lrc, e := r.current.current.read(append([]byte(lifecycleRecordPrefix), k...))
	if e != nil {
		return recoveryHead{}, e
	}
	f, e := c.unframe(lrc, 3)
	if e != nil {
		return recoveryHead{}, e
	}
	if string(f[2]) == "REQUALIFYING" && (predecessor.phase == "IDLE" || predecessor.phase == "RESUMED") {
		prior, _, e := p.read(token)
		if e != nil || prior.phase != "EXECUTED" && prior.phase != "ATTESTED" {
			return recoveryHead{}, keepNodeLocalFault(e, errProgrammeRecovery)
		}
	}
	return recoveryHead{token: token, action: id, digest: digest, payload: payload, sourceHash: plan.sourceHash, sourceEpoch: plan.sourceEpoch, targetEpoch: plan.targetEpoch,
		targetHash: c.hasher.Compute(string(plan.targetBody)), dependencies: deps, receipt: digest, predecessor: c.hasher.Compute(string(raw)), sourceLRC: string(f[2]), phase: "FENCED"}, nil
}

func recoveryLeg(next string) (string, string, string) {
	switch next {
	case "CLOSED":
		return "FENCED", ConvergenceFamilyRebindFence, "FENCE_ACTIVATION_ACK"
	case "DRAINED":
		return "CLOSED", ConvergenceFamilyCEB, "DRWAQuiescenceAck"
	case "PREPARED":
		return "DRAINED", "", ""
	case "READY":
		return "PREPARED", ConvergenceFamilyRecoveryCEB, "PREPARED_ACK"
	case "CURRENT":
		return "READY", "", ""
	case "CONVERGED":
		return "CURRENT", ConvergenceFamilyRecoveryCEB, "CURRENT_ACK"
	case "CLEARING":
		return "CONVERGED", "", ""
	case "EXECUTED":
		return "CLEARING", ConvergenceFamilyRebindFence, "FENCE_CLEAR_ACK"
	case "ATTESTED":
		return "EXECUTED", ConvergenceFamilyRetirement, "TERMINAL_ATTESTATION"
	default:
		return "", "", ""
	}
}

func (p *programmeRecoveryRecords) advance(ctx *HeaderTimeContext, token, id []byte, next string, receipt, evidence []byte, tr *convergenceTransition) error {
	r := p.requal
	return executeWithHeaderTime(r.current.boundary, r.current.source, ctx, func() (*vmcommon.VMOutput, error) {
		old, raw, e := p.read(token)
		prior, _, _ := recoveryLeg(next)
		if e != nil || prior == "" || old.phase != prior || !bytes.Equal(old.action, id) {
			return nil, keepNodeLocalFault(e, errProgrammeRecovery)
		}
		h := old
		h.phase = next
		h.receipt = receipt
		return p.write(ctx, old, h, raw, evidence, tr)
	})
}

// Shards only ingest the exact authenticated canonical start, not a
// requester-provided replacement target.
func (p *programmeRecoveryRecords) replicateStart(ctx *HeaderTimeContext, token, raw, evidence []byte) error {
	r := p.requal
	if r.gas != nil {
		return errProgrammeRecovery
	}
	return executeWithHeaderTime(r.current.boundary, r.current.source, ctx, func() (*vmcommon.VMOutput, error) {
		old, prior, e := p.read(token)
		if e != nil || !old.inactive() {
			return nil, keepNodeLocalFault(e, errProgrammeRecovery)
		}
		h, e := decodeRecoveryHead(r.gate.codec, token, raw)
		if e != nil || h.phase != "FENCED" {
			return nil, errProgrammeRecovery
		}
		plan, deps, _, e := p.plan(token, h.payload)
		if e != nil {
			return nil, e
		}
		if e := p.inactiveAt(token, plan.sourceEpoch, plan.sourceHash); e != nil {
			return nil, keepNodeLocalFault(e, errProgrammeRecovery)
		}
		expected, e := p.startHead(token, h.action, h.digest, h.payload, plan, deps)
		if e != nil {
			return nil, e
		}
		encoded, e := expected.encode(r.gate.codec)
		if e != nil || !bytes.Equal(encoded, raw) {
			return nil, errProgrammeRecovery
		}
		return p.write(ctx, old, h, prior, evidence, nil)
	})
}

func (p *programmeRecoveryRecords) phase(old, h recoveryHead, tr *convergenceTransition) error {
	r := p.requal
	_, family, phase := recoveryLeg(h.phase)
	if r.gas == nil || phase == "" {
		if tr != nil {
			return errProgrammeRecovery
		}
		return nil
	}
	if tr == nil || tr.context == nil || string(tr.context.family) != family || string(tr.context.phase) != phase ||
		!bytes.Equal(tr.context.lineage, old.action) || !bytes.Equal(tr.context.predecessor, old.receipt) ||
		!bytes.Equal(tr.action, old.action) || !bytes.Equal(tr.digest, old.digest) || !bytes.Equal(tr.token, old.token) ||
		!bytes.Equal(tr.target, old.targetHash) || !bytes.Equal(tr.dependencies, old.dependencies) || tr.version != old.targetEpoch ||
		len(tr.shards) != int(r.current.coordinator.NumberOfShards()) {
		return errProgrammeRecovery
	}
	for i, s := range tr.shards {
		if s != uint32(i) {
			return errProgrammeRecovery
		}
	}
	key, binding, e := r.phases.encode(*tr)
	if e != nil {
		return e
	}
	if e = r.phases.host.VerifyTransition(bytes.Clone(binding)); e != nil {
		return e
	}
	progress, e := r.phases.load(key, binding, len(tr.shards))
	if e != nil || progress.status != "COMPLETE" || !progress.full() || !bytes.Equal(progress.commitment, h.receipt) {
		return keepNodeLocalFault(e, errProgrammeRecovery)
	}
	return r.phases.verifyParent(key, binding, len(tr.shards), progress)
}

func (p *programmeRecoveryRecords) checkGAS(old, h recoveryHead) error {
	g := p.requal.gas
	a, key, raw, e := g.load(old.action)
	if e != nil || !a.protected || !p.matchesClass(a.proposal.class, a.proposal.payload) || !bytes.Equal(a.proposal.token, old.token) || !bytes.Equal(a.digest, old.digest) || !bytes.Equal(a.proposal.payload, old.payload) || a.expiry != 0 {
		return keepNodeLocalFault(e, errProgrammeRecovery)
	}
	f, e := g.codec.unframe(a.proposal.payload, 2)
	if e != nil {
		return e
	}
	plan, e := decodeRequalificationPlan(g.codec, f[1])
	if e != nil {
		return e
	}
	plan.targetEpoch = old.targetEpoch
	if e = p.requal.verifyReservation(a, plan); e != nil {
		return e
	}
	if h.phase == "ATTESTED" {
		if a.status != "EXECUTED" {
			return errProgrammeRecovery
		}
		return nil
	}
	if a.status != "IN_PROGRESS" {
		return errProgrammeRecovery
	}
	members, activeKey, activeRaw, e := g.active(a)
	if e != nil {
		return e
	}
	if h.phase != "EXECUTED" {
		return nil
	}
	counter, e := g.counterSnapshot(a)
	if e != nil {
		return e
	}
	if e = g.unchanged(governedActionWrite{key, raw}, governedActionWrite{activeKey, activeRaw}, counter); e != nil {
		return e
	}
	a.status = "EXECUTED"
	encoded, e := g.encode(a)
	if e != nil {
		return e
	}
	var remaining []governedActionMember
	for _, m := range members {
		if !bytes.Equal(m.id, a.id) {
			remaining = append(remaining, m)
		}
	}
	agg, e := g.aggregate(remaining)
	if e != nil {
		return e
	}
	return g.save(governedActionWrite{key, encoded}, governedActionWrite{activeKey, agg})
}

func (p *programmeRecoveryRecords) write(ctx *HeaderTimeContext, old, h recoveryHead, prior, evidence []byte, tr *convergenceTransition) (*vmcommon.VMOutput, error) {
	r := p.requal
	c := r.gate.codec
	if len(evidence) == 0 || len(evidence) > c.maxBytes {
		return nil, errProgrammeRecovery
	}
	encoded, e := h.encode(c)
	if e != nil {
		return nil, e
	}
	if _, e = decodeRecoveryHead(c, h.token, encoded); e != nil {
		return nil, e
	}
	key, e := p.key(h.token)
	if e != nil {
		return nil, e
	}
	epoch, hash := old.current()
	if h.phase == "IDLE" || h.phase == "FENCED" {
		epoch, hash = h.sourceEpoch, h.sourceHash
	}
	lrc := h.sourceLRC
	if h.phase != "IDLE" && h.phase != "FENCED" && lrc != "WIND_DOWN" && lrc != "WIND_DOWN_SEALED" {
		lrc = "REQUALIFYING"
	}
	nextLRC := lrc
	if h.phase == "FENCED" && lrc != "WIND_DOWN" && lrc != "WIND_DOWN_SEALED" {
		nextLRC = "REQUALIFYING"
	}
	prepared := requalificationHead{token: h.token, sourceEpoch: h.sourceEpoch, sourceHash: h.sourceHash, targetEpoch: h.targetEpoch, targetHash: h.targetHash, dependencies: h.dependencies}
	verify := func() error {
		return verifyRegistrationState(r.current.boundary.stores, func() error {
			if h.phase != "IDLE" {
				_, raw, e := r.read(h.token)
				if e != nil || !bytes.Equal(c.hasher.Compute(string(raw)), h.predecessor) {
					return keepNodeLocalFault(e, errProgrammeRecovery)
				}
			}
			if r.gas != nil {
				plane, e := r.host.CurrentPlane()
				if e != nil || plane != "NORMAL" {
					return errProgrammeRecovery
				}
			}
			if h.phase == "READY" || h.phase == "CURRENT" {
				if _, e := r.verifyPrepared(prepared); e != nil {
					return e
				}
			}
			if e := p.phase(old, h, tr); e != nil {
				return e
			}
			return p.host.Verify(ctx, bytes.Clone(prior), bytes.Clone(encoded), bytes.Clone(evidence))
		})
	}
	return r.current.withCurrentAndApply(ctx, h.token, epoch, hash, func(v lifecycleReadView) (*vmcommon.VMOutput, error) {
		if v.lifecycle != lrc || !validCurrentLifecyclePair(v.activation, lrc) {
			return nil, errProgrammeRecovery
		}
		if e := verify(); e != nil {
			return nil, e
		}
		if e := p.host.Reserve(bytes.Clone(prior), bytes.Clone(encoded)); e != nil {
			return nil, e
		}
		return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, nil
	}, func() error {
		if e := verify(); e != nil {
			return e
		}
		_, held, e := r.gate.replica(key)
		if e != nil || !bytes.Equal(held, prior) {
			return keepNodeLocalFault(e, errProgrammeRecovery)
		}
		if h.phase == "FENCED" && old.phase != "IDLE" {
			history, e := c.frame(h.token, old.action)
			if e != nil {
				return e
			}
			if e = r.gate.install(append([]byte(recoveryPrefix+"history@"), history...), prior); e != nil {
				return e
			}
		}
		if h.phase == "PREPARED" {
			plan, _, _, e := p.plan(h.token, h.payload)
			if e != nil {
				return e
			}
			target, e := r.gate.installBody(h.token, h.targetEpoch, plan.targetBody)
			if e != nil || !bytes.Equal(target, h.targetHash) {
				return keepNodeLocalFault(e, errProgrammeRecovery)
			}
		}
		if h.phase == "CURRENT" {
			if e := r.installBoundCurrent(prepared); e != nil {
				return e
			}
			if e := verifyRegistrationState(r.current.boundary.stores, func() error { return r.gate.VerifyCurrent(h.token, h.targetEpoch, h.targetHash, h.dependencies) }); e != nil {
				return e
			}
		}
		if r.gas != nil && h.phase != "IDLE" && h.phase != "FENCED" {
			if e := p.checkGAS(old, h); e != nil {
				return e
			}
		}
		newEpoch, _ := h.current()
		id, e := c.frame(h.token)
		if e != nil {
			return e
		}
		value, e := c.frame(h.token, binary.BigEndian.AppendUint64(nil, newEpoch), []byte(nextLRC))
		if e != nil {
			return e
		}
		account, e := c.state.systemAccount()
		if e != nil {
			return e
		}
		if e = account.SaveKeyValue(key, encoded); e != nil {
			return e
		}
		if e = account.SaveKeyValue(append([]byte(lifecycleRecordPrefix), id...), value); e != nil {
			return e
		}
		return c.state.accounts.SaveAccount(account)
	})
}

// Explicit current head, local canonical pointer, and no active/incomplete
// fence. Missing records and lagging generations deny.
func (p *programmeRecoveryRecords) inactiveAt(token []byte, epoch uint64, hash []byte) error {
	r := p.requal
	return verifyInactiveRecoveryAt(r.gate.codec, r.current.current, r.current.boundary.stores, token, epoch, hash)
}

// verifyInactiveRecoveryAt is shared by the owning writer and the local F07
// read-only verifier. Neither a missing head nor a stale IDLE implies inactivity.
func verifyInactiveRecoveryAt(codec *registrationRecords, current *currentLocalDependencies, stores []state.AccountsAdapter, token []byte, epoch uint64, hash []byte) error {
	return verifyRegistrationState(stores, func() error {
		h, _, e := readRecoveryHead(codec, current, token)
		if e != nil {
			return e
		}
		if !h.inactive() {
			return errProgrammeRecovery
		}
		actual, body := h.current()
		if h.phase == "IDLE" {
			// Genesis absence only follows the ordinary requalification
			// owner's exact local current binding; a stale IDLE cannot
			// attest a recovery successor at another epoch.
			ordinary, _, e := readRequalificationHead(codec, current, token)
			if e != nil {
				return e
			}
			actual, body = ordinary.current()
		}
		if actual != epoch || !bytes.Equal(body, hash) {
			return errProgrammeRecovery
		}
		_, e = current.resolve(token, epoch, hash)
		return e
	})
}

func (p *programmeRecoveryRecords) VerifyHolderDecisionFence(token []byte, epoch uint64) error {
	hash, _, e := p.requal.gate.VerifyCurrentEpoch(token, epoch)
	if e != nil {
		return e
	}
	return p.inactiveAt(token, epoch, hash)
}

// The terminal attestation receipt is available only after the fresh
// exact-current all-shard terminal phase, after recovery completion.
func (p *programmeRecoveryRecords) terminalAttestation(token []byte, epoch uint64, hash []byte) ([]byte, error) {
	r := p.requal
	return readRecoveryTerminalAttestationAt(r.gate.codec, r.current.current, r.current.boundary.stores, token, epoch, hash)
}

func readRecoveryTerminalAttestationAt(c *registrationRecords, current *currentLocalDependencies, stores []state.AccountsAdapter, token []byte, epoch uint64, hash []byte) ([]byte, error) {
	var receipt []byte
	e := verifyRegistrationState(stores, func() error {
		h, _, e := readRecoveryHead(c, current, token)
		if e != nil || h.phase != "ATTESTED" || h.targetEpoch != epoch || !bytes.Equal(h.targetHash, hash) {
			return keepNodeLocalFault(e, errProgrammeRecovery)
		}
		if _, e = current.resolve(token, epoch, hash); e != nil {
			return e
		}
		k, e := c.frame(token)
		if e != nil {
			return e
		}
		want, e := c.frame(token, binary.BigEndian.AppendUint64(nil, epoch), []byte("WIND_DOWN_SEALED"))
		if e != nil {
			return e
		}
		held, e := current.read(append([]byte(lifecycleRecordPrefix), k...))
		if e != nil || !bytes.Equal(held, want) {
			return keepNodeLocalFault(e, errProgrammeRecovery)
		}
		receipt = bytes.Clone(h.receipt)
		return nil
	})
	return receipt, e
}

var _ HolderDecisionFence = (*programmeRecoveryRecords)(nil)
