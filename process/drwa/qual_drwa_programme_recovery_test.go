package drwa

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type qualRecoveryHost struct {
	fail, reserveFail, lateFail   bool
	calls                         int
	essentialRole, essentialPhase string
}

// Test-scoped supplier of programmeRecoveryPhaseAuthorityReader. A native
// authenticated driver mandate is not inferred from the prior signer floor.
func (h *qualRecoveryHost) VerifyRecoveryEssentialRole(req protectedRecoveryDependencyRequest, head recoveryHead) error {
	if h.essentialRole == "" || req.target != h.essentialRole || head.phase != h.essentialPhase ||
		!bytes.Equal(req.parent, head.action) || !bytes.Equal(req.parentDigest, head.digest) ||
		!bytes.Equal(req.token, head.token) {
		return errProgrammeRecovery
	}
	return nil
}

func (h *qualRecoveryHost) IsInterfaceNil() bool { return h == nil }
func (h *qualRecoveryHost) Verify(_ *HeaderTimeContext, _, _, evidence []byte) error {
	h.calls++
	if h.fail || h.lateFail && h.calls%2 == 0 || len(evidence) == 0 {
		return errProgrammeRecovery
	}
	return nil // synthetic loss, successor possession, driver, retirement, phase and terminal premises
}
func (h *qualRecoveryHost) Reserve(_, _ []byte) error {
	if h.reserveFail {
		return errProgrammeRecovery
	}
	return nil
}

var qualRecoveryClasses = recoveryClasses{[]byte(sp228Recovery + "-PA"), []byte(sp228Recovery + "-PR"), []byte(sp228Recovery + "-PA-PR")}

var qualRecoveryPurposes = map[string][]byte{scopedPA: []byte("PROGRAM_ADMINISTRATION"), scopedPR: []byte("PROGRAM_RECOVERY")}

type qualRecoveryFixture struct {
	*qualRequalificationFixture
	p       *programmeRecoveryRecords
	w       *sp228World
	rh      *qualRecoveryHost
	payload []byte
	target  *sp238CEB
	roles   []string
}

func newQualRecovery(t *testing.T, source string, roles ...string) *qualRecoveryFixture {
	f := qualRequalNew(t, 0, "SETUP")
	w := sp228WorldNew(t, 4, 2, 2)
	w.store, w.boundary, w.clock, w.ctx = f.node.store, f.node.boundary, f.clock, f.ctx
	subjects := w.subjects()
	subjects[string(f.owner.class)] = governedClassSubject{governedSubjectToken, true}
	for _, class := range [][]byte{qualRecoveryClasses.pa, qualRecoveryClasses.pr, qualRecoveryClasses.both} {
		subjects[string(class)] = governedClassSubject{governedSubjectToken, true}
	}
	var e error
	w.g, e = newProtectedGovernedActionRecords(w.store, w.boundary, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096, []byte("n"), w.total, w.ordinary, w.protected, w.owner, qualClockSource(w.clock, w.store), subjects,
		protectedAdmissionPolicy{classes: [][]byte{qualRecoveryClasses.pa, qualRecoveryClasses.pr, qualRecoveryClasses.both}, scopes: w, reader: w, limits: w.limits(), retainedBytes: w.share})
	require.NoError(t, e)
	f.owner.gas, w.g.requalification, f.g = w.g, f.owner, w.g
	for _, class := range []string{string(qualRecoveryClasses.pa), string(qualRecoveryClasses.pr), string(qualRecoveryClasses.both), sp228Ordinary} {
		require.NoError(t, w.g.initialize(w.ctx, w.subject(sp238SToken), []byte(class), []byte(sp238SToken)))
	}
	h := &qualRecoveryHost{}
	p, e := newProgrammeRecoveryRecords(f.owner, h, qualRecoveryClasses, qualRecoveryPurposes)
	require.NoError(t, e)
	token := f.genesis.body.token
	require.Error(t, p.VerifyHolderDecisionFence(token, 1))
	require.NoError(t, p.initialize(w.ctx, token, f.genesis.hash, qualRequalEvidence()))
	f.deny(func() error { return p.initialize(w.ctx, token, f.genesis.hash, qualRequalEvidence()) })
	require.NoError(t, p.VerifyHolderDecisionFence(token, 1))
	qualRecoveryLRC(t, f.node, source)
	target := sp238NewCEB(t, sp238SToken, 2, "preserve-and-close", func(b *cebBody) {
		b.tokenType = f.genesis.body.tokenType
		b.supplyOrigin, b.supplyOriginShard = f.genesis.body.supplyOrigin, f.genesis.body.supplyOriginShard
		for i, a := range b.authorities {
			for _, role := range roles {
				if bytes.Equal(a.purpose, qualRecoveryPurposes[role]) {
					b.authorities[i].version = 2
					b.authorities[i].hash = sp226Hash([]byte("successor-" + string(a.purpose)))
				}
			}
		}
	})
	for i, r := range target.references {
		if bytes.Equal(r.Version, sp228U64(2)) && bytes.HasPrefix(r.Kind, []byte(cebAuthorityKind)) {
			target.materials[i] = []byte("successor-" + string(r.Kind[len(cebAuthorityKind):]))
		}
	}
	for i, r := range target.references {
		require.NoError(t, f.node.gate.installDependency(r, target.materials[i]))
	}
	frames := [][]byte{}
	for _, role := range roles {
		frames = append(frames, []byte(role))
	}
	payload := qualRecordFrame(qualRecordFrame(frames...), qualRecordFrame(sp228U64(1), f.genesis.hash, qualRecordFrame(target.raw, nil)))
	return &qualRecoveryFixture{f, p, w, h, payload, target, roles}
}
func qualRecoveryLRC(t *testing.T, n *sp238SNode, source string) {
	n.put(sp238SLifecycleKey(sp238SToken), sp238SLifecycle(sp238SToken, 1, source))
	if source == "WIND_DOWN" || source == "WIND_DOWN_SEALED" {
		key := append([]byte(registrationActivationPrefix), []byte(sp238SToken)...)
		f, e := n.codec.unframe(n.value(key), 4)
		require.NoError(t, e)
		n.put(key, qualRecordFrame(f[0], f[1], []byte("WindDownDeny"), f[3]))
	}
}

// A recovery host may not arm an ordinary expiry-controlled mutation. The
// records owner rejects even an otherwise valid start under that host result.
type qualRecoveryArmedStart struct{ governedActionHost }

func (*qualRecoveryArmedStart) Start(_, _, _, _ []byte) (bool, HeaderMilliseconds, error) {
	return true, 1, nil
}

func (f *qualRecoveryFixture) startRecovery() {
	t, w := f.t, f.w
	class, e := f.p.classForPayload(f.payload)
	require.NoError(t, e)
	proposal := w.proposal(string(class), sp238SToken, f.payload)
	row, ok := sp228Matrix(f.roles, true)
	require.True(t, ok)
	w.claim(proposal, true, f.roles...)
	admission := w.admission(proposal, row.proposer, row.admission)
	// Fill ordinary capacity before admission. It cannot consume the protected
	// slot; a valid recovery is visible in the SAME aggregate.
	for i := len(w.occupancy(sp238SToken).ordinary); i < 2; i++ {
		_, e := w.ordinaryProposal(sp238SToken)
		require.NoError(t, e)
	}
	_, e = w.ordinaryProposal(sp238SToken)
	require.Error(t, e)
	f.deny(func() error { _, e := w.g.proposeAdmitted(w.ctx, proposal, nil); return e })
	// Even the correct D03 certificates cannot make a different
	// loss ceremony's class consume this target.
	wrong := qualRecoveryClasses.pr
	if bytes.Equal(wrong, class) {
		wrong = qualRecoveryClasses.pa
	}
	wrongProposal := w.proposal(string(wrong), sp238SToken, f.payload)
	w.claim(wrongProposal, true, f.roles...)
	wrongAdmission := w.admission(wrongProposal, row.proposer, row.admission)
	f.deny(func() error { _, e := w.g.proposeAdmitted(w.ctx, wrongProposal, wrongAdmission); return e })
	id, e := w.submit(proposal, admission)
	require.NoError(t, e)
	f.action = id
	require.Len(t, w.occupancy(sp238SToken).ordinary, 2)
	require.Len(t, w.occupancy(sp238SToken).protected, 1)
	w.at(w.now + 5)
	f.ctx = w.ctx
	cert := w.execution(id, row.execution...)
	f.deny(func() error { return w.g.start(w.ctx, id, cert) })
	require.NoError(t, w.g.authorize(w.ctx, id, cert))
	w.status[string(id)] = "EXECUTABLE"
	at := w.now
	w.at(uint64(proposal.until))
	f.deny(func() error {
		return f.node.boundary.Execute(func() (*vmcommon.VMOutput, error) { return f.p.begin(w.ctx, id, cert) })
	})
	w.at(at)
	f.ctx = w.ctx
	f.deny(func() error { return w.g.start(w.ctx, id, []byte("wrong")) })
	originalHost := w.g.host
	w.g.host = &qualRecoveryArmedStart{originalHost}
	f.deny(func() error { return w.g.start(w.ctx, id, cert) })
	w.g.host = originalHost
	f.rh.fail = true
	f.deny(func() error { return w.g.start(w.ctx, id, cert) })
	f.rh.fail = false
	f.faultMatrix(func() error { return w.g.start(w.ctx, id, cert) })
	a, _, _, e := w.g.load(id)
	require.NoError(t, e)
	require.Equal(t, "IN_PROGRESS", a.status)
}

func (f *qualRecoveryFixture) headRecovery() recoveryHead {
	h, _, e := f.p.read(f.genesis.body.token)
	require.NoError(f.t, e)
	return h
}

func (f *qualRecoveryFixture) phaseRecovery(next string, missing bool) (*convergenceTransition, []byte) {
	t := f.t
	h := f.headRecovery()
	_, family, phase := recoveryLeg(next)
	if phase == "" {
		return nil, sp226Hash([]byte(next))
	}
	set := qualRecordFrame([]byte{0, 0, 0, 0}, []byte{0, 0, 0, 1}, []byte{0, 0, 0, 2})
	tr := convergenceTransition{action: h.action, digest: h.digest, token: h.token, target: h.targetHash, dependencies: h.dependencies, version: h.targetEpoch, shards: []uint32{0, 1, 2}, requiredSet: sp226Hash(set),
		context: &convergencePhaseContext{family: []byte(family), phase: []byte(phase), lineage: h.action, predecessor: h.receipt}}
	key, binding, e := f.owner.phases.encode(tr)
	require.NoError(t, e)
	host := &qualConvergenceHost{t: t, store: f.node.store, key: key, binding: binding, acks: map[string]uint32{}, faults: map[string]error{}, hooks: map[string]func(){}}
	f.ph.rows[string(binding)] = host
	require.NoError(t, f.owner.phases.create(tr))
	acks := make([][]byte, 3)
	for i, shard := range tr.shards {
		local := bytes.Repeat([]byte{byte(i + 5)}, 32)
		ack := qualRecordFrame(binding, binary.BigEndian.AppendUint32(nil, shard), local)
		host.acks[string(ack)] = shard
		acks[i] = sp226Hash(ack)
		if missing && i == 2 {
			continue
		}
		require.NoError(t, f.owner.phases.acknowledge(tr, shard, local, []byte("synthetic-S-R-H-M-B-proof")))
	}
	receipt := sp226Hash(qualRecordFrame(binding, []byte{7}, qualRecordFrame(acks...)))
	if !missing {
		require.NoError(t, f.owner.phases.complete(tr))
	}
	return &tr, receipt
}

func (f *qualRecoveryFixture) advanceRecovery(next string, tr *convergenceTransition, receipt []byte) {
	call := func() error {
		return f.p.advance(f.ctx, f.genesis.body.token, f.action, next, receipt, qualRequalEvidence(), tr)
	}
	f.rh.fail = true
	f.deny(call)
	f.rh.fail = false
	f.host.plane = "FAIL_SAFE"
	f.deny(call)
	f.host.plane = "NORMAL"
	f.host.badPlane = true
	f.deny(call)
	f.host.badPlane = false
	f.deny(func() error { return f.p.advance(f.ctx, f.genesis.body.token, f.action, next, receipt, nil, tr) })
	f.deny(func() error {
		return f.p.advance(f.ctx, f.genesis.body.token, []byte("wrong"), next, receipt, qualRequalEvidence(), tr)
	})
	if tr != nil {
		f.deny(func() error {
			return f.p.advance(f.ctx, f.genesis.body.token, f.action, next, receipt, qualRequalEvidence(), nil)
		})
		bad := *tr
		bad.shards = []uint32{0, 1, 3}
		f.deny(func() error {
			return f.p.advance(f.ctx, f.genesis.body.token, f.action, next, receipt, qualRequalEvidence(), &bad)
		})
		bad = *tr
		bad.requiredSet = sp226Hash([]byte("wrong"))
		f.deny(func() error {
			return f.p.advance(f.ctx, f.genesis.body.token, f.action, next, receipt, qualRequalEvidence(), &bad)
		})
		_, binding, e := f.owner.phases.encode(*tr)
		require.NoError(f.t, e)
		phaseHost := f.ph.rows[string(binding)]
		phaseHost.faults["transition"] = errProgrammeRecovery
		f.deny(call)
		delete(phaseHost.faults, "transition")
		f.ph.parentError = errProgrammeRecovery
		f.deny(call)
		f.ph.parentError = nil
	} else {
		f.deny(func() error {
			return f.p.advance(f.ctx, f.genesis.body.token, f.action, next, receipt, qualRequalEvidence(), &convergenceTransition{})
		})
	}
	f.rh.reserveFail = true
	f.deny(call)
	f.rh.reserveFail = false
	f.rh.calls = 0
	f.rh.lateFail = true
	f.deny(call)
	f.rh.lateFail = false
	require.NoError(f.t, call())
	f.deny(call)
	require.Equal(f.t, next, f.headRecovery().phase)
}

func TestQualDRWAProgrammeRecoveryPAAndPR(t *testing.T) {
	for _, tc := range []struct {
		source string
		roles  []string
	}{{"OPEN", []string{scopedPA}}, {"SETUP_SEALED", []string{scopedPR}}, {"SETUP", []string{scopedPA, scopedPR}}, {"WIND_DOWN", []string{scopedPA}}} {
		t.Run(tc.source, func(t *testing.T) {
			f := newQualRecovery(t, tc.source, tc.roles...)
			token := f.genesis.body.token
			q, e := NewSetupCurrentFenceVerifier(f.owner, 4, 64)
			require.NoError(t, e)
			require.NoError(t, q.VerifyNoProhibitedOwnerOrFence(token, 1, f.genesis.hash))
			f.startRecovery()
			require.Error(t, q.VerifyNoProhibitedOwnerOrFence(token, 1, f.genesis.hash))
			for _, next := range []string{"CLOSED", "DRAINED", "PREPARED", "READY", "CURRENT", "CONVERGED", "CLEARING", "EXECUTED"} {
				tr, receipt := f.phaseRecovery(next, false)
				if tc.source == "OPEN" && (next == "PREPARED" || next == "CURRENT" || next == "EXECUTED" || next == "CLOSED") {
					f.faultMatrix(func() error { return f.p.advance(f.ctx, token, f.action, next, receipt, qualRequalEvidence(), tr) })
				} else {
					f.advanceRecovery(next, tr, receipt)
				}
				if next != "EXECUTED" {
					require.Error(t, f.p.VerifyHolderDecisionFence(token, 1))
					require.Error(t, f.p.VerifyHolderDecisionFence(token, 2))
				}
			}
			require.NoError(t, q.VerifyNoProhibitedOwnerOrFence(token, 2, f.target.hash))
			require.Error(t, q.VerifyNoProhibitedOwnerOrFence(token, 1, f.genesis.hash))
			require.NoError(t, f.p.VerifyHolderDecisionFence(token, 2))
			require.Error(t, f.p.VerifyHolderDecisionFence(token, 1))
			require.Error(t, f.owner.verifySetupGeneration(f.node.codec, token))
			require.Len(t, f.w.occupancy(sp238SToken).ordinary, 2)
			require.Empty(t, f.w.occupancy(sp238SToken).protected)
			a, _, _, e := f.w.g.load(f.action)
			require.NoError(t, e)
			require.Equal(t, "EXECUTED", a.status)
			want := "REQUALIFYING"
			if tc.source == "WIND_DOWN" {
				want = tc.source
			}
			require.Equal(t, sp238SLifecycle(sp238SToken, 2, want), f.node.value(sp238SLifecycleKey(sp238SToken)))
		})
	}
}

func TestQualDRWAProgrammeRecoverySealedThreeShards(t *testing.T) {
	f := newQualRecovery(t, "WIND_DOWN_SEALED", scopedPR)
	token := f.genesis.body.token
	f.startRecovery()
	var shards []*sp238SNode
	var ps []*programmeRecoveryRecords
	for i := uint32(0); i < 3; i++ {
		// Initialize before installing the synthetic wind-down lifecycle.
		n := sp238SShard(t, i, f.genesis, sp238SActivation(f.node))
		qualRecoveryLRC(t, n, "SETUP")
		key := append([]byte(registrationActivationPrefix), token...)
		af, e := n.codec.unframe(n.value(key), 4)
		require.NoError(t, e)
		n.put(key, qualRecordFrame(af[0], af[1], []byte("Active"), af[3]))
		r, e := newRequalificationRecords(n.reader, &qualRequalificationHost{plane: "NORMAL"}, nil, f.owner.class, nil)
		require.NoError(t, e)
		require.NoError(t, r.initialize(n.context, token, f.genesis.hash, qualRequalEvidence()))
		p, e := newProgrammeRecoveryRecords(r, &qualRecoveryHost{}, qualRecoveryClasses, qualRecoveryPurposes)
		require.NoError(t, e)
		require.NoError(t, p.initialize(n.context, token, f.genesis.hash, qualRequalEvidence()))
		qualRecoveryLRC(t, n, "WIND_DOWN_SEALED")
		_, raw, e := f.p.read(token)
		require.NoError(t, e)
		for _, bad := range [][]byte{nil, []byte("bad")} {
			require.Error(t, p.replicateStart(n.context, token, bad, qualRequalEvidence()))
		}
		h := f.headRecovery()
		mismatch := h
		mismatch.predecessor = sp226Hash([]byte("wrong"))
		bad, e := mismatch.encode(n.codec)
		require.NoError(t, e)
		require.Error(t, p.replicateStart(n.context, token, bad, qualRequalEvidence()))
		// A structurally valid head can name a disallowed target role.
		mismatch = h
		fields, e := n.codec.unframe(h.payload, 2)
		require.NoError(t, e)
		mismatch.payload = qualRecordFrame(qualRecordFrame([]byte("unknown")), fields[1])
		bad, e = mismatch.encode(n.codec)
		require.NoError(t, e)
		require.Error(t, p.replicateStart(n.context, token, bad, qualRequalEvidence()))
		require.NoError(t, p.replicateStart(n.context, token, raw, qualRequalEvidence()))
		root, journal := n.root(), n.store.JournalLen()
		require.Error(t, p.replicateStart(n.context, token, raw, qualRequalEvidence()))
		require.Equal(t, root, n.root())
		require.Equal(t, journal, n.store.JournalLen())
		for j, ref := range f.target.references {
			require.NoError(t, n.gate.installDependency(ref, f.target.materials[j]))
		}
		shards = append(shards, n)
		ps = append(ps, p)
	}
	tr, receipt := f.phaseRecovery("CLOSED", true)
	f.deny(func() error { return f.p.advance(f.ctx, token, f.action, "CLOSED", receipt, qualRequalEvidence(), tr) })
	require.NoError(t, f.owner.phases.acknowledge(*tr, 2, bytes.Repeat([]byte{7}, 32), []byte("synthetic-S-R-H-M-B-proof")))
	require.NoError(t, f.owner.phases.complete(*tr))
	f.advanceRecovery("CLOSED", tr, receipt)
	for i, p := range ps {
		require.NoError(t, p.advance(shards[i].context, token, f.action, "CLOSED", receipt, qualRequalEvidence(), nil))
	}
	for _, next := range []string{"DRAINED", "PREPARED", "READY", "CURRENT", "CONVERGED", "CLEARING", "EXECUTED", "ATTESTED"} {
		tr, receipt = f.phaseRecovery(next, false)
		f.advanceRecovery(next, tr, receipt)
		count := 3
		if next == "CURRENT" {
			count = 2
		}
		for i := 0; i < count; i++ {
			require.NoError(t, ps[i].advance(shards[i].context, token, f.action, next, receipt, qualRequalEvidence(), nil))
		}
		if next == "CURRENT" {
			require.Error(t, ps[2].VerifyHolderDecisionFence(token, 1))
			require.Error(t, ps[2].VerifyHolderDecisionFence(token, 2))
			require.Error(t, shards[2].gate.VerifyRecoveryClosureFence(token, 1, f.genesis.hash))
			require.Error(t, shards[2].gate.VerifyRecoveryClosureFence(token, 2, f.target.hash))
			require.Equal(t, sp238SLifecycle(sp238SToken, 1, "WIND_DOWN_SEALED"), shards[2].value(sp238SLifecycleKey(sp238SToken)))
			require.NoError(t, ps[2].advance(shards[2].context, token, f.action, next, receipt, qualRequalEvidence(), nil))
		}
		if next != "ATTESTED" {
			_, e := f.p.terminalAttestation(token, 2, f.target.hash)
			require.Error(t, e)
			for _, n := range shards {
				_, e = n.gate.ReadRecoveryTerminalAttestation(token, 2, f.target.hash)
				require.Error(t, e)
			}
		}
		if next != "EXECUTED" && next != "ATTESTED" {
			for _, n := range shards {
				require.Error(t, n.gate.VerifyRecoveryClosureFence(token, 1, f.genesis.hash))
				require.Error(t, n.gate.VerifyRecoveryClosureFence(token, 2, f.target.hash))
			}
		}
	}
	for i, p := range ps {
		require.Equal(t, sp238SLifecycle(sp238SToken, 2, "WIND_DOWN_SEALED"), shards[i].value(sp238SLifecycleKey(sp238SToken)))
		_, e := p.terminalAttestation(token, 1, f.genesis.hash)
		require.Error(t, e)
		got, e := p.terminalAttestation(token, 2, f.target.hash)
		require.NoError(t, e)
		require.Equal(t, receipt, got)
		// The shared native reader is an additional fence only. The
		// independent terminal seal still dominates closure policy.
		require.NoError(t, shards[i].gate.VerifyRecoveryClosureFence(token, 2, f.target.hash))
		local, e := shards[i].gate.ReadRecoveryTerminalAttestation(token, 2, f.target.hash)
		require.NoError(t, e)
		require.Equal(t, receipt, local)
	}
	got, e := f.p.terminalAttestation(token, 2, f.target.hash)
	require.NoError(t, e)
	require.Equal(t, receipt, got)
	lrcKey := sp238SLifecycleKey(sp238SToken)
	held := f.node.value(lrcKey)
	f.node.put(lrcKey, sp238SLifecycle(sp238SToken, 2, "RETIRED"))
	_, e = f.p.terminalAttestation(token, 2, f.target.hash)
	require.Error(t, e)
	f.node.put(lrcKey, held)
	c := f.owner.gate.codec
	original := c.marshaller
	meter := &pendingFinalTestMarshalizer{Marshalizer: original}
	c.marshaller = meter
	_, e = f.p.terminalAttestation(token, 2, f.target.hash)
	c.marshaller = original
	require.NoError(t, e)
	for i := 1; i <= meter.calls; i++ {
		c.marshaller = &pendingFinalTestMarshalizer{Marshalizer: original, faultAt: i}
		_, e = f.p.terminalAttestation(token, 2, f.target.hash)
		c.marshaller = original
		require.Error(t, e)
	}
}

func TestQualDRWAProgrammeRecoveryMalformed(t *testing.T) {
	f := newQualRecovery(t, "OPEN", scopedPA)
	p, c, token := f.p, f.owner.gate.codec, f.genesis.body.token
	require.False(t, p.IsInterfaceNil())
	require.True(t, (*programmeRecoveryRecords)(nil).IsInterfaceNil())
	_, e := p.key([]byte("bad"))
	require.Error(t, e)
	_, _, e = p.read([]byte("bad"))
	require.Error(t, e)
	_, e = newProgrammeRecoveryRecords(nil, f.rh, p.classes, qualRecoveryPurposes)
	require.Error(t, e)
	_, e = newProgrammeRecoveryRecords(f.owner, f.rh, p.classes, qualRecoveryPurposes)
	require.Error(t, e)
	r := *f.owner
	r.recovery = nil
	saved := r.gas
	r.gas = f.qualRequalificationFixture.g
	oldHost := saved.host
	saved.host = f.gasHost
	_, e = newProgrammeRecoveryRecords(&r, f.rh, p.classes, qualRecoveryPurposes)
	require.Error(t, e)
	saved.host = oldHost
	oldP := saved.recovery
	saved.recovery = nil
	_, e = newProgrammeRecoveryRecords(&r, f.rh, recoveryClasses{[]byte("not-protected"), qualRecoveryClasses.pr, qualRecoveryClasses.both}, qualRecoveryPurposes)
	require.Error(t, e)
	saved.recovery = oldP
	require.Error(t, p.replicateStart(f.ctx, token, nil, qualRequalEvidence()))
	require.Error(t, p.reserve(&governedActionRecord{}))
	_, idle, e := p.read(token)
	require.NoError(t, e)
	h, _, e := p.read(token)
	require.NoError(t, e)
	h.targetEpoch = 2
	bad, e := h.encode(c)
	require.NoError(t, e)
	_, e = decodeRecoveryHead(c, token, bad)
	require.Error(t, e)
	_, e = decodeRecoveryHead(c, []byte("wrong"), idle)
	require.Error(t, e)
	flds, e := c.unframe(f.payload, 2)
	require.NoError(t, e)
	plan, _, _, e := p.plan(token, f.payload)
	require.NoError(t, e)
	for _, bad := range [][]byte{nil, qualRecordFrame(nil, flds[1]), qualRecordFrame(qualRecordFrame([]byte("unknown")), flds[1]), qualRecordFrame(qualRecordFrame([]byte(scopedPA), []byte(scopedPA)), flds[1]), qualRecordFrame(flds[0], nil), qualRecordFrame(qualRecordFrame([]byte(scopedPR)), flds[1])} {
		_, _, _, e = p.plan(token, bad)
		require.Error(t, e)
	}
	for _, edit := range []func(*cebBody){
		func(b *cebBody) { b.terminalSemanticsHash = sp226Hash([]byte("different")) },
		func(b *cebBody) { b.eligibilityPolicy = []byte("different") },
		func(b *cebBody) { b.authorities = b.authorities[:1] },
		func(b *cebBody) { b.authorities[0].purpose = []byte("other-purpose") },
	} {
		target, e := decodeCEB(c, plan.targetBody)
		require.NoError(t, e)
		edit(target)
		sp238SortCEB(target)
		raw, e := encodeCEB(c, target)
		require.NoError(t, e)
		_, _, _, e = p.plan(token, qualRecordFrame(flds[0], qualRecordFrame(sp228U64(1), f.genesis.hash, qualRecordFrame(raw, nil))))
		require.Error(t, e)
	}
	// Every encoding/decoding failure in the exact read-only plan must deny.
	base := c.marshaller
	meter := &pendingFinalTestMarshalizer{Marshalizer: base}
	c.marshaller = meter
	_, _, _, e = p.plan(token, f.payload)
	c.marshaller = base
	require.NoError(t, e)
	for i := 1; i <= meter.calls; i++ {
		c.marshaller = &pendingFinalTestMarshalizer{Marshalizer: base, faultAt: i}
		_, _, _, e = p.plan(token, f.payload)
		c.marshaller = base
		require.Error(t, e)
	}
	f.startRecovery()
	h, raw, e := p.read(token)
	require.NoError(t, e)
	for _, edit := range []func(*recoveryHead){
		func(h *recoveryHead) { h.action = nil }, func(h *recoveryHead) { h.sourceEpoch = 0 }, func(h *recoveryHead) { h.sourceLRC = "RETIRED" },
		func(h *recoveryHead) { h.phase = "unknown" }, func(h *recoveryHead) { h.phase = "ATTESTED" }, func(h *recoveryHead) { h.payload = nil },
		func(h *recoveryHead) { h.targetHash = sp226Hash([]byte("wrong")) }, func(h *recoveryHead) { h.dependencies = sp226Hash([]byte("wrong")) },
		func(h *recoveryHead) { h.targetEpoch++ },
	} {
		badHead := h
		edit(&badHead)
		bad, e := badHead.encode(c)
		require.NoError(t, e)
		_, e = decodeRecoveryHead(c, token, bad)
		require.Error(t, e)
	}
	key, e := p.key(token)
	require.NoError(t, e)
	for _, bad := range [][]byte{nil, []byte("bad")} {
		f.node.put(key, bad)
		require.Error(t, p.inactiveAt(token, 1, f.genesis.hash))
		_, _, e = p.read(token)
		require.Error(t, e)
	}
	f.node.put(key, raw)
	// Wrong predecessor, exact same closed state; no writes on refusal.
	rk, e := f.owner.key(token)
	require.NoError(t, e)
	prior := f.node.value(rk)
	f.node.put(rk, []byte("corrupt"))
	tr, receipt := f.phaseRecovery("CLOSED", false)
	f.deny(func() error { return p.advance(f.ctx, token, f.action, "CLOSED", receipt, qualRequalEvidence(), tr) })
	f.node.put(rk, prior)
	// An active prior recovery rejects re-entry, even with a live action.
	f.deny(func() error {
		return f.owner.current.boundary.Execute(func() (*vmcommon.VMOutput, error) { return p.begin(f.ctx, f.action, qualRequalEvidence()) })
	})
	f.advanceRecovery("CLOSED", tr, receipt)
	h = f.headRecovery()
	next := h
	next.phase = "ATTESTED"
	require.Error(t, p.checkGAS(h, next))
}

func TestQualDRWAProgrammeRecoverySequential(t *testing.T) {
	f := newQualRecovery(t, "OPEN", scopedPA)
	token := f.genesis.body.token
	f.startRecovery()
	for _, next := range []string{"CLOSED", "DRAINED", "PREPARED", "READY", "CURRENT", "CONVERGED", "CLEARING", "EXECUTED"} {
		tr, receipt := f.phaseRecovery(next, false)
		f.advanceRecovery(next, tr, receipt)
	}
	previous, raw, e := f.p.read(token)
	require.NoError(t, e)
	prior := f.target
	target, e := decodeCEB(f.node.codec, prior.raw)
	require.NoError(t, e)
	target.epoch = 3
	for i, a := range target.authorities {
		if bytes.Equal(a.purpose, qualRecoveryPurposes[scopedPR]) {
			target.authorities[i].version++
			target.authorities[i].hash = sp226Hash([]byte("next-PR"))
		}
	}
	body, e := encodeCEB(f.node.codec, target)
	require.NoError(t, e)
	for _, r := range target.references() {
		if bytes.Equal(r.Kind, []byte(cebAuthorityKind+"PROGRAM_RECOVERY")) {
			require.NoError(t, f.node.gate.installDependency(r, []byte("next-PR")))
		}
	}
	f.roles = []string{scopedPR}
	f.payload = qualRecordFrame(qualRecordFrame([]byte(scopedPR)), qualRecordFrame(sp228U64(2), prior.hash, qualRecordFrame(body, nil)))
	f.startRecovery()
	require.Equal(t, "REQUALIFYING", f.headRecovery().sourceLRC)
	history := append([]byte(recoveryPrefix+"history@"), qualRecordFrame(token, previous.action)...)
	require.Equal(t, raw, f.node.value(history))
	require.Error(t, f.p.inactiveAt(token, 2, prior.hash))
	for _, next := range []string{"CLOSED", "DRAINED", "PREPARED", "READY", "CURRENT", "CONVERGED", "CLEARING", "EXECUTED"} {
		tr, receipt := f.phaseRecovery(next, false)
		f.advanceRecovery(next, tr, receipt)
	}
	require.NoError(t, f.p.VerifyHolderDecisionFence(token, 3))
	require.Error(t, f.p.inactiveAt(token, 2, prior.hash))
}

func TestQualDRWAProgrammeRecoveryPlanAndWriteFrameFaults(t *testing.T) {
	f := newQualRecovery(t, "OPEN", scopedPA)
	p, c, token := f.p, f.owner.gate.codec, f.genesis.body.token
	// Verify retained head size and every frame boundary before any reservation.
	a := &governedActionRecord{protected: true, proposal: governedActionProposal{token: token, class: qualRecoveryClasses.pa, payload: f.payload}, id: sp226Hash([]byte("synthetic")), digest: sp226Hash([]byte("synthetic-digest"))}
	bad := *a
	bad.proposal.payload = nil
	require.Error(t, p.reserve(&bad))
	// Marshal fault at every reserve boundary; restore the store snapshot after
	// the successful metering pass. Reservation belongs to the actual GAS journal.
	meterFrames := func(call func() error) {
		store := f.node.store
		snapshot, root := store.JournalLen(), f.node.root()
		base := c.marshaller
		meter := &pendingFinalTestMarshalizer{Marshalizer: base}
		c.marshaller = meter
		e := call()
		c.marshaller = base
		require.NoError(t, e)
		require.NoError(t, store.RevertToSnapshot(snapshot))
		require.Equal(t, root, f.node.root())
		for i := 1; i <= meter.calls; i++ {
			c.marshaller = &pendingFinalTestMarshalizer{Marshalizer: base, faultAt: i}
			e = call()
			c.marshaller = base
			require.Error(t, e, "frame fault %d/%d", i, meter.calls)
			require.Equal(t, root, f.node.root())
			require.Equal(t, snapshot, store.JournalLen())
		}
	}
	meterFrames(func() error {
		return f.node.boundary.Execute(func() (*vmcommon.VMOutput, error) { return nil, p.reserve(a) })
	})
	f.startRecovery()
	h, raw, e := p.read(token)
	require.NoError(t, e)
	plan, deps, _, e := p.plan(token, f.payload)
	require.NoError(t, e)
	lrcKey := sp238SLifecycleKey(sp238SToken)
	lrc := f.node.value(lrcKey)
	f.node.put(lrcKey, []byte("bad"))
	_, e = p.startHead(token, h.action, h.digest, h.payload, plan, deps)
	require.Error(t, e)
	f.node.put(lrcKey, lrc)
	qualRecoveryLRC(t, f.node, "REQUALIFYING")
	_, e = p.startHead(token, h.action, h.digest, h.payload, plan, deps)
	require.Error(t, e)
	f.node.put(lrcKey, lrc)
	tr, receipt := f.phaseRecovery("CLOSED", false)
	_ = raw
	// Encoding failures and wrong exact predecessor during an ordinary leg.
	call := func() error { return p.advance(f.ctx, token, f.action, "CLOSED", receipt, qualRequalEvidence(), tr) }
	meterFrames(call)
	f.advanceRecovery("CLOSED", tr, receipt)
	for _, next := range []string{"DRAINED", "PREPARED", "READY", "CURRENT", "CONVERGED", "CLEARING"} {
		tr, receipt := f.phaseRecovery(next, false)
		f.advanceRecovery(next, tr, receipt)
	}
	tr, receipt = f.phaseRecovery("EXECUTED", false)
	meterFrames(func() error { return p.advance(f.ctx, token, f.action, "EXECUTED", receipt, qualRequalEvidence(), tr) })
	f.advanceRecovery("EXECUTED", tr, receipt)
	h = f.headRecovery()
	next := h
	next.phase = "CLEARING"
	require.Error(t, p.checkGAS(h, next))
}

func TestQualDRWAProgrammeRecoveryPreservesCancelledLineage(t *testing.T) {
	f := newQualRecovery(t, "OPEN", scopedPA)
	token := f.genesis.body.token
	w := f.w
	// A real ordinary requalification GAS spends target epoch two and is
	// legally cancelled. Recovery may not consume or rewrite its entitlement.
	class := f.owner.class
	require.NoError(t, w.g.initialize(w.ctx, w.subject(sp238SToken), class, token))
	priorProposal := w.proposal(string(class), sp238SToken, f.proposal.payload)
	priorID, e := w.g.propose(w.ctx, priorProposal)
	require.NoError(t, e)
	w.at(105)
	f.ctx = w.ctx
	require.NoError(t, w.g.authorize(w.ctx, priorID, qualRequalEvidence()))
	require.NoError(t, w.g.start(w.ctx, priorID, qualRequalEvidence()))
	f.action = priorID
	f.leg("CLOSED", ConvergenceFamilyCEB, "CLOSURE_ACK")
	f.leg("DRAINED", ConvergenceFamilyCEB, "DRWAQuiescenceAck")
	f.local("PREPARED")
	f.local("CANCELLED")
	old, raw, e := f.owner.read(token)
	require.NoError(t, e)
	require.Equal(t, "CANCELLED", old.outcome)
	// The prior ordinary reservation is never reused.
	target, e := decodeCEB(f.node.codec, f.target.raw)
	require.NoError(t, e)
	target.epoch = 3
	body, e := encodeCEB(f.node.codec, target)
	require.NoError(t, e)
	f.payload = qualRecordFrame(qualRecordFrame([]byte(scopedPA)), qualRecordFrame(sp228U64(1), f.genesis.hash, qualRecordFrame(body, nil)))
	f.startRecovery()
	require.Equal(t, "REQUALIFYING", f.headRecovery().sourceLRC)
	f.deny(func() error {
		return f.owner.advance(f.ctx, token, priorID, "CANCEL_FENCED", sp226Hash([]byte("wrong")), qualRequalEvidence(), nil)
	})
	for _, next := range []string{"CLOSED", "DRAINED", "PREPARED", "READY", "CURRENT", "CONVERGED", "CLEARING", "EXECUTED"} {
		tr, receipt := f.phaseRecovery(next, false)
		f.advanceRecovery(next, tr, receipt)
	}
	_, held, e := f.owner.read(token)
	require.NoError(t, e)
	require.Equal(t, raw, held)
	a, _, _, e := w.g.load(priorID)
	require.NoError(t, e)
	require.Equal(t, "CANCELLED", a.status)
	require.Equal(t, sp238SLifecycle(sp238SToken, 3, "REQUALIFYING"), f.node.value(sp238SLifecycleKey(sp238SToken)))
	require.NoError(t, f.p.VerifyHolderDecisionFence(token, 3))
	q, e := NewSetupCurrentFenceVerifier(f.owner, 4, 64)
	require.NoError(t, e)
	require.Error(t, q.VerifyNoProhibitedOwnerOrFence(token, 3, sp226Hash(body)), "cancelled entitlement has not been consumed")
}
