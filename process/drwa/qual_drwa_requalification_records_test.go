package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Qualification only: canonical finality, independent approval purposes,
// reachability and native admin/continuity proofs are synthetic. No production
// host is installed. The CEB, GAS, convergence, LRC and Q11 storage is real.
type qualRequalificationHost struct {
	plane                                                 string
	fail, reserveFail, missingRoots, recovery, rootActive bool
	badPlane, badFence, badRoot, nilRoot, lateFail        bool
	calls                                                 int
	epochHook                                             func()
	roots                                                 [][]byte
	customRoots                                           bool
}

func (h *qualRequalificationHost) IsInterfaceNil() bool { return h == nil }
func (h *qualRequalificationHost) CurrentPlane() (string, error) {
	if h.badPlane {
		return "", errRequalification
	}
	return h.plane, nil
}
func (h *qualRequalificationHost) Verify(_ *HeaderTimeContext, prior, next, evidence []byte) error {
	h.calls++
	if h.fail || h.lateFail && h.calls%2 == 0 || len(next) == 0 || !bytes.Equal(evidence, []byte("synthetic-current-start")) {
		return errRequalification
	}
	return nil
}
func (h *qualRequalificationHost) Reserve(_, _ []byte) error {
	if h.reserveFail {
		return errRequalification
	}
	return nil
}
func (h *qualRequalificationHost) ReserveEpoch(_, _, _ []byte) error {
	if h.epochHook != nil {
		h.epochHook()
	}
	if h.reserveFail {
		return errRequalification
	}
	return nil
}
func (h *qualRequalificationHost) CurrentFences(_ []byte, _ uint64, _ []byte) (bool, [][]byte, error) {
	if h.badFence {
		return false, nil, errRequalification
	}
	if h.missingRoots {
		return !h.recovery, nil, nil
	}
	if h.customRoots {
		return !h.recovery, h.roots, nil
	}
	return !h.recovery, [][]byte{[]byte("root-lineage")}, nil
}
func (h *qualRequalificationHost) CurrentRoot(lineage []byte) (*SetupCurrentRootFence, error) {
	if h.badRoot {
		return nil, errRequalification
	}
	if h.nilRoot {
		return nil, nil
	}
	return &SetupCurrentRootFence{Lineage: lineage, Inactive: !h.rootActive}, nil
}

// Parent read faults must be returned through the real journal, not
// asserted by the generic qualification fixture's convenience reader.
type qualRequalificationPhases struct {
	*qualSetupPhases
	store *qualNativeStore
}

func (h *qualRequalificationPhases) VerifyParent(binding, commitment []byte) error {
	if h.parentError != nil {
		return h.parentError
	}
	account, err := h.store.GetExistingAccount(core.SystemAccountAddress)
	if err != nil {
		return err
	}
	raw, _, err := account.(state.UserAccountHandler).RetrieveValue(qualSetupParentKey(binding))
	if err != nil {
		return err
	}
	if h.rows[string(binding)] == nil || !bytes.Equal(raw, qualRecordFrame(binding, commitment)) {
		return errConvergence
	}
	return nil
}

type qualRequalificationFixture struct {
	t               *testing.T
	node            *sp238SNode
	genesis, target *sp238CEB
	owner           *requalificationRecords
	host            *qualRequalificationHost
	ph              *qualSetupPhases
	g               *governedActionRecords
	gasHost         *qualGovernedActionHost
	clock           *qualUnboundHeaderTime
	ctx             *HeaderTimeContext
	proposal        governedActionProposal
	action          []byte
}

func qualRequalNew(t *testing.T, steps int, source string) *qualRequalificationFixture {
	t.Helper()
	node, genesis, activation := sp238SMeta(t, "preserve-and-close", qualContainmentAddress)
	f := &qualRequalificationFixture{t: t, node: node, genesis: genesis, host: &qualRequalificationHost{plane: "NORMAL"}, clock: qualHeaderTimeOwner(t)}
	f.ctx = qualGovernedContext(t, f.clock, core.MetachainShardId, 100)
	timeSource := qualClockSource(f.clock, node.store)
	h, err := newSetupCurrentHost(node.codec, timeSource, node.coord)
	require.NoError(t, err)
	current, err := newCurrentLocalDependencies(node.store, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096, 64, h)
	require.NoError(t, err)
	reader, err := newCurrentLifecycleReader(current, node.boundary, timeSource, node.coord)
	require.NoError(t, err)
	f.gasHost = &qualGovernedActionHost{store: node.store, faults: map[string]error{}, hooks: map[string]func(){}, minimum: 5, maximum: 20}
	f.g, err = newGovernedActionRecords(node.store, node.boundary, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096, []byte("synthetic-requal-network"), 4, 2, 2, f.gasHost, timeSource)
	require.NoError(t, err)
	f.ph = &qualSetupPhases{t: t, f: &qualLifecycleFixture{x: activation}, rows: map[string]*qualConvergenceHost{}}
	f.owner, err = newRequalificationRecords(reader, f.host, f.g, []byte("synthetic-CEB-class"), &qualRequalificationPhases{f.ph, node.store})
	require.NoError(t, err)
	token := genesis.body.token
	q, err := NewSetupCurrentFenceVerifier(f.owner, 4, 64)
	require.NoError(t, err)
	require.Error(t, q.VerifyNoProhibitedOwnerOrFence(token, 1, genesis.hash), "missing head is not clear")
	require.Error(t, f.owner.verifySetupGeneration(node.codec, token))
	require.NoError(t, f.owner.initialize(f.ctx, token, genesis.hash, qualRequalEvidence()))
	require.NoError(t, q.VerifyNoProhibitedOwnerOrFence(token, 1, genesis.hash))
	require.NoError(t, f.owner.verifySetupGeneration(node.codec, token))
	f.deny(func() error { return f.owner.initialize(f.ctx, token, genesis.hash, qualRequalEvidence()) })
	for _, toggle := range []*bool{&f.host.recovery, &f.host.rootActive, &f.host.missingRoots, &f.host.badFence, &f.host.badRoot, &f.host.nilRoot} {
		*toggle = true
		require.Error(t, q.VerifyNoProhibitedOwnerOrFence(token, 1, genesis.hash))
		*toggle = false
	}
	node.put(sp238SLifecycleKey(sp238SToken), sp238SLifecycle(sp238SToken, 1, source))
	prior := genesis.body.expectedTokenAdminStateHash
	var entries [][]byte
	for i := 0; i < steps; i++ {
		next := sp226Hash([]byte{byte(i + 9)})
		entries = append(entries, qualRecordFrame([]byte("synthetic-admin-op"), []byte{byte(i + 1)}, prior, next, sp226Hash(qualRecordFrame([]byte{0, 0, 0, 0}, []byte{0, 0, 0, 1}, []byte{0, 0, 0, 2}))))
		prior = next
	}
	f.target = sp238NewCEB(t, sp238SToken, 2, "preserve-and-close", func(b *cebBody) {
		b.tokenType = genesis.body.tokenType
		b.supplyOrigin, b.supplyOriginShard = genesis.body.supplyOrigin, genesis.body.supplyOriginShard
		b.expectedTokenAdminStateHash = prior
	})
	f.proposal = governedActionProposal{subject: []byte("synthetic-program"), class: f.owner.class, token: token,
		payload:  qualRecordFrame(binary.BigEndian.AppendUint64(nil, 1), genesis.hash, qualRecordFrame(f.target.raw, qualRecordFrame(entries...))),
		bindings: []byte("synthetic-frozen-bindings"), earliest: 105, until: 120}
	require.NoError(t, f.g.initialize(f.ctx, f.proposal.subject, f.proposal.class, token))
	return f
}

func qualRequalEvidence() []byte { return []byte("synthetic-current-start") }

func (f *qualRequalificationFixture) deny(fn func() error) {
	f.t.Helper()
	root, journal := f.node.root(), f.node.store.JournalLen()
	require.Error(f.t, fn())
	require.Equal(f.t, root, f.node.root())
	require.Equal(f.t, journal, f.node.store.JournalLen())
}
func (f *qualRequalificationFixture) authorize() {
	f.t.Helper()
	var err error
	f.gasHost.envelope, err = f.g.envelope(f.proposal, 100)
	require.NoError(f.t, err)
	f.action, err = f.g.propose(f.ctx, f.proposal)
	require.NoError(f.t, err)
	f.ctx = qualGovernedContext(f.t, f.clock, core.MetachainShardId, 105)
	require.NoError(f.t, f.g.authorize(f.ctx, f.action, []byte("synthetic-full-authorize")))
}
func (f *qualRequalificationFixture) start() {
	f.t.Helper()
	f.authorize()
	f.gasHost.arm = true
	f.deny(func() error { return f.g.start(f.ctx, f.action, qualRequalEvidence()) })
	f.gasHost.arm = false
	f.host.badPlane = true
	f.deny(func() error { return f.g.start(f.ctx, f.action, qualRequalEvidence()) })
	f.host.badPlane = false
	f.host.fail = true
	f.deny(func() error { return f.g.start(f.ctx, f.action, qualRequalEvidence()) })
	f.host.fail = false
	require.NoError(f.t, f.g.start(f.ctx, f.action, qualRequalEvidence()))
	a, _, _, err := f.g.load(f.action)
	require.NoError(f.t, err)
	require.Equal(f.t, "IN_PROGRESS", a.status)
	require.Zero(f.t, a.expiry)
	require.Equal(f.t, sp238SLifecycle(sp238SToken, 1, "REQUALIFYING"), f.node.value(sp238SLifecycleKey(sp238SToken)))
}
func (f *qualRequalificationFixture) head() requalificationHead {
	h, _, err := f.owner.read(f.proposal.token)
	require.NoError(f.t, err)
	return h
}
func (f *qualRequalificationFixture) phase(family, phase string, missing bool) (*convergenceTransition, []byte) {
	f.t.Helper()
	h := f.head()
	set := qualRecordFrame([]byte{0, 0, 0, 0}, []byte{0, 0, 0, 1}, []byte{0, 0, 0, 2})
	tr := convergenceTransition{action: h.action, digest: h.digest, token: h.token, target: h.targetHash, dependencies: h.dependencies,
		version: h.targetEpoch, shards: []uint32{0, 1, 2}, requiredSet: sp226Hash(set)}
	if family == ConvergenceFamilyContinuation {
		tr.target, tr.dependencies, tr.version = f.genesis.hash, f.genesis.commitment(f.t), h.sourceEpoch
	}
	if family != ConvergenceFamilyCEB || phase != "CURRENT_ACK" {
		lineage := qualRecordFrame(h.action, binary.BigEndian.AppendUint64(nil, h.generation))
		if phase == "REQUALIFICATION_ADMIN" {
			lineage = qualRecordFrame(lineage, binary.BigEndian.AppendUint64(nil, h.step))
		}
		tr.context = &convergencePhaseContext{family: []byte(family), phase: []byte(phase), lineage: lineage, predecessor: h.receipt}
	}
	key, binding, err := f.owner.phases.encode(tr)
	require.NoError(f.t, err)
	host := &qualConvergenceHost{t: f.t, store: f.node.store, key: key, binding: binding, acks: map[string]uint32{}, faults: map[string]error{}, hooks: map[string]func(){}}
	f.ph.rows[string(binding)] = host
	require.NoError(f.t, f.owner.phases.create(tr))
	acks := make([][]byte, 3)
	for i, shard := range tr.shards {
		local := bytes.Repeat([]byte{byte(i + 5)}, 32)
		ack := qualRecordFrame(binding, binary.BigEndian.AppendUint32(nil, shard), local)
		host.acks[string(ack)] = shard
		acks[i] = sp226Hash(ack)
		if missing && i == 2 {
			continue
		}
		require.NoError(f.t, f.owner.phases.acknowledge(tr, shard, local, []byte("synthetic-S-R-H-M-B-proof")))
	}
	commitment := sp226Hash(qualRecordFrame(binding, []byte{7}, qualRecordFrame(acks...)))
	if !missing {
		require.NoError(f.t, f.owner.phases.complete(tr))
	}
	return &tr, commitment
}
func (f *qualRequalificationFixture) advance(next string, tr *convergenceTransition, receipt []byte) {
	f.t.Helper()
	call := func() error {
		return f.owner.advance(f.ctx, f.proposal.token, f.action, next, receipt, qualRequalEvidence(), tr)
	}
	f.host.fail = true
	f.deny(call)
	f.host.fail = false
	f.host.reserveFail = true
	f.deny(call)
	f.host.reserveFail = false
	f.host.calls = 0
	f.host.lateFail = true
	f.deny(call)
	f.host.lateFail = false
	// Round 57: every read of this node's state keeps its class.
	qualR57FaultUntilSuccess(f.t, f.node.store, call, "requalification advance "+next)
	if next == "PREPARED" && tr != nil {
		root, journal := f.node.root(), f.node.store.JournalLen()
		require.NoError(f.t, call())
		require.Equal(f.t, root, f.node.root())
		require.Equal(f.t, journal, f.node.store.JournalLen())
	} else {
		f.deny(call)
		// The repeated step is the deterministic content refusal.
		requireR57Deterministic(f.t, call(), errRequalification)
	}
	require.Equal(f.t, next, f.head().phase)
}
func (f *qualRequalificationFixture) leg(next, family, phase string) {
	tr, receipt := f.phase(family, phase, false)
	f.advance(next, tr, receipt)
}
func (f *qualRequalificationFixture) local(next string) {
	f.advance(next, nil, sp226Hash([]byte("synthetic-"+next)))
}

func TestQualDRWARequalificationMetaAndThreeShards(t *testing.T) {
	f := qualRequalNew(t, 2, "OPEN")
	// C7: record the actual previously current CEB from this existing
	// lifecycle fixture before its unchanged requalification sequence.
	token := f.proposal.token
	q, err := NewSetupCurrentFenceVerifier(f.owner, 4, 64)
	require.NoError(t, err)
	originalRoot, originalJournal := bytes.Clone(f.node.root()), f.node.store.JournalLen()
	previous, err := f.owner.CurrentSetupFenceBinding(token)
	require.NoError(t, err)
	require.Equal(t, uint64(1), previous.CEBEpoch)
	require.Equal(t, f.genesis.hash, previous.CEBHash)
	require.Equal(t, originalRoot, f.node.root())
	require.Equal(t, originalJournal, f.node.store.JournalLen())
	require.NoError(t, q.VerifyNoProhibitedOwnerOrFence(token, previous.CEBEpoch, previous.CEBHash))
	require.Equal(t, originalRoot, f.node.root())
	require.Equal(t, originalJournal, f.node.store.JournalLen())
	f.start()
	require.Error(t, q.VerifyNoProhibitedOwnerOrFence(token, 1, f.genesis.hash))
	require.Error(t, f.owner.VerifyCurrentizedTarget(token, 1, f.genesis.hash))
	// All three independent native stores apply the same canonical transition
	// in order. The third deliberately lags at READY until after meta current.
	var shards []*sp238SNode
	var owners []*requalificationRecords
	var admissions, nativeReaders []*HolderDecisionAdmission
	for i := uint32(0); i < 3; i++ {
		n := sp238SShard(t, i, f.genesis, sp238SActivation(f.node))
		r, e := newRequalificationRecords(n.reader, &qualRequalificationHost{plane: "NORMAL"}, nil, f.owner.class, nil)
		require.NoError(t, e)
		require.NoError(t, r.initialize(n.context, token, f.genesis.hash, qualRequalEvidence()))
		n.put(sp238SLifecycleKey(sp238SToken), sp238SLifecycle(sp238SToken, 1, "OPEN"))
		_, raw, e := f.owner.read(token)
		require.NoError(t, e)
		require.NoError(t, r.replicateStart(n.context, raw, qualRequalEvidence(), token))
		root, journal := n.root(), n.store.JournalLen()
		require.Error(t, r.replicateStart(n.context, raw, qualRequalEvidence(), token))
		require.Equal(t, root, n.root())
		require.Equal(t, journal, n.store.JournalLen())
		shards = append(shards, n)
		owners = append(owners, r)
		admissions = append(admissions, qualF2RequalificationAdmission(t, n, r))
		nativeReaders = append(nativeReaders, qualF2RequalificationAdmission(t, n, n.gate))
		require.Error(t, n.gate.VerifyCurrentizedTarget(token, 1, f.genesis.hash))
	}
	replicate := func(count int) {
		h := f.head()
		for i := 0; i < count; i++ {
			require.NoError(t, owners[i].advance(shards[i].context, token, f.action, h.phase, h.receipt, qualRequalEvidence(), nil))
		}
	}
	f.deny(func() error {
		return f.owner.advance(f.ctx, token, f.action, "DRAINED", sp226Hash([]byte("wrong")), qualRequalEvidence(), nil)
	})
	tr, receipt := f.phase(ConvergenceFamilyCEB, "CLOSURE_ACK", true)
	f.deny(func() error {
		return f.owner.advance(f.ctx, token, f.action, "CLOSED", receipt, qualRequalEvidence(), tr)
	})
	require.NoError(t, f.owner.phases.acknowledge(*tr, 2, bytes.Repeat([]byte{7}, 32), []byte("synthetic-S-R-H-M-B-proof")))
	require.NoError(t, f.owner.phases.complete(*tr))
	f.advance("CLOSED", tr, receipt)
	replicate(3)
	f.leg("DRAINED", ConvergenceFamilyCEB, "DRWAQuiescenceAck")
	replicate(3)
	f.local("PREPARED")
	replicate(3)
	for _, r := range owners {
		require.Error(t, r.VerifyCurrentizedTarget(token, 2, f.target.hash))
	}
	adminPhase, adminReceipt := f.phase(ConvergenceFamilyCEB, "REQUALIFICATION_ADMIN", false)
	badAdmin := *adminPhase
	badAdmin.requiredSet = sp226Hash([]byte("other-ACK_SET"))
	f.deny(func() error {
		return f.owner.advance(f.ctx, token, f.action, "PREPARED", adminReceipt, qualRequalEvidence(), &badAdmin)
	})
	// The effect has already committed in NORMAL. Its truthful first
	// receipt must still be consumable when the metachain enters FAIL_SAFE.
	f.host.plane = "FAIL_SAFE"
	f.host.fail = true
	f.deny(func() error {
		return f.owner.advance(f.ctx, token, f.action, "PREPARED", adminReceipt, qualRequalEvidence(), adminPhase)
	})
	f.host.fail = false
	f.advance("PREPARED", adminPhase, adminReceipt)
	replicate(3)
	f.deny(func() error {
		return f.owner.advance(f.ctx, token, f.action, "PREPARED", adminReceipt, nil, adminPhase)
	})
	f.deny(func() error {
		return f.owner.advance(f.ctx, token, f.action, "PREPARED", adminReceipt, qualRequalEvidence(), nil)
	})
	f.host.fail = true
	f.deny(func() error {
		return f.owner.advance(f.ctx, token, f.action, "PREPARED", adminReceipt, qualRequalEvidence(), adminPhase)
	})
	f.host.fail = false
	f.deny(func() error {
		return f.owner.advance(f.ctx, token, f.action, "PREPARED", adminReceipt, qualRequalEvidence(), &badAdmin)
	})
	head := f.head()
	mismatch := head
	mismatch.outcome = "CANCELLED"
	require.Error(t, f.owner.checkGAS(mismatch, mismatch))
	headKey, err := f.owner.key(token)
	require.NoError(t, err)
	raw, err := head.encode(f.node.codec)
	require.NoError(t, err)
	mismatch = head
	mismatch.digest = sp226Hash([]byte("wrong digest"))
	badRaw, err := mismatch.encode(f.node.codec)
	require.NoError(t, err)
	f.node.put(headKey, badRaw)
	f.deny(func() error {
		return f.owner.advance(f.ctx, token, f.action, "PREPARED", adminReceipt, qualRequalEvidence(), adminPhase)
	})
	f.node.put(headKey, raw)

	f.deny(func() error {
		return f.owner.advance(f.ctx, token, f.action, "CANCELLED", sp226Hash([]byte("late")), qualRequalEvidence(), nil)
	})
	f.leg("PREPARED", ConvergenceFamilyCEB, "REQUALIFICATION_ADMIN")
	replicate(3)
	f.leg("ADMIN_DRAINED", ConvergenceFamilyCEB, "ADMIN_QUIESCENCE_ACK")
	replicate(3)
	readyPhase, readyReceipt := f.phase(ConvergenceFamilyCEB, "PREPARED_ACK", false)
	preparedKey, err := f.owner.targetBodyKey(token, f.head().targetEpoch)
	require.NoError(t, err)
	f.node.put(preparedKey, []byte("corrupt"))
	f.deny(func() error {
		return f.owner.advance(f.ctx, token, f.action, "READY", readyReceipt, qualRequalEvidence(), readyPhase)
	})
	f.node.put(preparedKey, f.target.raw)
	f.advance("READY", readyPhase, readyReceipt)
	replicate(3)
	for i := range shards {
		qualF2RequalificationLifecycle(t, shards[i], admissions[i], f.genesis, false)
		qualF2RequalificationLifecycle(t, shards[i], nativeReaders[i], f.genesis, false)
		require.Error(t, shards[i].gate.VerifyCurrentizedTarget(token, 2, f.target.hash))
	}
	f.local("CURRENT")
	replicate(2)
	for i := 0; i < 2; i++ {
		require.NoError(t, owners[i].VerifyCurrentizedTarget(token, 2, f.target.hash))
		require.Error(t, owners[i].VerifyCurrentizedTarget(token, 1, f.genesis.hash))
		qualF2RequalificationLifecycle(t, shards[i], admissions[i], f.target, true)
		qualF2RequalificationLifecycle(t, shards[i], nativeReaders[i], f.target, true)
		require.NoError(t, shards[i].gate.VerifyCurrentizedTarget(token, 2, f.target.hash))
		require.Error(t, shards[i].gate.VerifyCurrentizedTarget(token, 1, f.genesis.hash))
	}
	require.Error(t, owners[2].VerifyCurrentizedTarget(token, 2, f.target.hash))
	qualF2RequalificationLifecycle(t, shards[2], admissions[2], f.genesis, false)
	qualF2RequalificationLifecycle(t, shards[2], nativeReaders[2], f.genesis, false)
	require.Error(t, shards[2].gate.VerifyCurrentizedTarget(token, 2, f.target.hash))
	require.Equal(t, sp238SLifecycle(sp238SToken, 1, "REQUALIFYING"), shards[2].value(sp238SLifecycleKey(sp238SToken)))
	h := f.head()
	require.NoError(t, owners[2].advance(shards[2].context, token, f.action, h.phase, h.receipt, qualRequalEvidence(), nil))
	require.NoError(t, owners[2].VerifyCurrentizedTarget(token, 2, f.target.hash))
	qualF2RequalificationLifecycle(t, shards[2], admissions[2], f.target, true)
	qualF2RequalificationLifecycle(t, shards[2], nativeReaders[2], f.target, true)
	require.NoError(t, shards[2].gate.VerifyCurrentizedTarget(token, 2, f.target.hash))
	f.leg("EXECUTED", ConvergenceFamilyCEB, "CURRENT_ACK")
	replicate(3)
	a, _, _, err := f.g.load(f.action)
	require.NoError(t, err)
	require.Equal(t, "EXECUTED", a.status)
	require.Error(t, q.VerifyNoProhibitedOwnerOrFence(token, 2, f.target.hash))
	f.deny(func() error {
		return f.owner.advance(f.ctx, token, f.action, "RESUMED", sp226Hash([]byte("resume")), qualRequalEvidence(), nil)
	})
	f.host.plane = "NORMAL"
	resume := func() error {
		return f.owner.advance(f.ctx, token, f.action, "RESUMED", sp226Hash([]byte("synthetic-RESUMED")), qualRequalEvidence(), nil)
	}
	f.deny(resume) // no implicit inactive head
	emergencyReader := &f1EmergencyReader{head: &CurrentEmergencyHead{Token: token, Subject: token, Scope: "TOKEN", MaskEmpty: true, Active: true}}
	f.owner.emergency, err = NewSetupTokenEmergencyVerifier(emergencyReader)
	require.NoError(t, err)
	f.deny(resume)
	emergencyReader.head.Active = false
	for _, toggle := range []*bool{&f.host.recovery, &f.host.rootActive, &f.host.missingRoots, &f.host.badFence, &f.host.badRoot, &f.host.nilRoot} {
		*toggle = true
		f.deny(resume)
		*toggle = false
	}
	f.host.customRoots = true
	for _, roster := range [][][]byte{{nil}, {[]byte("b"), []byte("a")}, {bytes.Repeat([]byte{1}, f.node.codec.maxBytes+1)}} {
		f.host.roots = roster
		f.deny(resume)
	}
	f.host.customRoots = false
	f.local("RESUMED")
	replicate(2)
	// The existing sequence has now currentized epoch 2 and resumed.
	// Prove the retained epoch-1 identity really was current, then isolate
	// the exact historical refusal from the current positive control.
	currentRoot, currentJournal := bytes.Clone(f.node.root()), f.node.store.JournalLen()
	require.NoError(t, q.VerifyNoProhibitedOwnerOrFence(token, 2, f.target.hash))
	require.Equal(t, currentRoot, f.node.root())
	require.Equal(t, currentJournal, f.node.store.JournalLen())
	require.ErrorIs(t, q.VerifyNoProhibitedOwnerOrFence(token, previous.CEBEpoch, previous.CEBHash), ErrSetupOpenFence)
	require.Equal(t, currentRoot, f.node.root())
	require.Equal(t, currentJournal, f.node.store.JournalLen())
	require.Equal(t, sp238SLifecycle(sp238SToken, 2, "OPEN"), f.node.value(sp238SLifecycleKey(sp238SToken)))
	require.Equal(t, sp238SLifecycle(sp238SToken, 2, "REQUALIFYING"), shards[2].value(sp238SLifecycleKey(sp238SToken)))
}

func TestQualDRWARequalificationCancelledContinuation(t *testing.T) {
	f := qualRequalNew(t, 0, "SETUP_SEALED")
	f.start()
	f.leg("CLOSED", ConvergenceFamilyCEB, "CLOSURE_ACK")
	f.leg("DRAINED", ConvergenceFamilyCEB, "DRWAQuiescenceAck")
	f.local("PREPARED")
	f.local("CANCELLED")
	a, _, _, err := f.g.load(f.action)
	require.NoError(t, err)
	require.Equal(t, "CANCELLED", a.status)
	require.Equal(t, "DISCRETIONARY", a.reason)
	f.deny(func() error {
		return f.owner.advance(f.ctx, f.proposal.token, f.action, "RESUMED", sp226Hash([]byte("premature")), qualRequalEvidence(), nil)
	})
	f.leg("CANCEL_FENCED", ConvergenceFamilyContinuation, "cancellation-fence")
	f.leg("CANCEL_CLOSED", ConvergenceFamilyContinuation, "CLOSURE_ACK")
	f.leg("CANCEL_DRAINED", ConvergenceFamilyContinuation, "DRWAQuiescenceAck")
	f.leg("CANCEL_CONVERGED", ConvergenceFamilyContinuation, "CURRENT_ACK")
	require.Error(t, f.owner.VerifyCurrentizedTarget(f.proposal.token, 1, f.genesis.hash))
	_, err = f.owner.ReadRequalificationSetupGeneration(f.proposal.token, 1, f.genesis.hash)
	require.Error(t, err)
	f.local("RESUMED")
	generation, err := f.owner.ReadRequalificationSetupGeneration(f.proposal.token, 1, f.genesis.hash)
	require.NoError(t, err)
	require.Equal(t, uint64(1), generation.Generation)
	require.Equal(t, uint64(1), generation.CEBEpoch)
	require.Equal(t, "CANCELLED", generation.Outcome)
	require.Equal(t, f.action, generation.Action)
	require.Equal(t, f.head().receipt, generation.Receipt)
	require.Equal(t, sp238SLifecycle(sp238SToken, 1, "SETUP"), f.node.value(sp238SLifecycleKey(sp238SToken)))
	q, err := NewSetupCurrentFenceVerifier(f.owner, 4, 64)
	require.NoError(t, err)
	require.NoError(t, q.VerifyNoProhibitedOwnerOrFence(f.proposal.token, 1, f.genesis.hash))
	require.Error(t, f.owner.verifySetupGeneration(f.node.codec, f.proposal.token))
	require.Error(t, (&SetupShard{codec: f.node.codec, requalification: f.owner}).VerifySetupReadiness(f.proposal.token, 1))
	_, cancelledRaw, err := f.owner.read(f.proposal.token)
	require.NoError(t, err)
	setup := qualSetupLifecycleNew(t)
	// Foreign store cannot supply this native setup owner's generation proof.
	setup.s.requalification = f.owner
	require.Error(t, setup.advance("SETUP_SEALED", "READY"))
	// Exact current store with cancelled continuation also refuses the seal,
	// before it consults any legacy phase or certificate.
	setupOnCurrent := &setupLifecycle{current: f.owner.current, phases: f.owner.phases, host: setup.h, requalification: f.owner}
	require.Error(t, f.owner.current.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		out, e := setupOnCurrent.advanceOwned(op, f.ctx, f.proposal.token, 1, f.genesis.hash, "SETUP_SEALED", []convergenceTransition{{}}, qualRequalEvidence())
		return []*vmcommon.VMOutput{out}, e
	}))
	shard := sp238SShard(t, 0, f.genesis, sp238SActivation(f.node))
	shard.put(append([]byte(requalificationPrefix), qualRecordFrame(f.proposal.token)...), cancelledRaw)
	setupShard := shard.withSetup()
	shardOwner, err := newRequalificationRecords(shard.reader, &qualRequalificationHost{plane: "NORMAL"}, nil, f.owner.class, nil)
	require.NoError(t, err)
	setupShard.requalification = shardOwner
	require.Error(t, setupShard.Produce(f.proposal.token, 1, setupReadinessPhase, sp238SReady(t, f.genesis)))

	// A cancelled prepared version is retained under its original action,
	// but cannot occupy or revive the next current epoch.
	old, raw, err := f.owner.read(f.proposal.token)
	require.NoError(t, err)
	nextTarget := sp238NewCEB(t, sp238SToken, 3, "preserve-and-close", func(b *cebBody) {
		b.tokenType = f.genesis.body.tokenType
		b.supplyOrigin, b.supplyOriginShard = f.genesis.body.supplyOrigin, f.genesis.body.supplyOriginShard
		b.transferMode = []byte("synthetic-alternative-target")
	})
	f.ctx = qualGovernedContext(t, f.clock, core.MetachainShardId, 125)
	f.proposal.nonce = 1
	f.proposal.earliest = 130
	f.proposal.until = 145
	// Epoch 2 is irrevocably spent even if the exact cancelled bytes are proposed.
	f.gasHost.envelope, err = f.g.envelope(f.proposal, 125)
	require.NoError(t, err)
	f.deny(func() error { _, e := f.g.propose(f.ctx, f.proposal); return e })
	f.proposal.payload = qualRecordFrame(binary.BigEndian.AppendUint64(nil, 1), f.genesis.hash, qualRecordFrame(nextTarget.raw, nil))
	f.gasHost.envelope, err = f.g.envelope(f.proposal, 125)
	require.NoError(t, err)
	f.action, err = f.g.propose(f.ctx, f.proposal)
	require.NoError(t, err)
	f.ctx = qualGovernedContext(t, f.clock, core.MetachainShardId, 130)
	require.NoError(t, f.g.authorize(f.ctx, f.action, []byte("synthetic-full-authorize")))
	require.NoError(t, f.g.start(f.ctx, f.action, qualRequalEvidence()))
	history := append([]byte(requalificationPrefix+"history@"), qualRecordFrame(f.proposal.token)...)
	history = binary.BigEndian.AppendUint64(history, old.generation)
	require.Equal(t, raw, f.node.value(history))
	f.leg("CLOSED", ConvergenceFamilyCEB, "CLOSURE_ACK")
	f.leg("DRAINED", ConvergenceFamilyCEB, "DRWAQuiescenceAck")
	f.local("PREPARED")
	newKey, err := f.owner.targetBodyKey(f.proposal.token, 3)
	require.NoError(t, err)
	oldKey, err := f.owner.targetBodyKey(f.proposal.token, 2)
	require.NoError(t, err)
	require.Equal(t, nextTarget.raw, f.node.value(newKey))
	require.Equal(t, f.target.raw, f.node.value(oldKey))

	f.target = nextTarget
	f.leg("ADMIN_DRAINED", ConvergenceFamilyCEB, "ADMIN_QUIESCENCE_ACK")
	f.leg("READY", ConvergenceFamilyCEB, "PREPARED_ACK")
	gap := f.head()
	wrong := gap
	wrong.sourceHash = sp226Hash([]byte("not the held source"))
	f.deny(func() error { return f.owner.installBoundCurrent(wrong) })
	wrong = gap
	wrong.targetEpoch = 1
	f.deny(func() error { return f.owner.installBoundCurrent(wrong) })
	wrong = gap
	wrong.token = bytes.Repeat([]byte{1}, f.node.codec.maxBytes+1)
	f.deny(func() error { return f.owner.installBoundCurrent(wrong) })
	f.faultMatrix(func() error {
		return f.owner.advance(f.ctx, f.proposal.token, f.action, "CURRENT", sp226Hash([]byte("gap-current")), qualRequalEvidence(), nil)
	})
	require.Equal(t, sp238SLifecycle(sp238SToken, 3, "REQUALIFYING"), f.node.value(sp238SLifecycleKey(sp238SToken)))
	require.NoError(t, f.owner.VerifyCurrentizedTarget(f.proposal.token, 3, nextTarget.hash))
	f.leg("EXECUTED", ConvergenceFamilyCEB, "CURRENT_ACK")
	f.local("RESUMED")
	require.NoError(t, q.VerifyNoProhibitedOwnerOrFence(f.proposal.token, 3, nextTarget.hash))
	nextGeneration, err := f.owner.ReadRequalificationSetupGeneration(f.proposal.token, 3, nextTarget.hash)
	require.NoError(t, err)
	require.Equal(t, uint64(2), nextGeneration.Generation)
	require.Equal(t, "EXECUTED", nextGeneration.Outcome)
	require.NotEqual(t, generation.Action, nextGeneration.Action)
	_, err = f.owner.ReadRequalificationSetupGeneration(f.proposal.token, 1, f.genesis.hash)
	require.Error(t, err)
}

func TestQualDRWARequalificationImpossiblePlan(t *testing.T) {
	f := qualRequalNew(t, 2, "SETUP")
	c := f.owner.gate.codec
	p, err := decodeRequalificationPlan(c, f.proposal.payload)
	require.NoError(t, err)
	p.steps[1].before = sp226Hash([]byte("wrong predecessor"))
	_, err = validateRequalificationPlan(c, p, f.genesis.raw, f.node.coord)
	require.Error(t, err)
	entries := [][]byte{}
	for _, s := range p.steps {
		entries = append(entries, qualRecordFrame(s.operation, s.subject, s.before, s.after, s.ackSet))
	}
	f.proposal.payload = qualRecordFrame(binary.BigEndian.AppendUint64(nil, 1), f.genesis.hash, qualRecordFrame(f.target.raw, qualRecordFrame(entries...)))
	f.gasHost.envelope, err = f.g.envelope(f.proposal, 100)
	require.NoError(t, err)
	f.deny(func() error { _, e := f.g.propose(f.ctx, f.proposal); return e })
}

func TestQualDRWARequalificationMalformedState(t *testing.T) {
	f := qualRequalNew(t, 1, "SETUP")
	c := f.node.codec
	token := f.proposal.token
	for _, raw := range [][]byte{nil, qualRecordFrame(make([]byte, 8), f.genesis.hash, []byte("bad body")), qualRecordFrame(make([]byte, 8), f.genesis.hash, qualRecordFrame(f.target.raw, []byte("bad entries"))), qualRecordFrame(make([]byte, 8), f.genesis.hash, qualRecordFrame(f.target.raw, qualRecordFrame(qualRecordFrame(nil, nil, nil, nil, nil))))} {
		_, err := decodeRequalificationPlan(c, raw)
		require.Error(t, err)
	}
	p, err := decodeRequalificationPlan(c, f.proposal.payload)
	require.NoError(t, err)
	_, err = validateRequalificationPlan(c, p, nil, f.node.coord)
	require.Error(t, err)
	bad := p
	bad.sourceEpoch = 3
	_, err = validateRequalificationPlan(c, bad, f.genesis.raw, f.node.coord)
	require.Error(t, err)
	bad = p
	bad.steps = nil
	_, err = validateRequalificationPlan(c, bad, f.genesis.raw, f.node.coord)
	require.Error(t, err)
	_, err = f.owner.key([]byte("wrong"))
	require.Error(t, err)
	_, _, err = f.owner.read([]byte("wrong"))
	require.Error(t, err)
	require.Error(t, f.owner.checkPlan(token, nil))
	bad.sourceHash = sp226Hash([]byte("wrong"))
	require.Error(t, f.owner.checkPlan(token, qualRecordFrame(binary.BigEndian.AppendUint64(nil, 1), bad.sourceHash, qualRecordFrame(f.target.raw, nil))))
	_, err = newRequalificationRecords(nil, f.host, f.g, f.owner.class, f.ph)
	require.Error(t, err)
	_, err = newRequalificationRecords(f.owner.current, f.host, f.g, f.owner.class, nil)
	require.Error(t, err)
	idle := f.head()
	idle.generation = 1
	raw, err := idle.encode(c)
	require.NoError(t, err)
	_, err = decodeRequalificationHead(c, raw, token)
	require.Error(t, err)
	_, err = decodeRequalificationHead(c, nil, token)
	require.Error(t, err)
	f.start()
	h := f.head()
	for _, alter := range []func(*requalificationHead){
		func(h *requalificationHead) { h.generation = 0 },
		func(h *requalificationHead) { h.action = nil },
		func(h *requalificationHead) { h.payload = nil },
		func(h *requalificationHead) { h.step = 1 },
		func(h *requalificationHead) { h.phase = "PREPARED"; h.outcome = "EXECUTED" },
		func(h *requalificationHead) { h.phase = "READY" },
		func(h *requalificationHead) { h.phase = "EXECUTED" },
		func(h *requalificationHead) { h.phase = "CANCELLED" },
		func(h *requalificationHead) { h.phase = "RESUMED" },
		func(h *requalificationHead) { h.phase = "UNKNOWN" },
	} {
		bad := h
		alter(&bad)
		raw, err = bad.encode(c)
		require.NoError(t, err)
		_, err = decodeRequalificationHead(c, raw, token)
		require.Error(t, err)
	}
	f.deny(func() error {
		return f.owner.advance(f.ctx, token, []byte("wrong"), "CLOSED", h.receipt, qualRequalEvidence(), nil)
	})
	f.deny(func() error {
		return f.owner.advance(f.ctx, token, f.action, "CLOSED", sp226Hash([]byte("wrong")), nil, nil)
	})
	_, raw, err = f.owner.read(token)
	require.NoError(t, err)
	f.deny(func() error { return f.owner.replicateStart(f.ctx, raw, qualRequalEvidence(), token) })
	tr, receipt := f.phase(ConvergenceFamilyCEB, "CLOSURE_ACK", false)
	for _, mutate := range []func(*convergenceTransition){
		func(t *convergenceTransition) { t.action = sp226Hash([]byte("wrong")) },
		func(t *convergenceTransition) { t.shards = []uint32{0, 1, 3} },
		func(t *convergenceTransition) { t.version++ },
		func(t *convergenceTransition) { t.context = nil },
		func(t *convergenceTransition) { t.requiredSet = nil },
		func(t *convergenceTransition) { t.requiredSet = sp226Hash([]byte("wrong")) },
	} {
		bad := *tr
		mutate(&bad)
		f.deny(func() error {
			return f.owner.advance(f.ctx, token, f.action, "CLOSED", receipt, qualRequalEvidence(), &bad)
		})
	}
	f.deny(func() error {
		return f.owner.advance(f.ctx, token, f.action, "CLOSED", receipt, qualRequalEvidence(), nil)
	})
	f.ph.parentError = errConvergence
	f.deny(func() error {
		return f.owner.advance(f.ctx, token, f.action, "CLOSED", receipt, qualRequalEvidence(), tr)
	})
	f.ph.parentError = nil
	_, binding, err := f.owner.phases.encode(*tr)
	require.NoError(t, err)
	f.ph.rows[string(binding)].faults["transition"] = errConvergence
	f.deny(func() error {
		return f.owner.advance(f.ctx, token, f.action, "CLOSED", receipt, qualRequalEvidence(), tr)
	})
	delete(f.ph.rows[string(binding)].faults, "transition")
	f.advance("CLOSED", tr, receipt)
	f.leg("DRAINED", ConvergenceFamilyCEB, "DRWAQuiescenceAck")
	f.deny(func() error {
		return f.owner.advance(f.ctx, token, f.action, "PREPARED", sp226Hash([]byte("unexpected phase")), qualRequalEvidence(), tr)
	})
	f.local("PREPARED")
	h = f.head()
	key, err := f.owner.targetBodyKey(token, h.targetEpoch)
	require.NoError(t, err)
	f.node.put(key, []byte("bad"))
	_, err = f.owner.verifyPrepared(h)
	require.Error(t, err)
	h.targetHash = sp226Hash([]byte("bad"))
	_, err = f.owner.verifyPrepared(h)
	require.Error(t, err)
	f.node.put(key, f.target.raw)
	h = f.head()
	h.dependencies = sp226Hash([]byte("wrong"))
	_, err = f.owner.verifyPrepared(h)
	require.Error(t, err)
	h = f.head()
	ref := f.target.references[0]
	materialKey := append([]byte(currentLocalDependencyPrefix), qualRecordFrame(ref.Kind, ref.ID, ref.Version)...)
	f.node.put(materialKey, nil)
	_, err = f.owner.verifyPrepared(h)
	require.Error(t, err)
	f.node.put(materialKey, f.target.materials[0])
	h.token = bytes.Repeat([]byte{1}, c.maxBytes+1)
	_, err = f.owner.verifyPrepared(h)
	require.Error(t, err)

}

func TestQualDRWARequalificationEmptyPlanCurrentCutoff(t *testing.T) {
	f := qualRequalNew(t, 0, "SETUP")
	f.start()
	f.leg("CLOSED", ConvergenceFamilyCEB, "CLOSURE_ACK")
	f.leg("DRAINED", ConvergenceFamilyCEB, "DRWAQuiescenceAck")
	f.local("PREPARED")
	f.leg("ADMIN_DRAINED", ConvergenceFamilyCEB, "ADMIN_QUIESCENCE_ACK")
	f.leg("READY", ConvergenceFamilyCEB, "PREPARED_ACK")
	f.local("CURRENT")
	require.Zero(t, f.head().step)
	f.deny(func() error {
		return f.owner.advance(f.ctx, f.proposal.token, f.action, "CANCELLED", sp226Hash([]byte("late")), qualRequalEvidence(), nil)
	})
	f.host.plane = "FAIL_SAFE"
	f.leg("EXECUTED", ConvergenceFamilyCEB, "CURRENT_ACK")
	f.host.plane = "NORMAL"
	f.local("RESUMED")
	require.Equal(t, sp238SLifecycle(sp238SToken, 2, "SETUP"), f.node.value(sp238SLifecycleKey(sp238SToken)))
}

// Fault each native read/load/write/save of a successful transition, then
// exercise the exact positive path again. Baseline execution is rolled back
// in the fixture without releasing any output; the native owner is renewed.
func (f *qualRequalificationFixture) faultMatrix(call func() error) {
	f.t.Helper()
	_, _, err := f.owner.current.boundary.Commit()
	require.NoError(f.t, err)
	reopen := func() {
		boundary, err := NewRollbackContainment(f.node.store)
		require.NoError(f.t, err)
		f.owner.current.boundary = boundary
		f.g.boundary = boundary
		f.owner.phases.boundary = boundary
		f.node.boundary = boundary
	}
	reopen()
	store := f.node.store
	base := store.AccountsAdapter
	snapshot := store.JournalLen()
	root := f.node.root()
	meter := &sp238FaultStore{AccountsAdapter: base, failure: errors.New("synthetic native storage fault")}
	store.AccountsAdapter = meter
	require.NoError(f.t, call())
	store.AccountsAdapter = base
	require.NoError(f.t, store.RevertToSnapshot(snapshot))
	require.Equal(f.t, root, f.node.root())
	reopen()
	for kind, count := range []int{meter.reads, meter.loads, meter.writes, meter.saves} {
		for i := 1; i <= count; i++ {
			fault := &sp238FaultStore{AccountsAdapter: base, failure: meter.failure}
			switch kind {
			case 0:
				fault.failRead = i
			case 1:
				fault.failLoad = i
			case 2:
				fault.failWrite = i
			case 3:
				fault.failSave = i
			}
			store.AccountsAdapter = fault
			e := call()
			store.AccountsAdapter = base
			require.Error(f.t, e, fmt.Sprintf("native fault kind=%d at=%d of=%d", kind, i, count))
			require.Equal(f.t, root, f.node.root(), fmt.Sprintf("native fault kind=%d at=%d", kind, i))
			require.Equal(f.t, snapshot, store.JournalLen())
			if kind > 1 {
				continue
			}
			// Round 57: a missing trie node at the same read or account
			// load keeps the node-local class and its cause.
			missing := &sp238FaultStore{AccountsAdapter: base, failure: r57Missing(), failRead: fault.failRead, failLoad: fault.failLoad}
			store.AccountsAdapter = missing
			e = call()
			store.AccountsAdapter = base
			requireR57NodeLocal(f.t, e, "missing trie node kind=%d at=%d of=%d", kind, i, count)
			require.Equal(f.t, root, f.node.root())
			require.Equal(f.t, snapshot, store.JournalLen())
		}
	}
	require.NoError(f.t, call())
}

func TestQualDRWARequalificationJournalFaults(t *testing.T) {
	f := qualRequalNew(t, 0, "SETUP")
	f.authorize()
	f.faultMatrix(func() error { return f.g.start(f.ctx, f.action, qualRequalEvidence()) })
	f.leg("CLOSED", ConvergenceFamilyCEB, "CLOSURE_ACK")
	f.leg("DRAINED", ConvergenceFamilyCEB, "DRWAQuiescenceAck")
	call := func(next string, tr *convergenceTransition, receipt []byte) func() error {
		return func() error {
			return f.owner.advance(f.ctx, f.proposal.token, f.action, next, receipt, qualRequalEvidence(), tr)
		}
	}
	f.faultMatrix(call("PREPARED", nil, sp226Hash([]byte("prepare"))))
	f.leg("ADMIN_DRAINED", ConvergenceFamilyCEB, "ADMIN_QUIESCENCE_ACK")
	f.leg("READY", ConvergenceFamilyCEB, "PREPARED_ACK")
	f.faultMatrix(call("CURRENT", nil, sp226Hash([]byte("current"))))
	tr, receipt := f.phase(ConvergenceFamilyCEB, "CURRENT_ACK", false)
	f.faultMatrix(call("EXECUTED", tr, receipt))
	f.local("RESUMED")
}

func TestQualDRWARequalificationStartAndOwnerRefusals(t *testing.T) {
	f := qualRequalNew(t, 0, "SETUP")
	c := f.node.codec
	token := f.proposal.token
	f.authorize()
	begin := func(ctx *HeaderTimeContext, id []byte) error {
		return f.owner.current.boundary.Execute(func() (*vmcommon.VMOutput, error) { return f.owner.begin(ctx, id, qualRequalEvidence()) })
	}
	f.deny(func() error { return begin(f.ctx, []byte("wrong")) })
	f.deny(func() error { return begin(f.ctx, nil) })
	f.ctx = qualGovernedContext(t, f.clock, core.MetachainShardId, 121)
	f.deny(func() error { return begin(f.ctx, f.action) })
	f.ctx = qualGovernedContext(t, f.clock, core.MetachainShardId, 105)
	headKey, err := f.owner.key(token)
	require.NoError(t, err)
	old, raw, err := f.owner.read(token)
	require.NoError(t, err)
	f.node.put(headKey, nil)
	f.deny(func() error { return f.g.start(f.ctx, f.action, qualRequalEvidence()) })
	f.node.put(headKey, raw)
	old.sourceHash = sp226Hash([]byte("wrong"))
	bad, err := old.encode(c)
	require.NoError(t, err)
	f.node.put(headKey, bad)
	f.deny(func() error { return f.g.start(f.ctx, f.action, qualRequalEvidence()) })
	f.node.put(headKey, raw)
	lrcKey := sp238SLifecycleKey(sp238SToken)
	lrc := f.node.value(lrcKey)
	for _, bad := range [][]byte{nil, []byte("bad"), sp238SLifecycle(sp238SToken, 1, "REQUALIFYING")} {
		f.node.put(lrcKey, bad)
		f.deny(func() error { return f.g.start(f.ctx, f.action, qualRequalEvidence()) })
	}
	f.node.put(lrcKey, lrc)
	require.NoError(t, f.g.start(f.ctx, f.action, qualRequalEvidence()))
	h, raw, err := f.owner.read(token)
	require.NoError(t, err)
	n := sp238SShard(t, 0, f.genesis, sp238SActivation(f.node))
	_, err = newRequalificationRecords(n.reader, f.host, f.g, f.owner.class, nil)
	require.Error(t, err)
	replica, err := newRequalificationRecords(n.reader, f.host, nil, f.owner.class, nil)
	require.NoError(t, err)
	_, err = replica.begin(n.context, h.action, qualRequalEvidence())
	require.Error(t, err)
	require.NoError(t, replica.initialize(n.context, token, f.genesis.hash, qualRequalEvidence()))
	badHead := h
	badHead.generation++
	bad, err = badHead.encode(c)
	require.NoError(t, err)
	require.Error(t, replica.replicateStart(n.context, bad, qualRequalEvidence(), token))
	badHead = h
	badHead.payload = qualRecordFrame(binary.BigEndian.AppendUint64(nil, 1), f.genesis.hash, qualRecordFrame(f.target.raw,
		qualRecordFrame(qualRecordFrame([]byte("unreachable"), []byte("subject"), sp226Hash([]byte("wrong")), sp226Hash([]byte("target")), sp226Hash([]byte("ack"))))))
	bad, err = badHead.encode(c)
	require.NoError(t, err)
	require.Error(t, replica.replicateStart(n.context, bad, qualRequalEvidence(), token))
	require.NoError(t, replica.replicateStart(n.context, raw, qualRequalEvidence(), token))
	require.Error(t, replica.advance(n.context, token, h.action, "CLOSED", sp226Hash([]byte("bad")), qualRequalEvidence(), &convergenceTransition{}))
	require.Error(t, f.owner.verifySetupGeneration(c, token))
	f.node.put(headKey, []byte("malformed"))
	require.Error(t, f.owner.verifySetupGeneration(c, token))
	require.Error(t, f.owner.verifySetupGeneration(c, bytes.Repeat([]byte{1}, c.maxBytes+1)))
	base := f.node.store.AccountsAdapter
	for _, fault := range []*sp238FaultStore{{AccountsAdapter: base, failure: errRequalification, failRead: 1}, {AccountsAdapter: base, failure: errRequalification, failLoad: 1}} {
		f.node.store.AccountsAdapter = fault
		e := f.owner.verifySetupGeneration(c, token)
		f.node.store.AccountsAdapter = base
		require.Error(t, e)
	}
	f.node.put(headKey, raw)
}

func TestQualDRWARequalificationEpochNonreuse(t *testing.T) {
	f := qualRequalNew(t, 0, "SETUP")
	token := f.proposal.token
	c := f.node.codec
	hk, rk, err := f.owner.epochKeys(token, 2)
	require.NoError(t, err)
	_, _, err = f.owner.epochKeys(bytes.Repeat([]byte{1}, c.maxBytes+1), 2)
	require.Error(t, err)
	headKey, err := f.owner.key(token)
	require.NoError(t, err)
	_, headBytes, err := f.owner.read(token)
	require.NoError(t, err)
	high := f.node.value(hk)
	f.node.put(headKey, nil)
	f.deny(func() error { return f.owner.initialize(f.ctx, token, f.genesis.hash, qualRequalEvidence()) })
	f.node.put(hk, nil)
	f.faultMatrix(func() error { return f.owner.initialize(f.ctx, token, f.genesis.hash, qualRequalEvidence()) })
	require.Equal(t, high, f.node.value(hk))
	require.Equal(t, headBytes, f.node.value(headKey))
	// Fault every framing/decoding boundary of the read-only allocation
	// check, including the high-water and immutable-body key derivations.
	codec := f.owner.gate.codec
	baseMarshal := codec.marshaller
	meter := &pendingFinalTestMarshalizer{Marshalizer: baseMarshal}
	codec.marshaller = meter
	_, _, _, _, err = f.owner.checkProposedEpoch(token, f.proposal.payload)
	codec.marshaller = baseMarshal
	require.NoError(t, err)
	for i := 1; i <= meter.calls; i++ {
		codec.marshaller = &pendingFinalTestMarshalizer{Marshalizer: baseMarshal, faultAt: i}
		_, _, _, _, e := f.owner.checkProposedEpoch(token, f.proposal.payload)
		codec.marshaller = baseMarshal
		require.Error(t, e)
	}
	f.gasHost.envelope, err = f.g.envelope(f.proposal, 100)
	require.NoError(t, err)
	propose := func() error { var e error; f.action, e = f.g.propose(f.ctx, f.proposal); return e }
	for _, bad := range [][]byte{nil, []byte{1}, binary.BigEndian.AppendUint64(nil, ^uint64(0)), binary.BigEndian.AppendUint64(nil, 2)} {
		f.node.put(hk, bad)
		f.deny(propose)
	}
	f.node.put(hk, high)
	f.node.put(rk, []byte("spent, conflicting"))
	f.deny(propose)
	f.node.put(rk, nil)
	bodyKey, err := f.owner.targetBodyKey(token, 2)
	require.NoError(t, err)
	f.node.put(bodyKey, f.target.raw)
	f.deny(propose)
	f.node.put(bodyKey, nil)
	f.host.reserveFail = true
	f.deny(propose)
	f.host.reserveFail = false
	f.host.epochHook = func() { f.node.put(hk, binary.BigEndian.AppendUint64(nil, 4)) }
	f.deny(propose)
	nonceKey, err := f.g.key("nonce", f.g.domain, f.proposal.subject, f.proposal.class)
	require.NoError(t, err)
	f.host.epochHook = func() { f.node.put(nonceKey, binary.BigEndian.AppendUint64(nil, 9)) }
	f.deny(propose)
	f.host.epochHook = nil
	f.faultMatrix(propose)
	require.Equal(t, binary.BigEndian.AppendUint64(nil, 2), f.node.value(hk))
	reservation := f.node.value(rk)
	f.ctx = qualGovernedContext(t, f.clock, core.MetachainShardId, 105)
	require.NoError(t, f.g.authorize(f.ctx, f.action, []byte("synthetic-full-authorize")))
	start := func() error { return f.g.start(f.ctx, f.action, qualRequalEvidence()) }
	f.node.put(hk, high)
	f.deny(start)
	f.node.put(hk, binary.BigEndian.AppendUint64(nil, 2))
	f.node.put(rk, nil)
	f.deny(start)
	f.node.put(rk, []byte("conflicting reservation"))
	f.deny(start)
	f.node.put(rk, reservation)
	f.node.put(bodyKey, f.target.raw)
	f.deny(start)
	f.node.put(bodyKey, nil)
	// Expiry of a never-started action cannot release its reserved epoch.
	f.ctx = qualGovernedContext(t, f.clock, core.MetachainShardId, 120)
	require.NoError(t, f.g.cleanup(f.ctx, f.action, "EXPIRED", []byte("synthetic-no-irreversible-proof")))
	require.Equal(t, reservation, f.node.value(rk))
	require.Equal(t, binary.BigEndian.AppendUint64(nil, 2), f.node.value(hk))
	f.ctx = qualGovernedContext(t, f.clock, core.MetachainShardId, 125)
	f.proposal.nonce = 1
	f.proposal.earliest = 130
	f.proposal.until = 145
	f.gasHost.envelope, err = f.g.envelope(f.proposal, 125)
	require.NoError(t, err)
	f.deny(propose)
}
