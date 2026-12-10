package drwa

import (
	"bytes"
	"encoding/binary"
	"github.com/multiversx/mx-chain-core-go/core"
	"testing"

	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/stretchr/testify/require"
)

// Commit and reopen the actual protected store between every observed step.
// The fixture's clocks, certificates, CEBs and acknowledgement evidence are
// TEST_ONLY suppliers. These are record-owner histories, not an assertion
// that the fixture supplies production authority, tariffs or native proofs.
func sp269NominalCommitRead(t *testing.T, f *qualRequalificationFixture) []byte {
	n := f.node
	t.Helper()
	roots, _, err := n.boundary.Commit()
	require.NoError(t, err)
	require.Len(t, roots, 1)
	require.NoError(t, n.store.RecreateTrie(holders.NewDefaultRootHashesHolder(roots[0])))
	require.Zero(t, n.store.JournalLen())
	require.Equal(t, roots[0], n.root())
	// Commit closes the prior execution owner. Rebind all record owners
	// to a fresh containment over the same reopened native store.
	n.boundary, err = NewRollbackContainment(n.store)
	require.NoError(t, err)
	n.reader.boundary = n.boundary
	f.owner.current.boundary = n.boundary
	f.owner.phases.boundary = n.boundary
	f.g.boundary = n.boundary
	return roots[0]
}

func sp269NominalActionRead(t *testing.T, g *governedActionRecords, id []byte, status string) {
	t.Helper()
	a, _, _, err := g.load(id)
	require.NoError(t, err)
	require.Equal(t, id, a.id)
	require.Equal(t, status, a.status)
	counter, err := g.counterSnapshot(a)
	require.NoError(t, err)
	require.Len(t, counter.value, 8)
	next := binary.BigEndian.Uint64(counter.value)
	require.Equal(t, a.proposal.nonce+1, next)
	active, err := g.liveTokenActions(a.proposal.token)
	require.NoError(t, err)
	found := false
	for _, m := range active.members {
		if bytes.Equal(m.id, id) {
			found = true
			require.Equal(t, a.protected, m.protected)
		}
	}
	require.Equal(t, status == "PROPOSED" || status == "EXECUTABLE" || status == "IN_PROGRESS", found)
	t.Logf("action=%x digest=%x nonce=%d next_nonce=%d class=%q subject=%x token=%x bindings=%x protected=%t status=%s reason=%s started=%d expiry=%d window=%+v active=%x authority=TEST_ONLY",
		a.id, a.digest, a.proposal.nonce, next, a.proposal.class, a.proposal.subject, a.proposal.token, a.proposal.bindings, a.protected, a.status, a.reason, a.started, a.expiry, a.window, active.raw)
}

// Read the convergence record after creation and each separately committed
// acknowledgement. The bitmap/ACK expectations come from the ordered list
// of supplied shard receipts, not from the progress being checked.
func sp269NominalPhaseRead(t *testing.T, f *qualRequalificationFixture, tr convergenceTransition) (*convergenceTransition, []byte) {
	t.Helper()
	r := f.owner.phases
	key, binding, err := r.encode(tr)
	require.NoError(t, err)
	host := &qualConvergenceHost{t: t, store: f.node.store, key: key, binding: binding, acks: map[string]uint32{}, faults: map[string]error{}, hooks: map[string]func(){}}
	f.ph.rows[string(binding)] = host
	require.NoError(t, r.create(tr))
	expected := make([][]byte, 3)
	observe := func(status string, mask byte) {
		t.Helper()
		root := sp269NominalCommitRead(t, f)
		progress, err := r.load(key, binding, 3)
		require.NoError(t, err)
		require.Equal(t, status, progress.status)
		require.Equal(t, []byte{mask}, progress.bitmap)
		for i, ack := range expected {
			require.True(t, bytes.Equal(ack, progress.acks[i]))
		}
		t.Logf("convergence context=%+v action=%x target=%x dependencies=%x binding=%x status=%s mask=%x acks=%x commitment=%x root=%x journal=%d authority=TEST_ONLY",
			tr.context, tr.action, tr.target, tr.dependencies, binding, progress.status, progress.bitmap, progress.acks, progress.commitment, root, f.node.store.JournalLen())
	}
	observe("PENDING", 0)
	for i, shard := range tr.shards {
		local := bytes.Repeat([]byte{byte(i + 5)}, 32)
		ack := qualRecordFrame(binding, binary.BigEndian.AppendUint32(nil, shard), local)
		host.acks[string(ack)] = shard
		expected[i] = sp226Hash(ack)
		require.NoError(t, r.acknowledge(tr, shard, local, []byte("synthetic-S-R-H-M-B-proof")))
		observe("PENDING", byte((1<<(i+1))-1))
	}
	require.NoError(t, r.complete(tr))
	observe("COMPLETE", 7)
	return &tr, sp226Hash(qualRecordFrame(binding, []byte{7}, qualRecordFrame(expected...)))
}

func sp269NominalRequalPhase(t *testing.T, f *qualRequalificationFixture, family, phase string) (*convergenceTransition, []byte) {
	h := f.head()
	set := qualRecordFrame([]byte{0, 0, 0, 0}, []byte{0, 0, 0, 1}, []byte{0, 0, 0, 2})
	tr := convergenceTransition{action: h.action, digest: h.digest, token: h.token, target: h.targetHash, dependencies: h.dependencies, version: h.targetEpoch, shards: []uint32{0, 1, 2}, requiredSet: sp226Hash(set)}
	if family == ConvergenceFamilyContinuation {
		tr.target, tr.dependencies, tr.version = f.genesis.hash, f.genesis.commitment(t), h.sourceEpoch
	}
	if family != ConvergenceFamilyCEB || phase != "CURRENT_ACK" {
		lineage := qualRecordFrame(h.action, binary.BigEndian.AppendUint64(nil, h.generation))
		if phase == "REQUALIFICATION_ADMIN" {
			lineage = qualRecordFrame(lineage, binary.BigEndian.AppendUint64(nil, h.step))
		}
		tr.context = &convergencePhaseContext{family: []byte(family), phase: []byte(phase), lineage: lineage, predecessor: h.receipt}
	}
	return sp269NominalPhaseRead(t, f, tr)
}

func sp269NominalRecoveryPhase(t *testing.T, f *qualRecoveryFixture, next string) (*convergenceTransition, []byte) {
	h := f.headRecovery()
	_, family, phase := recoveryLeg(next)
	if phase == "" {
		return nil, sp226Hash([]byte(next))
	}
	set := qualRecordFrame([]byte{0, 0, 0, 0}, []byte{0, 0, 0, 1}, []byte{0, 0, 0, 2})
	tr := convergenceTransition{action: h.action, digest: h.digest, token: h.token, target: h.targetHash, dependencies: h.dependencies, version: h.targetEpoch, shards: []uint32{0, 1, 2}, requiredSet: sp226Hash(set),
		context: &convergencePhaseContext{family: []byte(family), phase: []byte(phase), lineage: h.action, predecessor: h.receipt}}
	return sp269NominalPhaseRead(t, f.qualRequalificationFixture, tr)
}

func sp269NominalShardCommit(t *testing.T, n *sp238SNode, r *requalificationRecords) []byte {
	t.Helper()
	roots, _, err := n.boundary.Commit()
	require.NoError(t, err)
	require.Len(t, roots, 1)
	require.NoError(t, n.store.RecreateTrie(holders.NewDefaultRootHashesHolder(roots[0])))
	require.Zero(t, n.store.JournalLen())
	n.boundary, err = NewRollbackContainment(n.store)
	require.NoError(t, err)
	n.reader.boundary = n.boundary
	r.current.boundary = n.boundary
	return roots[0]
}

func TestQualSP269NominalRequalificationPersistentHistory(t *testing.T) {
	for _, cancel := range []bool{false, true} {
		name := "currentize"
		steps := 2
		if cancel {
			name, steps = "cancel", 0
		}
		t.Run(name, func(t *testing.T) {
			// SETUP_SEALED allows both continuation and completion without
			// making an additional OPEN/emergency-policy assumption.
			f := qualRequalNew(t, steps, "SETUP_SEALED")
			token := f.proposal.token
			observe := func(phase, outcome, lrc, actionStatus string, epoch, step uint64, receipt []byte) {
				t.Helper()
				root := sp269NominalCommitRead(t, f)
				h, raw, err := f.owner.read(token)
				require.NoError(t, err)
				require.Equal(t, phase, h.phase)
				require.Equal(t, outcome, h.outcome)
				require.Equal(t, step, h.step)
				e, hash := h.current()
				require.Equal(t, epoch, e)
				wantHash := f.genesis.hash
				if epoch == 2 {
					wantHash = f.target.hash
				}
				require.Equal(t, wantHash, hash)
				require.Equal(t, sp238SLifecycle(sp238SToken, epoch, lrc), f.node.value(sp238SLifecycleKey(sp238SToken)))
				if phase != "IDLE" {
					require.Equal(t, uint64(1), h.generation)
					require.Equal(t, uint64(1), h.sourceEpoch)
					require.Equal(t, uint64(2), h.targetEpoch)
					require.Equal(t, f.genesis.hash, h.sourceHash)
					require.Equal(t, f.target.hash, h.targetHash)
					require.Equal(t, f.action, h.action)
					if receipt != nil {
						require.Equal(t, receipt, h.receipt)
					}
				}
				if actionStatus != "" {
					sp269NominalActionRead(t, f.g, f.action, actionStatus)
				}
				t.Logf("S10 phase=%s outcome=%s current_epoch=%d current_hash=%x source_epoch=%d source=%x target_epoch=%d target=%x dependencies=%x generation=%d admin_step=%d action=%x digest=%x receipt=%x lifecycle=%s head=%x root=%x journal=%d authority=TEST_ONLY monetary=not-supplied-by-record-owner",
					h.phase, h.outcome, e, hash, h.sourceEpoch, h.sourceHash, h.targetEpoch, h.targetHash, h.dependencies, h.generation, h.step, h.action, h.digest, h.receipt, lrc, raw, root, f.node.store.JournalLen())
			}
			observe("IDLE", "", "SETUP_SEALED", "", 1, 0, nil)
			var err error
			f.gasHost.envelope, err = f.g.envelope(f.proposal, 100)
			require.NoError(t, err)
			f.action, err = f.g.propose(f.ctx, f.proposal)
			require.NoError(t, err)
			sp269NominalCommitRead(t, f)
			sp269NominalActionRead(t, f.g, f.action, "PROPOSED")
			f.ctx = qualGovernedContext(t, f.clock, core.MetachainShardId, 105)
			require.NoError(t, f.g.authorize(f.ctx, f.action, []byte("synthetic-full-authorize")))
			sp269NominalCommitRead(t, f)
			sp269NominalActionRead(t, f.g, f.action, "EXECUTABLE")
			require.NoError(t, f.g.start(f.ctx, f.action, qualRequalEvidence()))
			observe("CLOSING", "", "REQUALIFYING", "IN_PROGRESS", 1, 0, nil)
			// Independent native shard owners, not reconstructed head snapshots.
			var shards []*sp238SNode
			var owners []*requalificationRecords
			shardObserve := func(n *sp238SNode, r *requalificationRecords, phase, outcome, lrc string, epoch, step uint64, receipt []byte) {
				root := sp269NominalShardCommit(t, n, r)
				got, raw, err := r.read(token)
				require.NoError(t, err)
				require.Equal(t, phase, got.phase)
				require.Equal(t, outcome, got.outcome)
				require.Equal(t, step, got.step)
				e, hash := got.current()
				require.Equal(t, epoch, e)
				wantHash := f.genesis.hash
				if epoch == 2 {
					wantHash = f.target.hash
				}
				require.Equal(t, wantHash, hash)
				require.Equal(t, sp238SLifecycle(sp238SToken, epoch, lrc), n.value(sp238SLifecycleKey(sp238SToken)))
				require.Equal(t, f.action, got.action)
				if receipt != nil {
					require.Equal(t, receipt, got.receipt)
				}
				t.Logf("S10 shard=%d phase=%s epoch=%d hash=%x generation=%d admin_step=%d action=%x digest=%x receipt=%x lifecycle=%s head=%x root=%x journal=%d authority=TEST_ONLY",
					n.shard, phase, e, hash, got.generation, got.step, got.action, got.digest, got.receipt, lrc, raw, root, n.store.JournalLen())
			}
			_, startRaw, err := f.owner.read(token)
			require.NoError(t, err)
			for i := uint32(0); i < 3; i++ {
				n := sp238SShard(t, i, f.genesis, sp238SActivation(f.node))
				r, e := newRequalificationRecords(n.reader, &qualRequalificationHost{plane: "NORMAL"}, nil, f.owner.class, nil)
				require.NoError(t, e)
				require.NoError(t, r.initialize(n.context, token, f.genesis.hash, qualRequalEvidence()))
				n.put(sp238SLifecycleKey(sp238SToken), sp238SLifecycle(sp238SToken, 1, "SETUP_SEALED"))
				require.NoError(t, r.replicateStart(n.context, startRaw, qualRequalEvidence(), token))
				shardObserve(n, r, "CLOSING", "", "REQUALIFYING", 1, 0, nil)
				shards = append(shards, n)
				owners = append(owners, r)
			}

			type transition struct {
				next, family, phase, outcome, lrc, status string
				epoch, step                               uint64
			}
			history := []transition{
				{"CLOSED", ConvergenceFamilyCEB, "CLOSURE_ACK", "", "REQUALIFYING", "IN_PROGRESS", 1, 0},
				{"DRAINED", ConvergenceFamilyCEB, "DRWAQuiescenceAck", "", "REQUALIFYING", "IN_PROGRESS", 1, 0},
				{"PREPARED", "", "", "", "REQUALIFYING", "IN_PROGRESS", 1, 0},
			}
			if cancel {
				history = append(history,
					transition{"CANCELLED", "", "", "CANCELLED", "REQUALIFYING", "CANCELLED", 1, 0},
					transition{"CANCEL_FENCED", ConvergenceFamilyContinuation, "cancellation-fence", "CANCELLED", "REQUALIFYING", "CANCELLED", 1, 0},
					transition{"CANCEL_CLOSED", ConvergenceFamilyContinuation, "CLOSURE_ACK", "CANCELLED", "REQUALIFYING", "CANCELLED", 1, 0},
					transition{"CANCEL_DRAINED", ConvergenceFamilyContinuation, "DRWAQuiescenceAck", "CANCELLED", "REQUALIFYING", "CANCELLED", 1, 0},
					transition{"CANCEL_CONVERGED", ConvergenceFamilyContinuation, "CURRENT_ACK", "CANCELLED", "REQUALIFYING", "CANCELLED", 1, 0},
					transition{"RESUMED", "", "", "CANCELLED", "SETUP", "CANCELLED", 1, 0})
			} else {
				history = append(history,
					transition{"PREPARED", ConvergenceFamilyCEB, "REQUALIFICATION_ADMIN", "", "REQUALIFYING", "IN_PROGRESS", 1, 1},
					transition{"PREPARED", ConvergenceFamilyCEB, "REQUALIFICATION_ADMIN", "", "REQUALIFYING", "IN_PROGRESS", 1, 2},
					transition{"ADMIN_DRAINED", ConvergenceFamilyCEB, "ADMIN_QUIESCENCE_ACK", "", "REQUALIFYING", "IN_PROGRESS", 1, 2},
					transition{"READY", ConvergenceFamilyCEB, "PREPARED_ACK", "", "REQUALIFYING", "IN_PROGRESS", 1, 2},
					transition{"CURRENT", "", "", "", "REQUALIFYING", "IN_PROGRESS", 2, 2},
					transition{"EXECUTED", ConvergenceFamilyCEB, "CURRENT_ACK", "EXECUTED", "REQUALIFYING", "EXECUTED", 2, 2},
					transition{"RESUMED", "", "", "EXECUTED", "SETUP", "EXECUTED", 2, 2})
			}
			for _, s := range history {
				var tr *convergenceTransition
				receipt := sp226Hash([]byte("synthetic-" + s.next))
				if s.family != "" {
					tr, receipt = sp269NominalRequalPhase(t, f, s.family, s.phase)
				}
				require.NoError(t, f.owner.advance(f.ctx, token, f.action, s.next, receipt, qualRequalEvidence(), tr))
				observe(s.next, s.outcome, s.lrc, s.status, s.epoch, s.step, receipt)
				for i, r := range owners {
					require.NoError(t, r.advance(shards[i].context, token, f.action, s.next, receipt, qualRequalEvidence(), nil))
					shardObserve(shards[i], r, s.next, s.outcome, s.lrc, s.epoch, s.step, receipt)
				}
			}
		})
	}
}

func TestQualSP269NominalProgrammeRecoveryPersistentHistory(t *testing.T) {
	t.Run("open_PA_loss", func(t *testing.T) { sp269NominalRecoveryHistory(t, "OPEN", scopedPA) })
	t.Run("sealed_PR_loss", func(t *testing.T) { sp269NominalRecoveryHistory(t, "WIND_DOWN_SEALED", scopedPR) })
	t.Run("setup_combined_loss", func(t *testing.T) { sp269NominalRecoveryHistory(t, "SETUP", scopedPA, scopedPR) })
}

func sp269NominalRecoveryHistory(t *testing.T, source string, roles ...string) {
	t.Helper()
	f := newQualRecovery(t, source, roles...)
	sealed := source == "WIND_DOWN_SEALED"
	expectedLRC := func(phase string) string {
		if phase == "IDLE" || sealed {
			return source
		}
		return "REQUALIFYING"
	}
	w := f.w
	token := f.genesis.body.token
	observe := func(phase, status string, epoch uint64, receipt []byte) {
		t.Helper()
		root := sp269NominalCommitRead(t, f.qualRequalificationFixture)
		h, raw, err := f.p.read(token)
		require.NoError(t, err)
		require.Equal(t, phase, h.phase)
		e, hash := h.current()
		require.Equal(t, epoch, e)
		wantHash := f.genesis.hash
		if epoch == 2 {
			wantHash = f.target.hash
		}
		require.Equal(t, wantHash, hash)
		occ := w.occupancy(sp238SToken)
		require.Empty(t, occ.ordinary)
		if phase == "IDLE" || phase == "EXECUTED" || phase == "ATTESTED" {
			require.Empty(t, occ.protected)
			require.NoError(t, f.p.VerifyHolderDecisionFence(token, epoch))
		} else {
			require.Equal(t, []string{string(f.action)}, occ.protected)
			require.Equal(t, f.action, h.action)
			require.Equal(t, f.genesis.hash, h.sourceHash)
			require.Equal(t, f.target.hash, h.targetHash)
			require.Equal(t, uint64(1), h.sourceEpoch)
			require.Equal(t, uint64(2), h.targetEpoch)
			require.Error(t, f.p.VerifyHolderDecisionFence(token, 1))
			require.Error(t, f.p.VerifyHolderDecisionFence(token, 2))
		}
		if receipt != nil {
			require.Equal(t, receipt, h.receipt)
		}
		if status != "" {
			sp269NominalActionRead(t, w.g, f.action, status)
		}
		lrc := expectedLRC(phase)
		require.Equal(t, sp238SLifecycle(sp238SToken, epoch, lrc), f.node.value(sp238SLifecycleKey(sp238SToken)))
		t.Logf("S12 phase=%s current_epoch=%d current_hash=%x source_epoch=%d source=%x target_epoch=%d target=%x predecessor=%x dependencies=%x action=%x digest=%x receipt=%x lifecycle=%s protected_count=%d head=%x root=%x journal=%d authority=TEST_ONLY monetary=not-supplied-by-record-owner",
			h.phase, e, hash, h.sourceEpoch, h.sourceHash, h.targetEpoch, h.targetHash, h.predecessor, h.dependencies, h.action, h.digest, h.receipt, lrc, len(occ.protected), raw, root, f.node.store.JournalLen())
	}
	observe("IDLE", "", 1, nil)
	class, err := f.p.classForPayload(f.payload)
	require.NoError(t, err)
	proposal := w.proposal(string(class), sp238SToken, f.payload)
	row, ok := sp228Matrix(f.roles, true)
	require.True(t, ok)
	w.claim(proposal, true, f.roles...)
	f.action, err = w.submit(proposal, w.admission(proposal, row.proposer, row.admission))
	require.NoError(t, err)
	sp269NominalCommitRead(t, f.qualRequalificationFixture)
	sp269NominalActionRead(t, w.g, f.action, "PROPOSED")
	w.at(w.now + 5)
	f.ctx = w.ctx
	cert := w.execution(f.action, row.execution...)
	require.NoError(t, w.g.authorize(w.ctx, f.action, cert))
	w.status[string(f.action)] = "EXECUTABLE"
	sp269NominalCommitRead(t, f.qualRequalificationFixture)
	sp269NominalActionRead(t, w.g, f.action, "EXECUTABLE")
	require.NoError(t, w.g.start(w.ctx, f.action, cert))
	observe("FENCED", "IN_PROGRESS", 1, nil)
	var shards []*sp238SNode
	var parents []*requalificationRecords
	var owners []*programmeRecoveryRecords
	shardObserve := func(n *sp238SNode, r *requalificationRecords, p *programmeRecoveryRecords, phase string, epoch uint64, receipt []byte) {
		root := sp269NominalShardCommit(t, n, r)
		got, raw, err := p.read(token)
		require.NoError(t, err)
		require.Equal(t, phase, got.phase)
		e, hash := got.current()
		require.Equal(t, epoch, e)
		wantHash := f.genesis.hash
		if epoch == 2 {
			wantHash = f.target.hash
		}
		require.Equal(t, wantHash, hash)
		require.Equal(t, sp238SLifecycle(sp238SToken, epoch, expectedLRC(phase)), n.value(sp238SLifecycleKey(sp238SToken)))
		require.Equal(t, f.action, got.action)
		if receipt != nil {
			require.Equal(t, receipt, got.receipt)
		}
		if phase == "EXECUTED" || phase == "ATTESTED" {
			require.NoError(t, p.VerifyHolderDecisionFence(token, epoch))
		} else {
			require.Error(t, p.VerifyHolderDecisionFence(token, 1))
			require.Error(t, p.VerifyHolderDecisionFence(token, 2))
		}
		if phase == "ATTESTED" {
			actual, e := p.terminalAttestation(token, epoch, wantHash)
			require.NoError(t, e)
			require.Equal(t, receipt, actual)
			t.Logf("S12/S14 shard=%d terminal_attestation=%x hash=%x epoch=%d TEST_ONLY proof supplier", n.shard, actual, wantHash, epoch)
		}
		t.Logf("S12 shard=%d phase=%s epoch=%d hash=%x action=%x digest=%x receipt=%x head=%x root=%x journal=%d authority=TEST_ONLY",
			n.shard, phase, e, hash, got.action, got.digest, got.receipt, raw, root, n.store.JournalLen())
	}
	_, startRaw, err := f.p.read(token)
	require.NoError(t, err)
	for i := uint32(0); i < 3; i++ {
		n := sp238SShard(t, i, f.genesis, sp238SActivation(f.node))
		if sealed {
			qualRecoveryLRC(t, n, "SETUP")
			key := append([]byte(registrationActivationPrefix), token...)
			af, e := n.codec.unframe(n.value(key), 4)
			require.NoError(t, e)
			n.put(key, qualRecordFrame(af[0], af[1], []byte("Active"), af[3]))
		}
		r, e := newRequalificationRecords(n.reader, &qualRequalificationHost{plane: "NORMAL"}, nil, f.owner.class, nil)
		require.NoError(t, e)
		require.NoError(t, r.initialize(n.context, token, f.genesis.hash, qualRequalEvidence()))
		p, e := newProgrammeRecoveryRecords(r, &qualRecoveryHost{}, qualRecoveryClasses, qualRecoveryPurposes)
		require.NoError(t, e)
		require.NoError(t, p.initialize(n.context, token, f.genesis.hash, qualRequalEvidence()))
		qualRecoveryLRC(t, n, source)
		require.NoError(t, p.replicateStart(n.context, token, startRaw, qualRequalEvidence()))
		for j, ref := range f.target.references {
			require.NoError(t, n.gate.installDependency(ref, f.target.materials[j]))
		}
		shardObserve(n, r, p, "FENCED", 1, nil)
		shards = append(shards, n)
		parents = append(parents, r)
		owners = append(owners, p)
	}

	type phaseStep struct {
		phase, status string
		epoch         uint64
	}
	history := []phaseStep{
		{"CLOSED", "IN_PROGRESS", 1}, {"DRAINED", "IN_PROGRESS", 1}, {"PREPARED", "IN_PROGRESS", 1}, {"READY", "IN_PROGRESS", 1},
		{"CURRENT", "IN_PROGRESS", 2}, {"CONVERGED", "IN_PROGRESS", 2}, {"CLEARING", "IN_PROGRESS", 2}, {"EXECUTED", "EXECUTED", 2},
	}
	if sealed {
		history = append(history, phaseStep{"ATTESTED", "EXECUTED", 2})
	}
	for _, s := range history {
		tr, receipt := sp269NominalRecoveryPhase(t, f, s.phase)
		require.NoError(t, f.p.advance(f.ctx, token, f.action, s.phase, receipt, qualRequalEvidence(), tr))
		observe(s.phase, s.status, s.epoch, receipt)
		if s.phase == "ATTESTED" {
			actual, e := f.p.terminalAttestation(token, 2, f.target.hash)
			require.NoError(t, e)
			require.Equal(t, receipt, actual)
			t.Logf("S12/S14 meta terminal_attestation=%x hash=%x epoch=2 TEST_ONLY proof supplier", actual, f.target.hash)
		}
		for i, p := range owners {
			require.NoError(t, p.advance(shards[i].context, token, f.action, s.phase, receipt, qualRequalEvidence(), nil))
			shardObserve(shards[i], parents[i], p, s.phase, s.epoch, receipt)
		}

	}
}
