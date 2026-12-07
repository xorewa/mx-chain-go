package drwa

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// SP2-54 (tracker L93; Plan L573; Part A L6337-6340, F.5 D09 L11147 and
// D10 L11148). Every expectation below is written from those lines. The
// authority is the existing SP2-27 synthetic constitution fixture
// (qualSP227ConstitutionNew) and the f1 test policy; neither is a selected
// production authority, roster, version or price.

// sp254Floor is the literal certificate floor of an operation, written from
// Part A L6337-6338 (scoped independent release-class floor, §3.3): an add
// needs the emergency authority; a release needs the programme authority and
// the programme regulator, plus the third floor when high impact.
func sp254Floor(op string, high bool) []scopedAuthorityRequirement {
	if op != EmergencyRelease {
		return []scopedAuthorityRequirement{{scopedEA, "add", scopedCurrent}}
	}
	floor := []scopedAuthorityRequirement{{scopedPA, "release", scopedCurrent}, {scopedPR, "release", scopedCurrent}}
	if high {
		floor = append(floor, scopedAuthorityRequirement{scopedATA, "release", scopedCurrent})
	}
	return floor
}

// sp254Candidate builds the exact successor the owner itself would build for
// op/mask against the current canonical head, with its key and predecessor
// commitment. It does not stage anything.
func sp254Candidate(t *testing.T, w *f1EmergencyNode, s EmergencyHeadSubject, op string, mask uint64) (emergencyCandidate, []byte, []byte) {
	t.Helper()
	p := EmergencyHeadProposal{EmergencyHeadSubject: s, Operation: op, Mask: mask,
		AuthorityVersion: []byte("synthetic-current"), Authorization: []byte("placeholder")}
	h, err := w.o.CurrentHead(s)
	require.NoError(t, err)
	if h != nil {
		p.PreviousVersion, p.PreviousID = h.Version, h.RestrictionID
	}
	c, predecessor, err := w.o.proposal(p)
	require.NoError(t, err)
	key, err := w.o.key(s)
	require.NoError(t, err)
	return c, key, predecessor
}

// sp254Authorize signs the exact digest of candidate c (authorization
// excluded, as Admit computes it) with the given certificate roles through
// the synthetic SP2-27 fixture. Initialization uses the f1 inception token.
func sp254Authorize(t *testing.T, w *f1EmergencyNode, c emergencyCandidate, wants []scopedAuthorityRequirement) []byte {
	t.Helper()
	if c.operation == EmergencyInitialize {
		return []byte("fixture-inception")
	}
	c.authorization = nil
	raw, err := w.o.encodeCandidate(c)
	require.NoError(t, err)
	key, err := w.o.key(c.head.EmergencyHeadSubject)
	require.NoError(t, err)
	digest := w.o.codec.hasher.Compute(string(raw))
	w.f.r = w.o.args.ScopedAuthority.request(key, c.operation, digest, w.n.self)
	w.f.s.v.lrc = w.p.context.Lifecycle
	w.f.s.v.plane = w.p.context.Plane
	w.f.bindRequest()
	var frames [][]byte
	for _, proof := range w.f.sign(t, wants) {
		var indexes [][]byte
		for _, i := range proof.indices {
			indexes = append(indexes, binary.BigEndian.AppendUint64(nil, i))
		}
		ix, e := w.o.codec.frame(indexes...)
		require.NoError(t, e)
		sigs, e := w.o.codec.frame(proof.signatures...)
		require.NoError(t, e)
		b, e := w.o.codec.frame(proof.id, proof.hash, binary.BigEndian.AppendUint64(nil, proof.version),
			binary.BigEndian.AppendUint64(nil, uint64(proof.notBefore)), binary.BigEndian.AppendUint64(nil, uint64(proof.until)), ix, sigs)
		require.NoError(t, e)
		frames = append(frames, b)
	}
	auth, err := w.o.codec.frame(frames...)
	require.NoError(t, err)
	return auth
}

// sp254Body returns the signed class body of c, as the importer carries it.
func sp254Body(t *testing.T, w *f1EmergencyNode, c emergencyCandidate) []byte {
	t.Helper()
	c.authorization = sp254Authorize(t, w, c, sp254Floor(c.operation, w.f.s.v.highImpact))
	body, err := w.o.encodeCandidate(c)
	require.NoError(t, err)
	return body
}

// sp254Proposal is the request form of candidate c with authorization auth.
func sp254Proposal(c emergencyCandidate, auth []byte) EmergencyHeadProposal {
	return EmergencyHeadProposal{EmergencyHeadSubject: c.head.EmergencyHeadSubject, Operation: c.operation,
		PreviousVersion: c.previousVersion, PreviousID: c.previousID, AuthorityVersion: c.head.AuthorityVersion,
		Mask: c.head.Mask, Authorization: auth}
}

// sp254Refused runs a refused class hook and checks that the canonical head,
// the trie root and the journal are unchanged.
func sp254Refused(t *testing.T, w *f1EmergencyNode, s EmergencyHeadSubject, label string, run func() error) {
	t.Helper()
	before, err := w.o.CurrentHead(s)
	require.NoError(t, err)
	root, journal := w.n.root(), w.n.faults.JournalLen()
	require.Error(t, run(), label)
	after, err := w.o.CurrentHead(s)
	require.NoError(t, err)
	require.Equal(t, before, after, label)
	require.Equal(t, root, w.n.root(), label)
	require.Equal(t, journal, w.n.faults.JournalLen(), label)
}

// sp254Encoded is the canonical head encoding, the exact persisted form
// (an absent optional time decodes as an empty, not nil, field).
func sp254Encoded(t *testing.T, w *f1EmergencyNode, h EmergencyHead) []byte {
	t.Helper()
	raw, err := w.o.encodeHead(h)
	require.NoError(t, err)
	return raw
}

// sp254Rehead gives c a different head version with its own exact
// restriction ID, so the body stays canonically encodable.
func sp254Rehead(t *testing.T, w *f1EmergencyNode, key []byte, c emergencyCandidate, version uint64) emergencyCandidate {
	t.Helper()
	c.head.Version = version
	var err error
	c.head.RestrictionID, err = w.o.restrictionID(key, c.head)
	require.NoError(t, err)
	return c
}

// Case 1 (D09 ordering): add, broaden and lift are admitted in order through
// StageToken -> Admit -> VerifyPromotion. Each successor with a wrong
// predecessor version, predecessor ID or head version - each separately
// correctly signed, so only the ordering rule can refuse it - is refused by
// both class hooks; the canonical head and root stay unchanged.
func TestQualSP254D09OrderedSuccessorsAndRefusals(t *testing.T) {
	all := qualSP227Rosters(t)
	w := f1EmergencyNew(t, core.MetachainShardId, nil, all)
	token := []byte("RWA-abcdef")
	s := EmergencyHeadSubject{Token: token, Scope: EmergencyTokenScope, Subject: token}
	var staleLift []byte
	var staleCommitment []byte
	for _, step := range []struct {
		name string
		op   string
		mask uint64
	}{{"initialize", EmergencyInitialize, 0}, {"add", EmergencyAdd, 1}, {"broaden", EmergencyAdd, 3}, {"lift", EmergencyRelease, 0}} {
		b := w.n.next(false)
		require.NoError(t, w.n.begin(b))
		c, key, predecessor := sp254Candidate(t, w, s, step.op, step.mask)
		prior, err := w.o.CurrentHead(s)
		require.NoError(t, err)
		hooks := func(label string, bad emergencyCandidate, predecessor []byte) {
			body := sp254Body(t, w, bad)
			sp254Refused(t, w, s, step.name+" Admit "+label, func() error { return w.o.Admit(key, bad.head.Version, predecessor, body) })
			sp254Refused(t, w, s, step.name+" VerifyPromotion "+label, func() error {
				return w.o.VerifyPromotion(key, bad.head.Version, predecessor, body)
			})
		}
		bad := c
		bad.previousVersion = c.previousVersion + 1
		hooks("previous version ahead", bad, predecessor)
		if c.previousVersion > 0 {
			bad = c
			bad.previousVersion = c.previousVersion - 1
			hooks("previous version behind", bad, predecessor)
		}
		bad = c
		bad.previousID = []byte("stale predecessor id")
		hooks("previous id", bad, predecessor)
		bad = sp254Rehead(t, w, key, c, c.head.Version+1)
		hooks("skipped head version", bad, predecessor)
		if prior != nil {
			bad = sp254Rehead(t, w, key, c, prior.Version)
			hooks("repeated head version", bad, predecessor)
		}
		switch step.name {
		case "add":
			// Out of order: a release (lift) before any restriction exists.
			outOfOrder := c
			outOfOrder.operation = EmergencyRelease
			outOfOrder.head.Mask, outOfOrder.head.Active = 0, false
			outOfOrder = sp254Rehead(t, w, key, outOfOrder, outOfOrder.head.Version)
			hooks("lift before add", outOfOrder, predecessor)
		case "broaden":
			// A broaden keeps every held bit; a disjoint mask is not a broaden.
			disjoint := c
			disjoint.head.Mask = 2
			disjoint = sp254Rehead(t, w, key, disjoint, disjoint.head.Version)
			hooks("non-superset broaden", disjoint, predecessor)
			// A lift signed against the add (version 2) predecessor, kept until
			// the broaden is canonical, is replayed below.
			lift := c
			lift.operation = EmergencyRelease
			lift.head.Mask, lift.head.Active = 0, false
			lift = sp254Rehead(t, w, key, lift, lift.head.Version)
			staleLift = sp254Body(t, w, lift)
			staleCommitment = predecessor
		case "lift":
			// The stale lift names the replaced predecessor: refused with the
			// current commitment and with the replaced one.
			// It carries its own head version (3), one below this lift's.
			stale := c.head.Version - 1
			sp254Refused(t, w, s, "stale lift, current commitment", func() error { return w.o.Admit(key, stale, predecessor, staleLift) })
			sp254Refused(t, w, s, "stale lift, replaced commitment", func() error { return w.o.Admit(key, stale, staleCommitment, staleLift) })
			sp254Refused(t, w, s, "stale lift promotion", func() error { return w.o.VerifyPromotion(key, stale, predecessor, staleLift) })
		}
		// The exact successor passes both hooks read-only, then is staged and
		// promoted through the native importer.
		good := sp254Body(t, w, c)
		root := w.n.root()
		require.NoError(t, w.o.Admit(key, c.head.Version, predecessor, good), step.name)
		require.NoError(t, w.o.VerifyPromotion(key, c.head.Version, predecessor, good), step.name)
		require.Equal(t, root, w.n.root())
		require.NoError(t, w.stage(sp254Proposal(c, sp254Authorize(t, w, c, sp254Floor(c.operation, false)))), step.name)
		head, err := w.o.CurrentHead(s)
		require.NoError(t, err)
		require.Equal(t, prior, head, "pending is not canonical")
		w.finalize(b)
		head, err = w.o.CurrentHead(s)
		require.NoError(t, err)
		require.Equal(t, sp254Encoded(t, w, c.head), sp254Encoded(t, w, *head), step.name)
	}
	head, err := w.o.CurrentHead(s)
	require.NoError(t, err)
	require.Equal(t, uint64(4), head.Version)
	require.False(t, head.Active)
}

// Case 2 (independent floors, Part A L6337-6339): the add floor alone does
// not satisfy a lift, no PA-only/PR-only lift succeeds, the release floor
// does not satisfy an add, and the lift floor (with the third role when high
// impact) does.
func TestQualSP254IndependentLiftFloor(t *testing.T) {
	all := qualSP227Rosters(t)
	w := f1EmergencyNew(t, core.MetachainShardId, nil, all)
	token := []byte("RWA-abcdef")
	s := EmergencyHeadSubject{Token: token, Scope: EmergencyTokenScope, Subject: token}
	ea := scopedAuthorityRequirement{scopedEA, "add", scopedCurrent}
	pa := scopedAuthorityRequirement{scopedPA, "release", scopedCurrent}
	pr := scopedAuthorityRequirement{scopedPR, "release", scopedCurrent}
	ata := scopedAuthorityRequirement{scopedATA, "release", scopedCurrent}
	attempt := func(c emergencyCandidate, wants ...scopedAuthorityRequirement) func() error {
		return func() error { return w.stage(sp254Proposal(c, sp254Authorize(t, w, c, wants))) }
	}
	apply := func(op string, mask uint64, wants ...scopedAuthorityRequirement) {
		b := w.n.next(false)
		require.NoError(t, w.n.begin(b))
		c, _, _ := sp254Candidate(t, w, s, op, mask)
		require.NoError(t, attempt(c, wants...)())
		w.finalize(b)
	}
	apply(EmergencyInitialize, 0)
	b := w.n.next(false)
	require.NoError(t, w.n.begin(b))
	add, _, _ := sp254Candidate(t, w, s, EmergencyAdd, 1)
	sp254Refused(t, w, s, "release floor for an add", attempt(add, pa, pr))
	sp254Refused(t, w, s, "PA alone for an add", attempt(add, pa))
	require.NoError(t, attempt(add, ea)())
	w.finalize(b)

	b = w.n.next(false)
	require.NoError(t, w.n.begin(b))
	lift, _, _ := sp254Candidate(t, w, s, EmergencyRelease, 0)
	sp254Refused(t, w, s, "add floor alone for a lift (EA-only)", attempt(lift, ea))
	sp254Refused(t, w, s, "PA-only lift", attempt(lift, pa))
	sp254Refused(t, w, s, "PA with the add floor in the PR slot", attempt(lift, pa, ea))
	require.NoError(t, attempt(lift, pa, pr)())
	w.finalize(b)
	head, err := w.o.CurrentHead(s)
	require.NoError(t, err)
	require.False(t, head.Active)

	// High impact: the third independent floor is required as well.
	apply(EmergencyAdd, 1, ea)
	w.f.s.v.highImpact = true
	b = w.n.next(false)
	require.NoError(t, w.n.begin(b))
	lift, _, _ = sp254Candidate(t, w, s, EmergencyRelease, 0)
	sp254Refused(t, w, s, "high impact without ATA", attempt(lift, pa, pr))
	sp254Refused(t, w, s, "high impact, add floor in the ATA slot", attempt(lift, pa, pr, ea))
	require.NoError(t, attempt(lift, pa, pr, ata)())
	w.finalize(b)
	head, err = w.o.CurrentHead(s)
	require.NoError(t, err)
	require.False(t, head.Active)
}

// sp254Reopen commits nothing new: it reopens a fresh AccountsDB over the
// node's committed root and rebuilds the head owner and its importer from
// that state only (as TestQualF1EmergencyHeadRestartAndPendingCrossing does).
func sp254Reopen(t *testing.T, w *f1EmergencyNode) *f1EmergencyNode {
	t.Helper()
	args := w.o.args
	restarted := w.n.restart(w.n.root())
	args.Accounts = restarted.faults
	owner, err := NewEmergencyHeadOwner(args)
	require.NoError(t, err)
	importerArgs := restarted.imp.args
	importerArgs.Classes = map[string]FinalityRecordClass{EmergencyHeadKeyPrefix: owner}
	importerArgs.MaxRecordBytes = 1 << 20
	restarted.imp, err = NewFinalityImport(importerArgs)
	require.NoError(t, err)
	require.NoError(t, owner.BindFinalityImport(restarted.imp))
	return &f1EmergencyNode{n: restarted, o: owner, p: w.p, f: w.f, funding: w.funding}
}

// Case 3 (persisted head, D10 L11148): after every canonical transition the
// AccountsDB is reopened; CurrentHead, CurrentTokenEmergencyHead and the
// final record read back exactly. A narrowed head that keeps one bit still
// refuses the OPEN emergency predicate; only an inactive token-wide head
// satisfies it. The lift changes only the head; it performs no OPEN
// transition (that stays a separate lifecycle operation, setupTransitionHost).
func TestQualSP254PersistedHeadReopening(t *testing.T) {
	all := qualSP227Rosters(t)
	w := f1EmergencyNew(t, core.MetachainShardId, nil, all)
	token := []byte("RWA-abcdef")
	s := EmergencyHeadSubject{Token: token, Scope: EmergencyTokenScope, Subject: token}
	key, err := w.o.key(s)
	require.NoError(t, err)
	for _, step := range []struct {
		name     string
		op       string
		mask     uint64
		inactive bool
	}{{"initialize", EmergencyInitialize, 0, true}, {"add", EmergencyAdd, 1, false}, {"broaden", EmergencyAdd, 3, false},
		{"narrow to one bit", EmergencyRelease, 1, false}, {"lift", EmergencyRelease, 0, true}} {
		b := w.n.next(false)
		require.NoError(t, w.n.begin(b))
		require.NoError(t, w.stage(w.proposal(s, step.op, step.mask)), step.name)
		w.finalize(b)
		head, err := w.o.CurrentHead(s)
		require.NoError(t, err)
		tokenHead, err := w.o.CurrentTokenEmergencyHead(token)
		require.NoError(t, err)
		final := w.n.value("final", key)
		require.NotEmpty(t, final)
		lifecycle := w.p.context.Lifecycle

		reopened := sp254Reopen(t, w)
		require.NotSame(t, w.n.store, reopened.n.store)
		again, err := reopened.o.CurrentHead(s)
		require.NoError(t, err)
		require.Equal(t, *head, *again, step.name)
		tokenAgain, err := reopened.o.CurrentTokenEmergencyHead(token)
		require.NoError(t, err)
		require.Equal(t, *tokenHead, *tokenAgain, step.name)
		require.Equal(t, final, reopened.n.value("final", key), step.name)
		require.Empty(t, reopened.n.value("pending", key))
		require.Equal(t, step.mask == 0, tokenAgain.MaskEmpty)
		require.Equal(t, step.mask != 0, tokenAgain.Active)

		v, err := NewSetupTokenEmergencyVerifier(reopened.o)
		require.NoError(t, err)
		if step.inactive {
			require.NoError(t, v.VerifyTokenRestrictionInactive(token), step.name)
		} else {
			require.ErrorIs(t, v.VerifyTokenRestrictionInactive(token), ErrSetupTransition, step.name)
		}
		require.Equal(t, lifecycle, reopened.p.context.Lifecycle, "a head transition is not a lifecycle transition")
		// Continue on the reopened owner only: the next successor is ordered
		// from the persisted predecessor.
		w = reopened
	}
	head, err := w.o.CurrentHead(s)
	require.NoError(t, err)
	require.Equal(t, uint64(5), head.Version)
	// After the lift a fresh add on the reopened owner is again ordered
	// against the persisted canonical predecessor.
	b := w.n.next(false)
	require.NoError(t, w.n.begin(b))
	require.NoError(t, w.stage(w.proposal(s, EmergencyAdd, 1)))
	w.finalize(b)
	v, err := NewSetupTokenEmergencyVerifier(w.o)
	require.NoError(t, err)
	require.ErrorIs(t, v.VerifyTokenRestrictionInactive(token), ErrSetupTransition)
}

// sp254AcceptingReplica is a TEST-SCOPED replica authority: it accepts every
// presented evidence so that only the replica owner's own exact-next
// predecessor rule decides. It is not canonical evidence; the real canonical
// comparison (matchReplica over the metachain's actual final record) is
// exercised separately below and in TestQualF1EmergencyHeads.
type sp254AcceptingReplica struct{ calls int }

func (a *sp254AcceptingReplica) IsInterfaceNil() bool { return a == nil }
func (a *sp254AcceptingReplica) VerifyEmergencyReplica(EmergencyHead, string, uint64, []byte, []byte) error {
	a.calls++
	return nil
}

// Case 4 (replication): StageReplica with the correct predecessor version/ID
// is accepted; with an incorrect one it is refused with no state change,
// both before the head is held and as a replay of the held head. The
// canonical comparison of the metachain record refuses the same mismatches.
func TestQualSP254ReplicaExactPredecessor(t *testing.T) {
	all := qualSP227Rosters(t)
	meta := f1EmergencyNew(t, core.MetachainShardId, nil, all)
	token := []byte("RWA-abcdef")
	s := EmergencyHeadSubject{Token: token, Scope: EmergencyTokenScope, Subject: token}
	key, err := meta.o.key(s)
	require.NoError(t, err)
	var candidates []emergencyCandidate
	var finals [][]byte
	for _, step := range []struct {
		op   string
		mask uint64
	}{{EmergencyInitialize, 0}, {EmergencyAdd, 1}, {EmergencyAdd, 3}, {EmergencyRelease, 0}} {
		b := meta.n.next(false)
		require.NoError(t, meta.n.begin(b))
		require.NoError(t, meta.stage(meta.proposal(s, step.op, step.mask)))
		meta.finalize(b)
		c, _, err := meta.o.currentCandidate(s)
		require.NoError(t, err)
		raw, _, err := meta.o.heads.final(key)
		require.NoError(t, err)
		candidates, finals = append(candidates, *c), append(finals, raw)
	}
	local := f1EmergencyNew(t, 0, nil, all)
	authority := &sp254AcceptingReplica{}
	local.o.args.ReplicaAuthority = authority
	charge := func(uint64) error { return nil }
	evidence := []byte("test-scoped replica evidence")
	for i, c := range candidates {
		// The canonical comparison of the actual metachain final record.
		require.NoError(t, local.o.matchReplica(key, finals[i], c.head, c.operation, c.previousVersion, c.previousID))
		require.Error(t, local.o.matchReplica(key, finals[i], c.head, c.operation, c.previousVersion+1, c.previousID))
		require.Error(t, local.o.matchReplica(key, finals[i], c.head, c.operation, c.previousVersion, []byte("stale predecessor id")))

		stage := func(version uint64, id []byte) func() error {
			return func() error { return local.o.StageReplica(c.head, c.operation, version, id, evidence, charge) }
		}
		lb := local.n.next(false)
		require.NoError(t, local.n.begin(lb))
		sp254Refused(t, local, s, "replica previous version ahead", stage(c.previousVersion+1, c.previousID))
		if c.previousVersion > 0 {
			sp254Refused(t, local, s, "replica previous version behind", stage(c.previousVersion-1, c.previousID))
		}
		sp254Refused(t, local, s, "replica previous id", stage(c.previousVersion, []byte("stale predecessor id")))
		if i > 0 {
			sp254Refused(t, local, s, "replica older predecessor id", stage(c.previousVersion, candidates[i-1].previousID))
		}
		require.NoError(t, stage(c.previousVersion, c.previousID)())
		local.finalize(lb)
		head, err := local.o.CurrentHead(s)
		require.NoError(t, err)
		require.Equal(t, sp254Encoded(t, local, c.head), sp254Encoded(t, local, *head))

		// Replay of the held head: exact predecessor is a read-only success,
		// any other predecessor is refused.
		lb = local.n.next(false)
		require.NoError(t, local.n.begin(lb))
		sp254Refused(t, local, s, "replay with another previous version", stage(c.previousVersion+1, c.previousID))
		sp254Refused(t, local, s, "replay with another previous id", stage(c.previousVersion, []byte("stale predecessor id")))
		root, journal := local.n.root(), local.n.faults.JournalLen()
		require.NoError(t, stage(c.previousVersion, c.previousID)())
		require.Equal(t, root, local.n.root())
		require.Equal(t, journal, local.n.faults.JournalLen())
		local.finalize(lb)
	}
	require.NotZero(t, authority.calls)
	head, err := local.o.CurrentHead(s)
	require.NoError(t, err)
	require.False(t, head.Active)
	require.Equal(t, bytes.Clone(candidates[len(candidates)-1].head.RestrictionID), head.RestrictionID)
}
