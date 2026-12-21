package drwa

import (
	"bytes"
	"errors"
	"math"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The history and assessed authority owners are qualification-only fixtures.
// Native record storage, signatures, retained-budget accounting and journal
// rollback are real. No fixture grants production authority or finality.
type qualSP231History struct {
	context       *HeaderTimeContext
	scope, issuer []byte
	head          scopedReadmissionHead
	legacy        bool
	err           error
}

func (h *qualSP231History) IsInterfaceNil() bool { return h == nil }
func (h *qualSP231History) VerifyReadmissionHistory(c *HeaderTimeContext, scope, issuer []byte, p scopedReadmissionHead, legacy bool) error {
	if h.err != nil {
		return h.err
	}
	if c != h.context || !bytes.Equal(scope, h.scope) || !bytes.Equal(issuer, h.issuer) ||
		p.generation != h.head.generation || p.ordinal != h.head.ordinal || p.withdrawn != h.head.withdrawn ||
		!bytes.Equal(p.id, h.head.id) || legacy != h.legacy {
		return errScopedAdmission
	}
	return nil
}

type qualSP231Authorities struct {
	admission, co scopedAuthoritySet
	reference     []byte
	err, coErr    error
}

func (a *qualSP231Authorities) IsInterfaceNil() bool { return a == nil }
func (a *qualSP231Authorities) ReadAdmissionAuthority(_ *HeaderTimeContext, _, _ []byte) (scopedAuthoritySet, []byte, error) {
	return a.admission, a.reference, a.err
}
func (a *qualSP231Authorities) ReadCompetentReadmissionCoapproval(_ *HeaderTimeContext, _, _ []byte) (scopedAuthoritySet, error) {
	return a.co, a.coErr
}

type qualSP231Readmission struct {
	t           *testing.T
	f           *qualScopedFixture
	d           scopedReadmissionDecision
	h           *qualSP231History
	a           *qualSP231Authorities
	left, right w03SignatureFixture
	limits      certificateLimits
}

func qualSP231ReadmissionNew(t *testing.T) *qualSP231Readmission {
	f := qualScopedNew(t)
	f.enroll(t)
	f.admit(t)
	// The actual purpose pointer is materialized from the fixture's enrolled
	// scope head; this is not a production governance/appointment producer.
	key, err := f.records.authorityPurposeKey(f.scope, registrationAdmissionPurpose)
	require.NoError(t, err)
	qualRecordPut(t, f.store, key, qualRecordFrame(f.scope, f.d.authority))
	require.NoError(t, f.records.withdraw(f.context, f.d, f.withdrawProof()))
	a, b := w03SignatureProof(t, 5, 3, []uint64{0, 1, 2}), w03SignatureProof(t, 5, 3, []uint64{0, 1, 2})
	set := func(name string, keys w03SignatureFixture) scopedAuthoritySet {
		return scopedAuthoritySet{id: []byte(name), hash: blake2b.NewBlake2b().Compute(string(qualRecordFrame(keys.members...))), version: 1, threshold: keys.threshold, members: keys.members}
	}
	d := scopedReadmissionDecision{owner: f.d.owner, program: f.d.program, issuer: f.d.issuer, authority: f.d.authority,
		commitment: []byte("fresh adjudication"), predecessor: f.id(), generation: 1, ordinal: 1, validUntil: 200}
	return &qualSP231Readmission{t: t, f: f, d: d, h: &qualSP231History{context: f.context, scope: f.scope, issuer: f.d.issuer, head: scopedReadmissionHead{id: f.id(), withdrawn: true}, legacy: true},
		a: &qualSP231Authorities{admission: set("admission", a), co: set("independent assessed fixture", b), reference: f.d.authority}, left: a, right: b,
		limits: certificateLimits{members: 5, bytes: 4096, lifetime: 100}}
}
func (w *qualSP231Readmission) body(d scopedReadmissionDecision) []byte {
	return qualRecordFrame([]byte("SCOPED_ADMISSION_V1"), w.f.scope, d.issuer, qualSP227Number(d.generation), qualSP227Number(d.ordinal),
		d.predecessor, d.commitment, d.authority, qualSP227Number(uint64(d.validUntil)))
}
func (w *qualSP231Readmission) id(d scopedReadmissionDecision) []byte {
	return qualScopedHash("VERSIONED_DECISION_V1", w.f.scope, d.issuer, qualSP227Number(d.generation), qualSP227Number(d.ordinal))
}
func (w *qualSP231Readmission) sign(d scopedReadmissionDecision, purpose, kind string, set scopedAuthoritySet, keys w03SignatureFixture) scopedReadmissionProof {
	payload := qualScopedHash(purpose, w.body(d))
	if purpose == "WITHDRAW" {
		payload = qualScopedHash(purpose, w.body(d), w.a.reference)
	}
	raw := qualRecordFrame([]byte("DRWA/CERTIFICATE_BODY/experimental1"), []byte(qualFixtureDomain), []byte("DRWA/SCOPED_READMISSION/experimental1"),
		qualSP227Number(1), []byte(purpose), w.f.scope, qualRecordFrame(d.issuer), []byte(kind), payload, set.id, qualSP227Number(set.version), set.hash,
		qualSP227Number(set.predecessorVersion), set.predecessor, qualSP227Number(90), qualSP227Number(150), nil)
	keys.digest = blake2b.NewBlake2b().Compute(string(raw))
	keys.sign(w.t)
	return scopedReadmissionProof{raw: raw, indices: keys.indices, signatures: keys.signatures}
}
func (w *qualSP231Readmission) evidence(d scopedReadmissionDecision, purpose string) scopedReadmissionEvidence {
	return scopedReadmissionEvidence{admission: w.sign(d, purpose, "admission", w.a.admission, w.left), coapproval: w.sign(d, purpose, "coapproval", w.a.co, w.right)}
}
func (w *qualSP231Readmission) execute(d scopedReadmissionDecision, actor []byte, e scopedReadmissionEvidence, apply bool) error {
	write, err := w.f.records.prepareReadmission(w.f.context, actor, d, w.h, w.a, e, w.limits, apply)
	if err != nil {
		return err
	}
	return executeWithHeaderTime(w.f.boundary, w.f.records.timeSource, w.f.context, write)
}
func (w *qualSP231Readmission) withdraw(d scopedReadmissionDecision, proof scopedReadmissionProof, apply bool) error {
	write, err := w.f.records.prepareReadmissionWithdrawal(w.f.context, d, w.a, proof, w.limits, apply)
	if err != nil {
		return err
	}
	return executeWithHeaderTime(w.f.boundary, w.f.records.timeSource, w.f.context, write)
}
func (w *qualSP231Readmission) deny(fn func() error, want error) {
	w.t.Helper()
	root, err := w.f.store.RootHash()
	require.NoError(w.t, err)
	journal := w.f.store.JournalLen()
	err = fn()
	if want == nil {
		require.Error(w.t, err)
	} else {
		require.ErrorIs(w.t, err, want)
	}
	after, err := w.f.store.RootHash()
	require.NoError(w.t, err)
	require.Equal(w.t, root, after)
	require.Equal(w.t, journal, w.f.store.JournalLen())
}
func TestQualSP231ReadmissionVersionedHistory(t *testing.T) {
	w := qualSP231ReadmissionNew(t)
	d := w.d
	e := w.evidence(d, "READMISSION")
	w.deny(func() error { return w.execute(d, d.owner, e, true) }, errScopedAdmission)
	w.deny(func() error { return w.execute(d, d.issuer, scopedReadmissionEvidence{admission: e.admission}, true) }, errCertificate)
	lag := errors.New("canonical predecessor not yet available")
	w.h.err = lag
	w.deny(func() error { return w.execute(d, d.issuer, e, true) }, lag)
	w.h.err = nil
	// No universal delay: same evaluated block time in this component fixture.
	root, err := w.f.store.RootHash()
	require.NoError(t, err)
	require.NoError(t, w.execute(d, d.issuer, e, false))
	after, err := w.f.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.NoError(t, w.execute(d, d.issuer, e, true))
	require.NoError(t, w.f.records.checkReadmissionAt(w.f.context, d))
	// Round 57: every read of this node's state keeps its class.
	qualR57EveryPositionNodeLocal(t, w.f.store, func() error { return w.f.records.checkReadmissionAt(w.f.context, d) }, "scoped readmission check")
	require.Equal(t, sp238Withdrawn, sp238Standing(t, w.f, w.f.d.issuer))
	require.Equal(t, w.f.body(), sp238Tombstone(t, w.f, w.f.d))
	require.ErrorIs(t, w.f.checkDecision(w.f.context, w.f.d), errScopedAdmission)
	w.deny(func() error { return w.execute(d, d.issuer, e, true) }, errScopedAdmission)
	w.h.legacy = false
	w.h.head = scopedReadmissionHead{d.generation, d.ordinal, w.id(d), false}
	next := d
	next.ordinal++
	next.predecessor = w.id(d)
	next.commitment = []byte("successor adjudication")
	bad := next
	bad.ordinal++
	w.deny(func() error { return w.execute(bad, bad.issuer, w.evidence(bad, "ADMISSION_SUCCESSOR"), true) }, errScopedAdmission)
	require.NoError(t, w.execute(next, next.issuer, w.evidence(next, "ADMISSION_SUCCESSOR"), true))
	require.ErrorIs(t, w.f.records.checkReadmissionAt(w.f.context, d), errScopedAdmission)
	require.NoError(t, w.f.records.checkReadmissionAt(w.f.context, next))
	p := w.sign(next, "WITHDRAW", "withdrawal", w.a.admission, w.left)
	require.NoError(t, w.withdraw(next, p, false))
	require.NoError(t, w.withdraw(next, p, true))
	require.NoError(t, w.withdraw(next, p, true))
	require.ErrorIs(t, w.f.records.checkReadmissionAt(w.f.context, next), errScopedAdmission)
	w.h.head = scopedReadmissionHead{next.generation, next.ordinal, w.id(next), true}
	fresh := next
	fresh.generation++
	fresh.ordinal = 1
	fresh.predecessor = w.id(next)
	fresh.commitment = []byte("next generation")
	stale := fresh
	stale.generation--
	w.deny(func() error { return w.execute(stale, stale.issuer, w.evidence(stale, "READMISSION"), true) }, errScopedAdmission)
	require.NoError(t, w.execute(fresh, fresh.issuer, w.evidence(fresh, "READMISSION"), true))
	require.NoError(t, w.f.records.checkReadmissionAt(w.f.context, fresh))
	require.ErrorIs(t, w.f.records.checkReadmissionAt(w.f.context, next), errScopedAdmission)
	// Commit and reconstruct the record reader; no consent cache is consulted.
	roots, _, err := w.f.boundary.Commit()
	require.NoError(t, err)
	require.NotEmpty(t, roots)
	reopened := *w.f.records
	old := w.f.context
	w.f.context = qualGovernedContext(t, w.f.clock, core.MetachainShardId, 101)
	require.ErrorIs(t, reopened.checkReadmissionAt(old, fresh), ErrInactiveHeaderTime)
	require.NoError(t, reopened.checkReadmissionAt(w.f.context, fresh))
	require.ErrorIs(t, reopened.checkReadmissionAt(w.f.context, next), errScopedAdmission)
}
func TestQualSP231ReadmissionOrderingBounds(t *testing.T) {
	for _, row := range []struct {
		h    scopedReadmissionHead
		d    scopedReadmissionDecision
		want string
	}{
		{scopedReadmissionHead{generation: math.MaxUint64, withdrawn: true}, scopedReadmissionDecision{generation: 0, ordinal: 1}, ""},
		{scopedReadmissionHead{generation: 1, ordinal: math.MaxUint64}, scopedReadmissionDecision{generation: 1, ordinal: 0}, ""},
		{scopedReadmissionHead{generation: 1, withdrawn: true}, scopedReadmissionDecision{generation: 2, ordinal: 2}, ""},
		{scopedReadmissionHead{generation: 1, ordinal: 1}, scopedReadmissionDecision{generation: 2, ordinal: 2}, ""},
		{scopedReadmissionHead{generation: 1, ordinal: 1}, scopedReadmissionDecision{generation: 1, ordinal: 2}, "ADMISSION_SUCCESSOR"},
		{scopedReadmissionHead{generation: 1, withdrawn: true}, scopedReadmissionDecision{generation: 2, ordinal: 1}, "READMISSION"},
	} {
		got, err := readmissionNext(row.h, row.d)
		if row.want == "" {
			require.ErrorIs(t, err, errScopedAdmission)
		} else {
			require.NoError(t, err)
		}
		require.Equal(t, row.want, got)
	}
}

// Faults affect only the named native read, never the underlying trie.
// This tests unavailable or inconsistent state, not a substitute permission.
type qualSP231ReadFaultStore struct {
	state.AccountsAdapter
	loads, loadAt int
	key           []byte
	reads, readAt int
	err           error
}

func (s *qualSP231ReadFaultStore) GetExistingAccount(addr []byte) (vmcommon.AccountHandler, error) {
	s.loads++
	if s.loads == s.loadAt {
		return nil, s.err
	}
	a, err := s.AccountsAdapter.GetExistingAccount(addr)
	if err != nil {
		return nil, err
	}
	return &qualSP231ReadFaultAccount{a.(state.UserAccountHandler), s}, nil
}

type qualSP231ReadFaultAccount struct {
	state.UserAccountHandler
	s *qualSP231ReadFaultStore
}

func (a *qualSP231ReadFaultAccount) RetrieveValue(key []byte) ([]byte, uint32, error) {
	if bytes.Equal(key, a.s.key) {
		a.s.reads++
		if a.s.reads == a.s.readAt {
			return nil, 0, a.s.err
		}
	}
	return a.UserAccountHandler.RetrieveValue(key)
}

func TestQualSP231ReadmissionCodecAndHistoryFaults(t *testing.T) {
	w := qualSP231ReadmissionNew(t)
	s := w.f.records
	d := w.d
	for _, bad := range []scopedReadmissionDecision{{}, {owner: d.owner, program: d.program, issuer: d.issuer}} {
		_, _, _, err := s.readmissionIdentity(bad)
		require.ErrorIs(t, err, errScopedAdmission)
	}
	for _, raw := range [][]byte{nil, make([]byte, 17+s.codec.hasher.Size()), append(make([]byte, 16+s.codec.hasher.Size()), 2)} {
		_, err := s.decodeReadmissionHead(raw)
		require.ErrorIs(t, err, errScopedAdmission)
	}
	_, err := s.readmissionHeadKey(bytes.Repeat([]byte{1}, s.codec.maxBytes+1), d.issuer)
	require.Error(t, err)
	// Select a real bound where the scope can be framed but the distinct
	// decision identity preimage cannot. No codec is replaced.
	original := s.codec.maxBytes
	for i := 1; i < original; i++ {
		s.codec.maxBytes = i
		scope, err := s.scope(d.owner, d.program)
		if err == nil {
			_, err = s.digest("VERSIONED_DECISION_V1", scope, d.issuer, qualSP227Number(d.generation), qualSP227Number(d.ordinal))
			if err != nil {
				_, _, _, err = s.readmissionIdentity(d)
				require.Error(t, err)
				break
			}
		}
	}
	s.codec.maxBytes = original
	account, err := s.codec.state.systemAccount()
	require.NoError(t, err)
	_, _, err = s.readmissionPredecessor(account, bytes.Repeat([]byte{1}, original+1), d.issuer, d.predecessor)
	require.Error(t, err)
	stand, err := s.standingKey(w.f.scope, d.issuer)
	require.NoError(t, err)
	headKey, err := s.readmissionHeadKey(w.f.scope, d.issuer)
	require.NoError(t, err)
	for _, key := range [][]byte{stand, headKey, s.key("decision", d.predecessor), s.key("withdrawn", d.predecessor)} {
		fault := &qualSP231ReadFaultStore{AccountsAdapter: w.f.store, key: key, readAt: 1, err: errors.New("native record unavailable")}
		a, err := fault.GetExistingAccount(core.SystemAccountAddress)
		require.NoError(t, err)
		_, _, err = s.readmissionPredecessor(a.(state.UserAccountHandler), w.f.scope, d.issuer, d.predecessor)
		require.Error(t, err)
	}
	// An invalid history pointer and malformed record cannot establish an
	// admitted generation, even when the old standing is ended.
	for _, raw := range [][]byte{[]byte("invalid"), s.encodeReadmissionHead(scopedReadmissionHead{1, 1, w.id(d), false})} {
		qualRecordPut(t, w.f.store, headKey, raw)
		a, err := s.codec.state.systemAccount()
		require.NoError(t, err)
		_, _, err = s.readmissionPredecessor(a, w.f.scope, d.issuer, w.id(d))
		require.ErrorIs(t, err, errScopedAdmission)
	}
	qualRecordPut(t, w.f.store, headKey, nil)
	require.NoError(t, w.execute(d, d.issuer, w.evidence(d, "READMISSION"), true))
	for _, key := range [][]byte{s.key("decisionV1", w.id(d)), s.key("withdrawnV1", w.id(d))} {
		fault := &qualSP231ReadFaultStore{AccountsAdapter: w.f.store, key: key, readAt: 1, err: errors.New("native record unavailable")}
		a, err := fault.GetExistingAccount(core.SystemAccountAddress)
		require.NoError(t, err)
		_, _, err = s.readmissionPredecessor(a.(state.UserAccountHandler), w.f.scope, d.issuer, w.id(d))
		require.Error(t, err)
	}
	qualRecordPut(t, w.f.store, s.key("withdrawnV1", w.id(d)), []byte("invalid withdrawal record"))
	require.ErrorIs(t, s.checkReadmissionAt(w.f.context, d), errScopedAdmission)
}
func TestQualSP231ReadmissionAuthorityAndResourceRefusals(t *testing.T) {
	w := qualSP231ReadmissionNew(t)
	d, s := w.d, w.f.records
	e := w.evidence(d, "READMISSION")
	run := func() { w.deny(func() error { return w.execute(d, d.issuer, e, true) }, nil) }
	orig := *w.a
	for _, mutate := range []func(*qualSP231Authorities){
		func(a *qualSP231Authorities) { a.reference = nil },
		func(a *qualSP231Authorities) { a.err = errors.New("authority unavailable") },
		func(a *qualSP231Authorities) { a.admission.members = [][]byte{d.issuer} },
		func(a *qualSP231Authorities) { a.coErr = errors.New("competence not established") },
		func(a *qualSP231Authorities) { a.co.members = [][]byte{d.issuer} },
		func(a *qualSP231Authorities) { a.co = a.admission },
	} {
		*w.a = orig
		mutate(w.a)
		run()
	}
	*w.a = orig
	bad := d
	bad.validUntil = 99
	w.deny(func() error { return w.execute(bad, bad.issuer, e, true) }, errScopedAdmission)
	bad = d
	bad.commitment = nil
	w.deny(func() error { return w.execute(bad, bad.issuer, e, true) }, errScopedAdmission)
	bad = d
	bad.authority = bytes.Repeat([]byte{7}, s.codec.hasher.Size())
	w.deny(func() error { return w.execute(bad, bad.issuer, e, true) }, errScopedAdmission)
	bad = d
	bad.predecessor = bytes.Repeat([]byte{8}, s.codec.hasher.Size())
	w.deny(func() error { return w.execute(bad, bad.issuer, e, true) }, errScopedAdmission)
	// Independent proof must bind the fresh purpose, not an unrelated one.
	e.admission = w.sign(d, "ADMISSION_SUCCESSOR", "admission", w.a.admission, w.left)
	run()
	e = w.evidence(d, "READMISSION")
	_, err := s.prepareReadmission(w.f.context, d.issuer, d, nil, w.a, e, w.limits, true)
	require.ErrorIs(t, err, errScopedAdmission)
	// Retained decision collision is denied, even with both valid signatures.
	key := s.key("decisionV1", w.id(d))
	qualRecordPut(t, w.f.store, key, w.body(d))
	run()
	qualRecordPut(t, w.f.store, key, nil)
	base := s.codec.state.accounts
	defer func() { s.codec.state.accounts = base }()
	fault := errors.New("native account read refused")
	for _, at := range []int{1} {
		s.codec.state.accounts = &qualSP231ReadFaultStore{AccountsAdapter: base, loadAt: at, err: fault}
		w.deny(func() error { return w.execute(d, d.issuer, e, true) }, fault)
	}
	// Locate the last native account reload in the exact read-only path and
	// refuse it independently; all earlier checks and proofs succeed.
	counting := &qualSP231ReadFaultStore{AccountsAdapter: base, err: fault}
	s.codec.state.accounts = counting
	require.NoError(t, w.execute(d, d.issuer, e, false))
	s.codec.state.accounts = &qualSP231ReadFaultStore{AccountsAdapter: base, loadAt: counting.loads, err: fault}
	w.deny(func() error { return w.execute(d, d.issuer, e, true) }, fault)
	s.codec.state.accounts = &qualSP231ReadFaultStore{AccountsAdapter: base, key: key, readAt: 3, err: fault}
	w.deny(func() error { return w.execute(d, d.issuer, e, true) }, fault)
	s.codec.state.accounts = base
	// Positive budget checks and save rollback use the original owner.
	oldLimits := s.limits
	s.limits.records = 1
	run()
	s.limits = oldLimits
	w.f.store.saveErr = fault
	w.deny(func() error { return w.execute(d, d.issuer, e, true) }, fault)
	w.f.store.saveErr = nil
	require.NoError(t, w.execute(d, d.issuer, e, true))
}
func TestQualSP231ReadmissionConsumerAndWithdrawalRefusals(t *testing.T) {
	w := qualSP231ReadmissionNew(t)
	d, s := w.d, w.f.records
	p := w.sign(d, "WITHDRAW", "withdrawal", w.a.admission, w.left)
	w.deny(func() error { return w.withdraw(d, p, true) }, errScopedAdmission)
	require.NoError(t, w.execute(d, d.issuer, w.evidence(d, "READMISSION"), true))
	bad := d
	bad.validUntil = 99
	require.ErrorIs(t, s.checkReadmissionAt(w.f.context, bad), errScopedAdmission)
	bad = d
	bad.commitment = nil
	require.ErrorIs(t, s.checkReadmissionAt(w.f.context, bad), errScopedAdmission)
	w.deny(func() error { return w.withdraw(bad, p, true) }, errScopedAdmission)
	bad = d
	bad.commitment = []byte("other decision")
	require.ErrorIs(t, s.checkReadmissionAt(w.f.context, bad), errScopedAdmission)
	w.deny(func() error { return w.withdraw(bad, p, true) }, errScopedAdmission)
	bad = d
	bad.authority = bytes.Repeat([]byte{1}, s.codec.hasher.Size())
	require.ErrorIs(t, s.checkReadmissionAt(w.f.context, bad), errScopedAdmission)
	_, err := s.prepareReadmissionWithdrawal(w.f.context, d, nil, p, w.limits, true)
	require.ErrorIs(t, err, errScopedAdmission)
	_, err = s.prepareReadmissionWithdrawal(nil, d, w.a, p, w.limits, true)
	require.ErrorIs(t, err, errScopedAdmission)
	w.a.reference = nil
	w.deny(func() error { return w.withdraw(d, p, true) }, errScopedAdmission)
	w.a.reference = d.authority
	w.deny(func() error { return w.withdraw(d, scopedReadmissionProof{}, true) }, errCertificate)
	base := s.codec.state.accounts
	defer func() { s.codec.state.accounts = base }()
	fault := errors.New("native account unavailable")
	s.codec.state.accounts = &qualSP231ReadFaultStore{AccountsAdapter: base, loadAt: 1, err: fault}
	require.ErrorIs(t, s.checkReadmissionAt(w.f.context, d), fault)
	s.codec.state.accounts = &qualSP231ReadFaultStore{AccountsAdapter: base, loadAt: 1, err: fault}
	w.deny(func() error { return w.withdraw(d, p, true) }, fault)
	counting := &qualSP231ReadFaultStore{AccountsAdapter: base, err: fault}
	s.codec.state.accounts = counting
	require.NoError(t, w.withdraw(d, p, false))
	s.codec.state.accounts = &qualSP231ReadFaultStore{AccountsAdapter: base, loadAt: counting.loads, err: fault}
	w.deny(func() error { return w.withdraw(d, p, true) }, fault)
	s.codec.state.accounts = base
	purposeKey, err := s.authorityPurposeKey(w.f.scope, registrationAdmissionPurpose)
	require.NoError(t, err)
	qualRecordPut(t, w.f.store, purposeKey, nil)
	require.ErrorIs(t, s.checkReadmissionAt(w.f.context, d), errScopedAdmission)
	w.deny(func() error { return w.withdraw(d, p, true) }, nil)
}

// The OC3 generation is the withdrawal scope, not just its latest ordinal.
// The later real authority/history producers remain outside this fixture.
func TestQualSP231ReadmissionWithdrawalCoversOrderedGeneration(t *testing.T) {
	w := qualSP231ReadmissionNew(t)
	first := w.d
	require.NoError(t, w.execute(first, first.issuer, w.evidence(first, "READMISSION"), true))
	w.h.legacy = false
	w.h.head = scopedReadmissionHead{first.generation, first.ordinal, w.id(first), false}
	next := first
	next.ordinal++
	next.predecessor = w.id(first)
	next.commitment = []byte("ordered successor")
	require.NoError(t, w.execute(next, next.issuer, w.evidence(next, "ADMISSION_SUCCESSOR"), true))
	proof := w.sign(first, "WITHDRAW", "withdrawal", w.a.admission, w.left)
	// A temporarily unavailable native reader must not alter the generation.
	s := w.f.records
	base := s.codec.state.accounts
	headKey, err := s.readmissionHeadKey(w.f.scope, first.issuer)
	require.NoError(t, err)
	unavailable := errors.New("retained generation temporarily unavailable")
	for _, fault := range []*qualSP231ReadFaultStore{
		{AccountsAdapter: base, key: headKey, readAt: 1, err: unavailable},
		{AccountsAdapter: base, key: s.key("decisionV1", w.id(next)), readAt: 2, err: unavailable},
	} {
		s.codec.state.accounts = fault
		w.deny(func() error { return w.withdraw(first, proof, true) }, unavailable)
		s.codec.state.accounts = base
	}
	root, err := w.f.store.RootHash()
	require.NoError(t, err)
	require.NoError(t, w.withdraw(first, proof, false))
	after, err := w.f.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.NoError(t, w.withdraw(first, proof, true))
	require.NoError(t, w.withdraw(first, proof, true))
	require.ErrorIs(t, w.f.records.checkReadmissionAt(w.f.context, first), errScopedAdmission)
	require.ErrorIs(t, w.f.records.checkReadmissionAt(w.f.context, next), errScopedAdmission)
	w.h.head = scopedReadmissionHead{next.generation, next.ordinal, w.id(next), true}
	fresh := next
	fresh.generation++
	fresh.ordinal = 1
	fresh.predecessor = w.id(next)
	fresh.commitment = []byte("new adjudication")
	require.NoError(t, w.execute(fresh, fresh.issuer, w.evidence(fresh, "READMISSION"), true))
	require.NoError(t, w.f.records.checkReadmissionAt(w.f.context, fresh))
}
