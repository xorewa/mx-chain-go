package drwa

import (
	"bytes"
	"encoding/binary"
	"sort"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519/singlesig"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SP2-28 test world. Real: the account store, the governed-action records with
// their ordinary and protected parts, the subject table, the protected
// admission host and the scoped authority check with its signatures.
// Synthetic: the rosters (SP2-03), the claim premise (decision entry 3, A-1),
// the class owner behind the admission host, the native view, and every
// number (capacities, byte share, windows). No production caller exists.
const (
	sp228Recovery = "synthetic-programme-recovery"
	sp228Ordinary = "synthetic-ordinary-class"
	sp228Root     = "synthetic-root-class"
	sp228Token    = "TOKEN-abcdef"
	sp228Other    = "OTHER-abcdef"
)

// sp228ClassOwner is the class owner's host behind protected admission. It
// holds recovery to be protected and everything else to be ordinary, fixes
// the timelock window, and accepts the later steps.
type sp228ClassOwner struct {
	proposals, authorizations, starts, effects, cleanups int
	sayProtected                                         *bool
	proposalErr                                          error
	dependency                                           *protectedRecoveryDependencyFact
}

// ReadProtectedRecoveryDependency is a test-only class phase supplier.
// It is not a native SP2-55 dependency or authority producer.
func (h *sp228ClassOwner) ReadProtectedRecoveryDependency(req protectedRecoveryDependencyRequest) (protectedRecoveryDependencyFact, error) {
	if h.dependency == nil || !bytes.Equal(req.parent, h.dependency.parent) || !bytes.Equal(req.child, h.dependency.child) ||
		len(req.parentDigest) != 32 || len(req.childDigest) != 32 || len(req.token) == 0 || req.target != h.dependency.essentialRole {
		return protectedRecoveryDependencyFact{}, errGovernedActionRecord
	}
	return *h.dependency, nil
}

func (h *sp228ClassOwner) IsInterfaceNil() bool         { return h == nil }
func (h *sp228ClassOwner) Initialize(_, _ []byte) error { return nil }
func (h *sp228ClassOwner) Authorize(_, _, _, _ []byte) error {
	h.authorizations++
	return nil
}
func (h *sp228ClassOwner) Proposal(envelope []byte, retained uint64) (HeaderMilliseconds, HeaderMilliseconds, bool, error) {
	h.proposals++
	protected := bytes.Contains(envelope, []byte(sp228Recovery))
	if h.sayProtected != nil {
		protected = *h.sayProtected
	}
	return 5, 20, protected, h.proposalErr
}
func (h *sp228ClassOwner) Start(_, _, _, _ []byte) (bool, HeaderMilliseconds, error) {
	h.starts++
	return false, 0, nil
}
func (h *sp228ClassOwner) ApplyStart(id, _, _ []byte, _ bool, _ HeaderMilliseconds) (*vmcommon.VMOutput, error) {
	h.effects++
	return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, ReturnData: [][]byte{bytes.Clone(id)}}, nil
}
func (h *sp228ClassOwner) Cleanup(_, _ []byte, _, _ string, _ []byte) error {
	h.cleanups++
	return nil
}

type sp228World struct {
	t        *testing.T
	store    *qualNativeStore
	clock    *qualUnboundHeaderTime
	ctx      *HeaderTimeContext
	now      uint64
	boundary *RollbackContainment
	g        *governedActionRecords
	owner    *sp228ClassOwner
	auth     *qualSP227Constitution
	scope    []byte
	// programme is the native fact of which programme a token belongs to.
	// signAs, when set, is the scope certificates are signed under instead.
	programme map[string][]byte
	signAs    []byte
	scopeErr  error
	// The native facts the reader states, per action: which roles are lost,
	// whether the recovery is a designated high-impact one, the action status.
	lost   map[string][]string
	high   map[string]bool
	status map[string]string
	window map[string]*governedActionWindow
	nonces map[string]uint64
	// capacities and the byte share are test values, not profile values.
	total, ordinary, protected, share uint64
	readerErr                         error
	// certFrom and certUntil, when set, replace a certificate's window.
	certFrom, certUntil uint64
	otherPremise        bool
	foreignView         bool
}

func (w *sp228World) IsInterfaceNil() bool { return w == nil }

// ProgrammeScope is the synthetic native answer to which programme a token
// belongs to.
func (w *sp228World) ProgrammeScope(token []byte) ([]byte, error) {
	return bytes.Clone(w.programme[string(token)]), w.scopeErr
}

// ReadScopedAuthority is the synthetic native view of one request at the
// block in execution: the programme's current sets, the loss facts recorded
// for the request's action, and the synthetic claim premise for exactly them.
func (w *sp228World) ReadScopedAuthority(r scopedAuthorityRequest) (scopedAuthorityView, error) {
	if w.readerErr != nil {
		return scopedAuthorityView{}, w.readerErr
	}
	v := w.auth.s.v
	v.request = r.clone()
	v.time = w.ctx
	v.lrc = "OPEN"
	v.status = w.status[string(r.action)]
	v.window = w.window[string(r.action)]
	v.highImpact = w.high[string(r.action)]
	v.authorization, v.activeOwner, v.frozenPolicy, v.noTargetMutation = nil, nil, nil, nil
	v.lostRoles = append([]string(nil), w.lost[string(r.action)]...)
	if len(v.lostRoles) != 0 {
		v.claim = "UNAVAILABLE"
		v.syntheticClaim = &scopedSyntheticClaimEvidence{claim: "UNAVAILABLE", lostRoles: append([]string(nil), v.lostRoles...),
			domain: r.domain, scope: r.scope, subject: r.subject, action: r.action, owner: r.owner, digest: r.digest}
	}
	if w.otherPremise && v.syntheticClaim != nil {
		v.syntheticClaim.lostRoles = []string{"Another Authority"}
	}
	if w.foreignView {
		v.request.scope = []byte("another programme")
	}
	return v, nil
}

func sp228WorldNew(t *testing.T, total, ordinary, protected uint64) *sp228World {
	t.Helper()
	all := qualSP227Rosters(t)
	programme := qualSP227Programmes(all)[0]
	w := &sp228World{t: t, store: qualRegistrationStore(t, 0), clock: qualHeaderTimeOwner(t), owner: &sp228ClassOwner{},
		auth: qualSP227ConstitutionNew(t, all, programme), scope: []byte(programme),
		lost: map[string][]string{}, high: map[string]bool{}, status: map[string]string{}, window: map[string]*governedActionWindow{},
		nonces: map[string]uint64{}, total: total, ordinary: ordinary, protected: protected, share: 1 << 20}
	w.programme = map[string][]byte{sp228Token: w.scope, sp228Other: w.scope}
	w.at(100)
	w.open()
	for _, token := range []string{sp228Token, sp228Other} {
		for _, class := range []string{sp228Recovery, sp228Ordinary} {
			require.NoError(t, w.g.initialize(w.ctx, w.subject(token), []byte(class), []byte(token)))
		}
	}
	return w
}

func (w *sp228World) subjects() map[string]governedClassSubject {
	return map[string]governedClassSubject{
		sp228Recovery: {governedSubjectToken, true},
		sp228Ordinary: {governedSubjectToken, true},
		sp228Root:     {governedSubjectRoot, false},
	}
}

func (w *sp228World) limits() scopedAuthorityLimits {
	return scopedAuthorityLimits{members: 5, proofs: 4, bytes: 4096, lifetime: 20}
}

// open builds the records on the current store, as a restart does.
func (w *sp228World) open() {
	w.t.Helper()
	var err error
	w.boundary, err = NewRollbackContainment(w.store)
	require.NoError(w.t, err)
	w.g, err = newProtectedGovernedActionRecords(w.store, w.boundary, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096,
		[]byte("n"), w.total, w.ordinary, w.protected, w.owner, qualClockSource(w.clock, w.store), w.subjects(),
		protectedAdmissionPolicy{classes: [][]byte{[]byte(sp228Recovery)}, scopes: w, reader: w, limits: w.limits(), retainedBytes: w.share})
	require.NoError(w.t, err)
}

func (w *sp228World) at(time uint64) {
	w.t.Helper()
	w.now = time
	w.ctx = qualGovernedContext(w.t, w.clock, core.MetachainShardId, time)
}

// subject is the subject of a token-affecting class: the token (owner
// decision entry 50, B11).
func (w *sp228World) subject(token string) []byte {
	return qualRecordFrame([]byte{byte(governedSubjectToken)}, []byte(token))
}

func sp228U64(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }

// proposal is a proposal of the class at the current time with the next
// counter value of its subject and class, earliest in 5 and valid for 20.
func (w *sp228World) proposal(class, token string, payload []byte) governedActionProposal {
	subject := w.subject(token)
	return governedActionProposal{subject: subject, class: []byte(class), token: []byte(token), payload: payload,
		bindings: []byte("synthetic-frozen-current-dependencies"), nonce: w.nonces[string(subject)+class],
		earliest: HeaderMilliseconds(w.now + 5), until: HeaderMilliseconds(w.now + 20)}
}

func sp228RecoveryPayload(targets ...string) []byte {
	sorted := append([]string(nil), targets...)
	sort.Strings(sorted)
	roles := make([][]byte, len(sorted))
	for i, role := range sorted {
		roles[i] = []byte(role)
	}
	return qualRecordFrame(qualRecordFrame(roles...), []byte("synthetic successor body"))
}

// identity is written from A1504 and the records' envelope order, not taken
// from the product.
func (w *sp228World) identity(p governedActionProposal) (envelope, digest, id []byte) {
	envelope = qualRecordFrame([]byte("n"), p.subject, p.class, p.token, sp228U64(p.nonce), sp228U64(w.now),
		sp228U64(uint64(p.earliest)), sp228U64(uint64(p.until)), p.payload, p.bindings)
	hasher := blake2b.NewBlake2b()
	digest = hasher.Compute("DRWA/GAS/PAYLOAD/v1" + string(envelope))
	id = hasher.Compute("DRWA/GAS/v1" + "n" + string(p.subject) + string(p.class) + string(sp228U64(p.nonce)) + string(digest))
	return
}

func (w *sp228World) request(use scopedAuthorityUse, phase scopedAuthorityPhase, p governedActionProposal, id, digest []byte) scopedAuthorityRequest {
	scope := w.programme[string(p.token)]
	if w.signAs != nil {
		scope = w.signAs
	}
	return scopedAuthorityRequest{use: use, phase: phase, locus: core.MetachainShardId, targetShard: core.MetachainShardId,
		domain: []byte("n"), scope: scope, subject: p.subject, action: id, owner: id, digest: digest}
}

// certificate is one signed certificate in the wire form the host reads:
// the role's current set, valid from now for ten, signed by members 0, 1, 4.
func (w *sp228World) certificate(r scopedAuthorityRequest, role, kind string, signers ...uint64) []byte {
	w.t.Helper()
	if len(signers) == 0 {
		signers = []uint64{0, 1, 4}
	}
	set, exists := w.auth.s.v.current[role]
	require.True(w.t, exists, role)
	p := scopedAuthorityProof{requirement: scopedAuthorityRequirement{role, kind, scopedCurrent}, id: bytes.Clone(set.id), hash: bytes.Clone(set.hash),
		version: set.version, notBefore: HeaderMilliseconds(w.now), until: HeaderMilliseconds(w.now + 10)}
	if w.certUntil != 0 {
		p.notBefore, p.until = HeaderMilliseconds(w.certFrom), HeaderMilliseconds(w.certUntil)
	}
	digest, err := w.auth.s.ScopedAuthoritySigningDigest(r, p)
	require.NoError(w.t, err)
	indices, signatures := make([][]byte, len(signers)), make([][]byte, len(signers))
	for i, member := range signers {
		signatures[i], err = (&singlesig.Ed25519Signer{}).Sign(w.auth.keys[role][member], digest)
		require.NoError(w.t, err)
		indices[i] = sp228U64(member)
	}
	return qualRecordFrame(p.id, p.hash, sp228U64(p.version), sp228U64(uint64(p.notBefore)), sp228U64(uint64(p.until)),
		qualRecordFrame(indices...), qualRecordFrame(signatures...))
}

// sp228Row is the literal matrix of MATRIX_PROPOSAL.md rows R1-R4, written
// here from that document and not obtained from the product.
type sp228Row struct {
	proposer, admission string
	execution           []string
}

func sp228Matrix(targets []string, high bool) (sp228Row, bool) {
	key := append([]string(nil), targets...)
	sort.Strings(key)
	switch {
	case len(key) == 1 && key[0] == scopedPA:
		return sp228Row{scopedPR, scopedSA, []string{scopedPR, scopedSA, scopedATA}}, true
	case len(key) == 1 && key[0] == scopedPR:
		return sp228Row{scopedPA, scopedSA, []string{scopedPA, scopedSA, scopedATA}}, true
	case len(key) == 2 && key[0] == scopedPA && key[1] == scopedPR:
		return sp228Row{scopedSA, scopedATA, []string{scopedSA, scopedATA, scopedEA}}, true
	case len(key) != 1:
		return sp228Row{}, false
	}
	third := map[string][2]string{
		scopedSA: {scopedATA, scopedEA}, scopedATA: {scopedSA, scopedEA}, scopedEA: {scopedSA, scopedATA},
		scopedCDA: {scopedSA, scopedATA}, scopedFCA: {scopedSA, scopedATA}, scopedIRA: {scopedSA, scopedATA},
	}
	more, subject := third[key[0]]
	if !subject {
		return sp228Row{}, false
	}
	row := sp228Row{scopedPR, scopedPA, []string{scopedPR, scopedPA, more[0]}}
	if high {
		row.execution = append(row.execution, more[1])
	}
	return row, true
}

// admission is the evidence of a protected proposal: the proposer's proposal
// certificate and the admission role's certificate over the exact action.
func (w *sp228World) admission(p governedActionProposal, proposer, admitter string) []byte {
	_, digest, id := w.identity(p)
	return qualRecordFrame(
		w.certificate(w.request(scopedProgrammeRecovery, scopedPropose, p, id, digest), proposer, "proposal"),
		w.certificate(w.request(scopedProtectedAdmission, scopedDirect, p, id, digest), admitter, "admission"))
}

// claim records the native loss facts for the action a proposal will be.
func (w *sp228World) claim(p governedActionProposal, high bool, lost ...string) []byte {
	_, _, id := w.identity(p)
	sorted := append([]string(nil), lost...)
	sort.Strings(sorted)
	w.lost[string(id)], w.high[string(id)] = sorted, high
	return id
}

// recover proposes the recovery of the targets on the world's programme and
// token with the matrix's own signers. It returns the action identifier.
func (w *sp228World) recover(token string, high bool, targets ...string) ([]byte, error) {
	w.t.Helper()
	p := w.proposal(sp228Recovery, token, sp228RecoveryPayload(targets...))
	row, supported := sp228Matrix(targets, high)
	require.True(w.t, supported, "the matrix has no row for %v", targets)
	w.claim(p, high, targets...)
	return w.submit(p, w.admission(p, row.proposer, row.admission))
}

func (w *sp228World) submit(p governedActionProposal, admission []byte) ([]byte, error) {
	w.t.Helper()
	_, _, expected := w.identity(p)
	id, err := w.g.proposeAdmitted(w.ctx, p, admission)
	if err != nil {
		return nil, err
	}
	require.Equal(w.t, expected, id)
	w.nonces[string(p.subject)+string(p.class)]++
	w.status[string(id)] = "PROPOSED"
	w.window[string(id)] = &governedActionWindow{HeaderMilliseconds(w.now), p.earliest, p.until}
	return id, nil
}

func (w *sp228World) ordinaryProposal(token string) ([]byte, error) {
	w.t.Helper()
	return w.submit(w.proposal(sp228Ordinary, token, []byte("synthetic-complete-class-body")), nil)
}

// execution is the certificate bundle of the execution floor of a recovery.
func (w *sp228World) execution(id []byte, roles ...string) []byte {
	w.t.Helper()
	r, _, _, err := w.g.load(id)
	require.NoError(w.t, err)
	request := w.request(scopedProgrammeRecovery, scopedAuthorize, r.proposal, id, r.digest)
	certificates := make([][]byte, len(roles))
	for i, role := range roles {
		certificates[i] = w.certificate(request, role, "recovery")
	}
	return qualRecordFrame(certificates...)
}

type sp228Occupancy struct {
	ordinary, protected []string
}

// occupancy reads the one aggregate of a token: identifiers by category.
func (w *sp228World) occupancy(token string) sp228Occupancy {
	w.t.Helper()
	key := append([]byte(governedActionPrefix+"active@"), qualRecordFrame([]byte("n"), []byte(token))...)
	raw := qualRegistryValue(w.t, w.store, string(key))
	members, err := w.g.members(raw)
	require.NoError(w.t, err)
	fields := qualA38Split(raw)
	require.Equal(w.t, uint64(len(members)), binary.BigEndian.Uint64(fields[0]), "the count field is the member count")
	var o sp228Occupancy
	for _, m := range members {
		if m.protected {
			o.protected = append(o.protected, string(m.id))
		} else {
			o.ordinary = append(o.ordinary, string(m.id))
		}
	}
	require.Equal(w.t, uint64(len(o.ordinary)), binary.BigEndian.Uint64(fields[1]), "the ordinary field is the ordinary count")
	require.LessOrEqual(w.t, uint64(len(o.ordinary)), w.ordinary)
	require.LessOrEqual(w.t, uint64(len(o.protected)), w.protected)
	require.LessOrEqual(w.t, uint64(len(members)), w.total)
	return o
}

// expect compares the aggregate with a model kept by the test.
func (w *sp228World) expect(token string, ordinary, protected [][]byte) {
	w.t.Helper()
	text := func(ids [][]byte) []string {
		var out []string
		for _, id := range ids {
			out = append(out, string(id))
		}
		sort.Strings(out)
		return out
	}
	got := w.occupancy(token)
	require.Equal(w.t, text(ordinary), got.ordinary, "ordinary members")
	require.Equal(w.t, text(protected), got.protected, "protected members")
}

// refused runs an operation that must fail and leave the store as it was.
func (w *sp228World) refused(label string, expected error, operation func() error) {
	w.t.Helper()
	root, err := w.store.RootHash()
	require.NoError(w.t, err)
	journal := w.store.JournalLen()
	require.ErrorIs(w.t, operation(), expected, label)
	after, err := w.store.RootHash()
	require.NoError(w.t, err)
	require.Equal(w.t, root, after, label)
	require.Equal(w.t, journal, w.store.JournalLen(), label)
}

func (w *sp228World) expire(id []byte) error {
	err := w.g.cleanup(w.ctx, id, "EXPIRED", []byte("synthetic-no-irreversible-proof"))
	if err == nil {
		w.status[string(id)] = "EXPIRED"
	}
	return err
}
