package drwa

import (
	"bytes"
	stded "crypto/ed25519"
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
)

// sp238Programme is one programme's seeded records in a two-programme world.
type sp238Programme struct {
	ctx                         registrationApprovalContext
	admission, possession, free []byte
	decision, decisionID        []byte
	keys                        map[string][]byte
	signers                     map[string][]stded.PrivateKey
}

// sp238SecondProgramme makes the world's context a second programme of the
// same scope owner and issuer and seeds its own records beside the first's:
// its scope's two current heads with their version records, its admission
// decision and its OPEN intent, with the three certificates signed over that
// intent. It returns the first programme as it was seeded and the second.
func sp238SecondProgramme(t *testing.T, r *sp238Registration, accounts state.AccountsAdapter) (first, second *sp238Programme) {
	t.Helper()
	return sp238SecondProgrammeWith(t, r, accounts, true)
}

// sp238SecondProgrammeWith: ownSets false leaves the second programme's heads
// and intent carrying the FIRST programme's authority set bodies (a set body
// names its role's owner and programme), which no programme may use.
func sp238SecondProgrammeWith(t *testing.T, r *sp238Registration, accounts state.AccountsAdapter, ownSets bool) (first, second *sp238Programme) {
	t.Helper()
	key := func(kind string, id []byte) []byte { return append([]byte(scopedAdmissionPrefix+kind+"@"), id...) }
	capture := func() *sp238Programme {
		ctx := r.ctx
		scope := ctx.admission.scope
		p := &sp238Programme{ctx: *ctx, admission: r.certificates.admission, possession: r.certificates.possession, free: r.certificates.independent,
			decision: qualA38Split(ctx.intentBody)[10], decisionID: qualScopedHash("DECISION", scope, ctx.issuer, []byte("decision-1")), keys: map[string][]byte{},
			signers: map[string][]stded.PrivateKey{}}
		for roster, private := range r.keys {
			p.signers[roster] = private
		}
		for name, k := range map[string][]byte{
			"intent":           append([]byte(registrationIntentPrefix), ctx.intentID...),
			"admission head":   key("current", qualScopedHash("SCOPE", scope, []byte("REGISTER_TOKEN_ADMISSION"))),
			"independent head": key("current", qualScopedHash("SCOPE", scope, []byte("REGISTER_TOKEN"))),
			"decision":         key("decision", p.decisionID),
			"withdrawn":        key("withdrawn", p.decisionID),
		} {
			p.keys[name] = k
		}
		return p
	}
	first = capture()

	ctx := r.ctx
	ctx.programme = []byte("the-second-programme")
	if ownSets {
		// Another scope owner as well.
		ctx.scopeOwner = bytes.Repeat([]byte{9}, 32)
	}
	scope := qualRecordFrame(ctx.network, ctx.scopeOwner, ctx.programme)
	require.NotEqual(t, first.ctx.admission.scope, scope)
	ctx.admission.scope, ctx.pa.scope, ctx.independent.scope = scope, scope, scope
	if ownSets {
		// The second programme's own three sets: other members with other
		// keys, each body naming this programme and its scope owner in its
		// role binding, with its own hash.
		keys := map[string][]stded.PrivateKey{}
		for index, row := range []struct {
			roster string
			set    *registrationApprovalAuthority
		}{{"REGISTER_TOKEN_ADMISSION", &ctx.admission}, {"PROGRAM_ADMINISTRATION", &ctx.pa}, {"REGISTER_TOKEN", &ctx.independent}} {
			set := row.set
			members, private := qualA38Keys(byte(8 + index))
			require.NotEqual(t, set.members, members)
			keys[row.roster] = private
			set.members = members
			body := qualA38Split(set.body)
			body[5] = qualRecordFrame(members...)
			binding := qualA38Split(body[6])
			require.Equal(t, first.ctx.programme, binding[2])
			binding[1], binding[2] = ctx.scopeOwner, ctx.programme
			body[6] = qualRecordFrame(binding...)
			set.body = qualRecordFrame(body...)
			set.bodyHash = qualA38Hash(qualRecordFrame([]byte("DRWA/AUTHORITY_SET_VERSION_HASH/candidate1"), set.body))
		}
		r.keys = keys
	}
	admissionVersion := qualScopedHash("VERSION", scope, nil, ctx.admission.body)
	independentVersion := qualScopedHash("VERSION", scope, nil, ctx.independent.body)
	decision := qualRecordFrame(scope, ctx.issuer, []byte("decision-1"), []byte("off-chain-evidence-commitment"), admissionVersion, qualA38U64(5000))
	intent := qualA38Split(ctx.intentBody)
	intent[2], intent[10] = ctx.programme, decision
	intent[11] = qualRecordFrame(ctx.admission.body, ctx.pa.body)
	intent[12] = qualRecordFrame(ctx.admission.bodyHash, ctx.pa.bodyHash)
	ctx.intentBody = qualRecordFrame(intent...)
	ctx.intentHash = qualA38Hash(qualRecordFrame([]byte("DRWA/BOOTSTRAP_INTENT_PAYLOAD/v1"), ctx.intentBody))
	ctx.intentID = qualA38Hash(qualRecordFrame([]byte("DRWA/BOOTSTRAP_INTENT/v1"), ctx.network, ctx.issuer, ctx.programme, intent[3], ctx.intentHash))
	require.NotEqual(t, first.ctx.intentID, ctx.intentID)
	sp238Put(t, accounts, key("current", qualScopedHash("SCOPE", scope, []byte("REGISTER_TOKEN_ADMISSION"))), qualRecordFrame(scope, admissionVersion))
	sp238Put(t, accounts, key("version", admissionVersion), qualRecordFrame(scope, nil, ctx.admission.body))
	sp238Put(t, accounts, key("current", qualScopedHash("SCOPE", scope, []byte("REGISTER_TOKEN"))), qualRecordFrame(scope, independentVersion))
	sp238Put(t, accounts, key("version", independentVersion), qualRecordFrame(scope, nil, ctx.independent.body))
	sp238Put(t, accounts, key("decision", qualScopedHash("DECISION", scope, ctx.issuer, []byte("decision-1"))), decision)
	// Fixture completion (owner decisions 105, 115): the issuer's standing record, which the product's admission writes with its first decision in the scope.
	sp238Put(t, accounts, key("standing", qualScopedHash("STANDING", scope, ctx.issuer)), make([]byte, 8))
	// Fixture completion (owner decisions 115, 128 item 1): the planted budget
	// also counts what the admission of the second programme's decision-1
	// retained, as scopedAdmissionRecords.admit charges it (the decision
	// record, the standing record, its withdrawal record's reserved room: 3
	// records), in an epoch before the block. Before: not counted.
	sp238CountAdmission(t, accounts, key("decision", qualScopedHash("DECISION", scope, ctx.issuer, []byte("decision-1"))),
		key("standing", qualScopedHash("STANDING", scope, ctx.issuer)), key("withdrawn", qualScopedHash("DECISION", scope, ctx.issuer, []byte("decision-1"))), decision)
	sp238Put(t, accounts, append([]byte(registrationIntentPrefix), ctx.intentID...), qualRecordFrame(ctx.intentBody, []byte("OPEN"), nil))
	r.certificates.admission = r.sign(qualR3Message(ctx, "REGISTER_TOKEN_ADMISSION", 950, 1040), "REGISTER_TOKEN_ADMISSION")
	r.certificates.possession = r.sign(qualR3Message(ctx, "PROGRAM_ADMINISTRATION", 950, 1040), "PROGRAM_ADMINISTRATION")
	r.certificates.independent = r.sign(qualA38Message(t, ctx, 950, 1040), "REGISTER_TOKEN")
	second = capture()
	return first, second
}

// use makes a seeded programme the one the world's transaction is for:
// its intent and, when certified is not nil, that programme's certificates.
func (p *sp238Programme) use(r *sp238Registration, certified *sp238Programme) {
	*r.ctx = p.ctx
	r.keys = p.signers
	if certified != nil {
		r.certificates.admission, r.certificates.possession, r.certificates.independent = certified.admission, certified.possession, certified.free
	}
}

// records are the programme's seeded records as the store holds them now.
func (p *sp238Programme) records(r *sp238Registration) map[string][]byte {
	out := map[string][]byte{}
	for name, k := range p.keys {
		out[name] = r.system(k)
	}
	return out
}

// K.13 P20: two programmes of different scope owners, with different members
// and keys in each of their three sets, and the same issuer (the world has one
// sender), each with its own scope, heads, admission decision and OPEN intent
// in the same state. Each
// registers its token with its own certificates and the other's records are
// byte for byte what they were; one programme's certificates do not register
// the other's intent; an intent of one programme that names the other's
// admission decision is not registered; and a withdrawal of one programme's
// decision does not stop the other.
func TestQualSP238TwoProgrammesSideBySide(t *testing.T) {
	type world struct {
		r             *sp238Registration
		first, second *sp238Programme
	}
	ownSets := true
	build := func(arrange func(w *world, accounts state.AccountsAdapter)) *world {
		w := &world{}
		w.r = sp238RegistrationNew(t, 1000, func(r *sp238Registration, accounts state.AccountsAdapter) {
			w.r = r
			w.first, w.second = sp238SecondProgrammeWith(t, r, accounts, ownSets)
			arrange(w, accounts)
		})
		w.r.install()
		return w
	}
	status := func(w *world, p *sp238Programme) string {
		record := w.r.system(p.keys["intent"])
		require.NotEmpty(t, record)
		return string(qualA38Split(record)[1])
	}
	registered := func(label string, w *world, own, other *sp238Programme) {
		before := other.records(w.r)
		code, err := w.r.run()
		require.NoError(t, err, label)
		require.Equal(t, vmcommon.Ok, code, label)
		require.EqualValues(t, 1, w.r.count(), label)
		require.Equal(t, "CONSUMED", status(w, own), label)
		require.Equal(t, "OPEN", status(w, other), label)
		require.Equal(t, before, other.records(w.r), "%s: the other programme's records", label)
	}
	denied := func(label string, w *world) {
		one, two := w.first.records(w.r), w.second.records(w.r)
		code, err := w.r.run()
		require.NoError(t, err, label)
		require.Equal(t, vmcommon.UserError, code, label)
		require.Zero(t, w.r.count(), label)
		require.Empty(t, w.r.w.candidate.view.added, label)
		require.Equal(t, one, w.first.records(w.r), label)
		require.Equal(t, two, w.second.records(w.r), label)
	}

	// Each programme registers with the other present.
	w := build(func(w *world, _ state.AccountsAdapter) { w.second.use(w.r, w.second) })
	registered("the second programme registers", w, w.second, w.first)
	w = build(func(w *world, _ state.AccountsAdapter) { w.first.use(w.r, w.first) })
	registered("the first programme registers", w, w.first, w.second)

	// A second programme whose heads and intent carry the first programme's
	// set bodies: a set body names its programme, and it serves no other.
	ownSets = false
	w = build(func(w *world, _ state.AccountsAdapter) { w.second.use(w.r, w.second) })
	denied("the second programme under the first programme's set bodies", w)
	ownSets = true

	// One programme's certificates over the other's intent.
	w = build(func(w *world, _ state.AccountsAdapter) { w.first.use(w.r, w.second) })
	denied("the first programme's intent with the second's certificates", w)
	w = build(func(w *world, _ state.AccountsAdapter) { w.second.use(w.r, w.first) })
	denied("the second programme's intent with the first's certificates", w)

	// An intent of the first programme that names the second's admission
	// decision (planted), certified by the first programme's sets over it.
	w = build(func(w *world, accounts state.AccountsAdapter) {
		w.first.use(w.r, nil)
		sp238Reintent(t, w.r, accounts, func(intent [][]byte) { intent[10] = w.second.decision })
		w.r.certificates.admission = w.r.sign(qualR3Message(w.r.ctx, "REGISTER_TOKEN_ADMISSION", 950, 1040), "REGISTER_TOKEN_ADMISSION")
		w.r.certificates.possession = w.r.sign(qualR3Message(w.r.ctx, "PROGRAM_ADMINISTRATION", 950, 1040), "PROGRAM_ADMINISTRATION")
		w.r.certificates.independent = w.r.sign(qualA38Message(t, w.r.ctx, 950, 1040), "REGISTER_TOKEN")
	})
	code, err := w.r.run()
	t.Logf("SP2-38_P20 an intent of the first programme naming the second's decision: code=%s err=%v", code, err)
	require.NoError(t, err)
	require.Equal(t, vmcommon.UserError, code)
	require.Zero(t, w.r.count())

	// The first programme's decision is withdrawn: the second registers, the
	// first does not.
	withdraw := func(w *world, accounts state.AccountsAdapter) {
		sp238Put(t, accounts, w.first.keys["withdrawn"], w.first.decision)
	}
	w = build(func(w *world, accounts state.AccountsAdapter) { withdraw(w, accounts); w.second.use(w.r, w.second) })
	registered("the second programme after the first's withdrawal", w, w.second, w.first)
	w = build(func(w *world, accounts state.AccountsAdapter) { withdraw(w, accounts); w.first.use(w.r, w.first) })
	denied("the first programme after its own withdrawal", w)
}

// sp238CountAdmission adds to the planted budget record what the product's
// admission of an issuer's first decision in a scope retains
// (scopedAdmissionRecords.admit): the decision record and the standing record
// it writes and its withdrawal record's reserved room - three records and
// their bytes - admitted in an epoch before the world's block (the rate fields
// unchanged).
func sp238CountAdmission(t *testing.T, accounts state.AccountsAdapter, decisionKey, standingKey, tombstoneKey, decision []byte) {
	t.Helper()
	account, err := accounts.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	budget, _, err := account.(state.UserAccountHandler).RetrieveValue([]byte(scopedAdmissionPrefix + "budget"))
	require.NoError(t, err)
	require.Len(t, budget, 32)
	budget = bytes.Clone(budget)
	binary.BigEndian.PutUint64(budget, binary.BigEndian.Uint64(budget)+3)
	binary.BigEndian.PutUint64(budget[8:], binary.BigEndian.Uint64(budget[8:])+
		uint64(len(decisionKey)+len(decision)+len(standingKey)+8+len(tombstoneKey)+len(decision)))
	sp238Put(t, accounts, []byte(scopedAdmissionPrefix+"budget"), budget)
}
