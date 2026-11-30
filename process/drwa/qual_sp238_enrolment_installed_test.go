package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// The enrolment operation INSTALLED (SP2-38; owner decisions 96, 98 (a) and
// 114 item 3 - EXPERIMENTAL, initial synthetic qualification only), through
// the real processor: the scope owner's own transaction installs the
// programme's two authority sets from the appointment genesis committed for
// that owner and programme, and the constitution's scope-appointment row is
// called, its evidence the install-form possession proofs the writer
// verifies (entry 114 item 3 part 2). No enrolment exists for a programme the
// genesis did not commit.

const sp238EnrolDomain = "fixture-domain"

// sp238EnrolAppointment is the genesis appointment of the earlier rows'
// synthetic vectors (G6, its two set bodies) made for owner: the owner in
// the appointment and in each body's scope binding, the bodies' hashes
// derived again; change, when set, edits the two bodies' fields first.
type sp238EnrolAppointment struct {
	raw, programme, admission, independent, admissionHash, independentHash, commitment []byte
	owner                                                                              []byte
}

func sp238EnrolAppointmentFor(t *testing.T, owner []byte, change func(admission, independent [][]byte)) *sp238EnrolAppointment {
	t.Helper()
	g := qualA38Split(qualB9Bytes(t, "G6"))
	a, c := qualA38Split(g[3]), qualA38Split(g[4])
	for _, body := range [][][]byte{a, c} {
		binding := qualA38Split(body[6])
		binding[1] = bytes.Clone(owner)
		body[6] = qualRecordFrame(binding...)
	}
	if change != nil {
		change(a, c)
	}
	p := &sp238EnrolAppointment{programme: g[2], admission: qualRecordFrame(a...), independent: qualRecordFrame(c...), commitment: g[5], owner: bytes.Clone(owner)}
	hash := func(body []byte) []byte { return qualA38Hash(qualRecordFrame([]byte(authorityBodyHashTag), body)) }
	p.admissionHash, p.independentHash = hash(p.admission), hash(p.independent)
	g[1], g[3], g[4] = bytes.Clone(owner), p.admission, p.independent
	p.raw = qualRecordFrame(g...)
	return p
}

// possession is the install-form possession envelope of one of the two sets
// for the window [nb, na], signed by members 0, 2 and 4 of its synthetic roster.
func (p *sp238EnrolAppointment) possession(independent bool, nb, na uint64) []byte {
	body, purpose, hash, group := qualA38Split(p.admission), "INSTALL_INITIAL_ADMISSION", p.admissionHash, byte(0)
	if independent {
		body, purpose, hash, group = qualA38Split(p.independent), "INSTALL_INITIAL_REGISTER_TOKEN", p.independentHash, 1
	}
	role := qualA38Split(body[6])[0]
	message := qualRecordFrame([]byte(initialAuthorityInstallTag), []byte(sp238EnrolDomain), []byte(purpose), p.owner, p.programme,
		p.admissionHash, p.independentHash, p.commitment, role, body[1], body[2], hash, qualA38U64(nb), qualA38U64(na))
	_, keys := qualA38Keys(group)
	return qualA38Envelope(message, keys, 0, 2, 4)
}

// sp238Enrol is the world: a metachain whose genesis committed an appointment
// for the transaction's sender, the budget counting what genesis retained
// (the budget record, the withdrawals' count record and the appointment's
// record; owner decisions 117 and 128), the genesis plane record, and the
// sender's enrolment transaction.
type sp238Enrol struct {
	t           *testing.T
	w           *closingLeaseWorld
	appointment *sp238EnrolAppointment
	ingress     *RegistrationIngress
	scope       []byte
}

// sp238EnrolOptions change the world before the transaction is signed.
type sp238EnrolOptions struct {
	// bodies edits the appointment's two set bodies.
	bodies func(admission, independent [][]byte)
	// seed changes the planted state.
	seed func(e *sp238Enrol, accounts state.AccountsAdapter)
	// call changes the transaction's four arguments.
	call func(e *sp238Enrol, arguments [][]byte) [][]byte
}

func sp238EnrolNew(t *testing.T, o sp238EnrolOptions) *sp238Enrol {
	t.Helper()
	e := &sp238Enrol{t: t}
	e.w = newClosingLeaseWorldWith(t, "", func(sender []byte, accounts state.AccountsAdapter) ([]byte, *big.Int, uint64) {
		e.appointment = sp238EnrolAppointmentFor(t, sender, o.bodies)
		e.scope = qualRecordFrame([]byte(sp238EnrolDomain), sender, e.appointment.programme)
		initial := append([]byte(scopedAdmissionPrefix+"initial@"), qualRecordFrame(sender, e.appointment.programme)...)
		sp238Put(t, accounts, initial, e.appointment.raw)
		budget := make([]byte, 32)
		binary.BigEndian.PutUint64(budget, 3)
		binary.BigEndian.PutUint64(budget[8:], uint64(len(scopedAdmissionPrefix+"budget")+32+len(scopedAdmissionPrefix+"exempt")+16+
			len(initial)+len(e.appointment.raw)))
		sp238Put(t, accounts, []byte(scopedAdmissionPrefix+"budget"), budget)
		sp238Put(t, accounts, []byte(scopedAdmissionPrefix+"exempt"), make([]byte, 16))
		sp238Put(t, accounts, []byte(genesisPlaneKey), append(append([]byte("NORMAL"), make([]byte, 8)...), make([]byte, 32)...))
		if o.seed != nil {
			o.seed(e, accounts)
		}
		arguments := [][]byte{e.appointment.programme, e.appointment.raw, e.appointment.possession(false, 950, 1040), e.appointment.possession(true, 950, 1040)}
		if o.call != nil {
			arguments = o.call(e, arguments)
		}
		data := ProgrammeEnrolmentFunctionName
		for _, argument := range arguments {
			data += "@" + hexEncode(argument)
		}
		return []byte(data), big.NewInt(0), 60000000
	})
	return e
}

// arm installs the ingress and registers the enrolment operation on the
// world's candidate, as a node with the enrolment-gas input has it.
func (e *sp238Enrol) arm(gas uint64) {
	e.t.Helper()
	frame, err := NewRegistrationCertificateFrame(&marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
	require.NoError(e.t, err)
	e.ingress, err = NewRegistrationIngress(ArgsRegistrationIngress{Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
		RecordBytes: 4096, Domain: func() []byte { return []byte(sp238EnrolDomain) }, EnableEpoch: e.w.header.Epoch,
		Limits:     RegistrationResourceLimits{Records: 1000, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100},
		FieldBytes: 2048, RoleBytes: 64, FamilyBytes: 64, MaxMembers: 10, MaxValidity: 100,
		AdmissionRole: []byte("admission\x00opaque"), IndependentRole: []byte("independent\xc3\xa9"), Certificates: frame,
		Supports: func([]byte) bool { return true }, IntentGas: 5000000})
	require.NoError(e.t, err)
	e.w.candidate.ingress = e.ingress
	operation, err := e.ingress.EnrolmentOperation(gas)
	require.NoError(e.t, err)
	e.w.candidate.operations = &leaseOperations{run: map[string]LeaseOperation{ProgrammeEnrolmentFunctionName: operation}}
}

func (e *sp238Enrol) run() (vmcommon.ReturnCode, error) {
	e.t.Helper()
	return e.w.execute(e.w.target(e.t))
}

func (e *sp238Enrol) system(key []byte) []byte {
	e.t.Helper()
	account, err := e.w.store.LoadAccount(core.SystemAccountAddress)
	require.NoError(e.t, err)
	value, _, err := account.(state.UserAccountHandler).RetrieveValue(key)
	require.NoError(e.t, err)
	return value
}

// heads are the scope's two purpose heads (absent before the enrolment).
func (e *sp238Enrol) heads() [][]byte {
	e.t.Helper()
	var heads [][]byte
	for _, purpose := range []string{"REGISTER_TOKEN_ADMISSION", "REGISTER_TOKEN"} {
		heads = append(heads, e.system(append([]byte(scopedAdmissionPrefix+"current@"), qualScopedHash("SCOPE", e.scope, []byte(purpose))...)))
	}
	return heads
}

func TestQualSP238TheScopeOwnersEnrolmentFromItsTransaction(t *testing.T) {
	e := sp238EnrolNew(t, sp238EnrolOptions{})
	e.arm(3000000)
	for _, head := range e.heads() {
		require.Empty(t, head)
	}
	budget := e.system([]byte(scopedAdmissionPrefix + "budget"))
	code, err := e.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	for i, body := range [][]byte{e.appointment.admission, e.appointment.independent} {
		version := qualScopedHash("VERSION", e.scope, nil, body)
		require.Equal(t, qualRecordFrame(e.scope, version), e.heads()[i], "the purpose head names the installed version")
		require.Equal(t, qualRecordFrame(e.scope, nil, body), e.system(append([]byte(scopedAdmissionPrefix+"version@"), version...)))
	}
	after := e.system([]byte(scopedAdmissionPrefix + "budget"))
	require.Equal(t, binary.BigEndian.Uint64(budget)+4, binary.BigEndian.Uint64(after), "four records retained and counted")
	require.Empty(t, e.w.results())
}

// Each case: an ordinary denial through the processor (UserError, no
// processing error, never the fatal class), the scope still unappointed (or
// its heads as planted), the budget unchanged.
func TestQualSP238TheEnrolmentRefusalsThroughTheProcessor(t *testing.T) {
	otherHead := func(e *sp238Enrol, accounts state.AccountsAdapter) {
		sp238Put(t, accounts, append([]byte(scopedAdmissionPrefix+"current@"), qualScopedHash("SCOPE", e.scope, []byte("REGISTER_TOKEN_ADMISSION"))...),
			qualRecordFrame(e.scope, bytes.Repeat([]byte{6}, 32)))
	}
	cases := map[string]struct {
		o   sp238EnrolOptions
		arm func(e *sp238Enrol)
	}{
		// Owner decision 98 (a): no enrolment for a programme the genesis did
		// not commit.
		"a programme the genesis did not commit": {o: sp238EnrolOptions{seed: func(e *sp238Enrol, accounts state.AccountsAdapter) {
			sp238Put(t, accounts, append([]byte(scopedAdmissionPrefix+"initial@"), qualRecordFrame(e.appointment.owner, e.appointment.programme)...), nil)
		}}},
		"an appointment other than the committed one": {o: sp238EnrolOptions{call: func(e *sp238Enrol, a [][]byte) [][]byte {
			changed := bytes.Clone(a[1])
			changed[len(changed)-1] ^= 1
			a[1] = changed
			return a
		}}},
		// The row: an unappointed scope.
		"the scope already appointed": {o: sp238EnrolOptions{seed: otherHead}},
		// The row: plane NORMAL, read as the withdrawal and cancellation read it.
		"no genesis plane record": {o: sp238EnrolOptions{seed: func(_ *sp238Enrol, accounts state.AccountsAdapter) {
			sp238Put(t, accounts, []byte(genesisPlaneKey), nil)
		}}},
		"a plane that is not the genesis NORMAL form": {o: sp238EnrolOptions{seed: func(_ *sp238Enrol, accounts state.AccountsAdapter) {
			sp238Put(t, accounts, []byte(genesisPlaneKey), append(append([]byte("FROZEN"), make([]byte, 8)...), make([]byte, 32)...))
		}}},
		// The two sets sharing a key (the shared-member case).
		"a member shared by the two sets": {o: sp238EnrolOptions{bodies: func(a, c [][]byte) {
			members := qualA38Split(c[5])
			members[1] = qualA38Split(a[5])[0]
			c[5] = qualRecordFrame(members...)
		}}},
		// The adopted evidence: each set's install-form possession proof.
		"the two possession proofs swapped": {o: sp238EnrolOptions{call: func(_ *sp238Enrol, a [][]byte) [][]byte {
			a[2], a[3] = a[3], a[2]
			return a
		}}},
		"a possession proof whose window has ended": {o: sp238EnrolOptions{call: func(e *sp238Enrol, a [][]byte) [][]byte {
			a[2] = e.appointment.possession(false, 900, 999)
			return a
		}}},
		"a possession proof whose window has not begun": {o: sp238EnrolOptions{call: func(e *sp238Enrol, a [][]byte) [][]byte {
			a[3] = e.appointment.possession(true, 1001, 1090)
			return a
		}}},
		"a possession proof with a window longer than the node admits": {o: sp238EnrolOptions{call: func(e *sp238Enrol, a [][]byte) [][]byte {
			a[2] = e.appointment.possession(false, 950, 1051)
			return a
		}}},
		"an independent proof signed by the admission roster": {o: sp238EnrolOptions{call: func(e *sp238Enrol, a [][]byte) [][]byte {
			proof := qualA38Split(e.appointment.possession(true, 950, 1040))
			_, keys := qualA38Keys(0)
			a[3] = qualA38Envelope(proof[0], keys, 0, 2, 4)
			return a
		}}},
		"another programme": {o: sp238EnrolOptions{call: func(_ *sp238Enrol, a [][]byte) [][]byte {
			a[0] = []byte("other")
			return a
		}}},
		"three arguments":                 {o: sp238EnrolOptions{call: func(_ *sp238Enrol, a [][]byte) [][]byte { return a[:3] }}},
		"gas below the operation's price": {arm: func(e *sp238Enrol) { e.arm(1 << 40) }},
	}
	for label, c := range cases {
		e := sp238EnrolNew(t, c.o)
		if c.arm != nil {
			c.arm(e)
		} else {
			e.arm(3000000)
		}
		heads, budget := e.heads(), e.system([]byte(scopedAdmissionPrefix+"budget"))
		code, err := e.run()
		require.NoError(t, err, label)
		require.False(t, errors.Is(err, vm.ErrDRWAExecution), label)
		require.Equal(t, vmcommon.UserError, code, label)
		require.Equal(t, heads, e.heads(), "%s: no set installed", label)
		require.Equal(t, budget, e.system([]byte(scopedAdmissionPrefix+"budget")), "%s: nothing charged", label)
	}

	// The window's edges, admitted (the block's time is 1000, the node admits
	// a validity of 100).
	for label, window := range map[string][2]uint64{"begins now": {1000, 1010}, "ends now": {990, 1000}, "exactly the longest": {950, 1050}} {
		e := sp238EnrolNew(t, sp238EnrolOptions{call: func(e *sp238Enrol, a [][]byte) [][]byte {
			a[2] = e.appointment.possession(false, window[0], window[1])
			a[3] = e.appointment.possession(true, window[0], window[1])
			return a
		}})
		e.arm(3000000)
		code, err := e.run()
		require.NoError(t, err, label)
		require.Equal(t, vmcommon.Ok, code, label)
	}

	// A node without the operation (no enrolment-gas input): the call is not
	// executable there.
	e := sp238EnrolNew(t, sp238EnrolOptions{})
	e.arm(3000000)
	e.w.candidate.operations = &leaseOperations{run: map[string]LeaseOperation{}}
	code, err := e.run()
	require.NotEqual(t, vmcommon.Ok, code)
	require.False(t, errors.Is(err, vm.ErrDRWAExecution), "never the fatal class")
	for _, head := range e.heads() {
		require.Empty(t, head)
	}
}

// The standing no-fatal-class sweeps for the enrolment (owner decision 77):
// every limit set of the grid on the three axes, and every corrupted state
// of the budget record, is either accepted or an ordinary denial, never the
// fatal class; a refused enrolment retains nothing.
func TestQualSP238NoLimitOrBudgetStateMakesAnEnrolmentFatal(t *testing.T) {
	outcome := func(label string, change func(e *sp238Enrol)) vmcommon.ReturnCode {
		e := sp238EnrolNew(t, sp238EnrolOptions{})
		e.arm(3000000)
		change(e)
		budget := e.system([]byte(scopedAdmissionPrefix + "budget"))
		code, err := e.run()
		require.NoError(t, err, label)
		require.False(t, errors.Is(err, vm.ErrDRWAExecution), label)
		require.Contains(t, []vmcommon.ReturnCode{vmcommon.Ok, vmcommon.UserError}, code, label)
		if code == vmcommon.UserError {
			require.Equal(t, budget, e.system([]byte(scopedAdmissionPrefix+"budget")), "%s: nothing retained", label)
			for _, head := range e.heads() {
				require.Empty(t, head, label)
			}
		}
		return code
	}
	denied := 0
	for axis, limits := range map[string]func(v uint64) RegistrationResourceLimits{
		"retained records": func(v uint64) RegistrationResourceLimits {
			return RegistrationResourceLimits{Records: v, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100}
		},
		"new records per epoch": func(v uint64) RegistrationResourceLimits {
			return RegistrationResourceLimits{Records: 1000, RetainedBytes: 1 << 20, NewRecordsPerEpoch: v}
		},
		"retained bytes (x512)": func(v uint64) RegistrationResourceLimits {
			return RegistrationResourceLimits{Records: 1000, RetainedBytes: v * 512, NewRecordsPerEpoch: 100}
		},
	} {
		accepted := false
		for v := uint64(1); v <= 16; v++ {
			label := fmt.Sprintf("%s %d", axis, v)
			code := outcome(label, func(e *sp238Enrol) { e.ingress.args.Limits = limits(v) })
			if code == vmcommon.Ok {
				accepted = true
				continue
			}
			require.False(t, accepted, "%s: accepted at a smaller limit, denied at a larger one", label)
			denied++
		}
		require.True(t, accepted, "%s: the grid reaches limits that hold the enrolment", axis)
	}
	require.Positive(t, denied, "the grid crosses the enrolment's boundary")
	for state, corrupt := range sp238BudgetIntegrityStates() {
		code := outcome("the budget record: "+state, func(e *sp238Enrol) {
			key := []byte(scopedAdmissionPrefix + "budget")
			sp238Put(t, e.w.store, key, corrupt(e.system(key), uint64(e.w.header.GetEpoch())))
		})
		require.Equal(t, vmcommon.UserError, code, "the budget record: %s - an integrity failure is an ordinary denial", state)
	}
}
