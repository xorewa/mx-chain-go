package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The constitution's scope-appointment row with its ADOPTED evidence (owner
// decision 114 item 3, EXPERIMENTAL, initial synthetic qualification only):
// the row's check, called directly with the enrolment operation's own request
// and reader on the earlier rows' fixture, changed one thing at a time.
func TestQualSP238TheScopeAppointmentRowTakesTheWritersPossessionProofsAsItsEvidence(t *testing.T) {
	e := sp238EnrolmentNew(t)
	frame, err := NewRegistrationCertificateFrame(&marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
	require.NoError(t, err)
	ingress, err := NewRegistrationIngress(ArgsRegistrationIngress{Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
		RecordBytes: 4096, Domain: func() []byte { return e.domain }, Limits: e.limits,
		FieldBytes: 2048, RoleBytes: 64, FamilyBytes: 64, MaxMembers: 10, MaxValidity: 100,
		AdmissionRole: []byte("admission\x00opaque"), IndependentRole: []byte("independent\xc3\xa9"), Certificates: frame,
		Supports: func([]byte) bool { return true }})
	require.NoError(t, err)
	row := func(change func(view *scopedAuthorityView, proofs *[]scopedAuthorityProof)) error {
		request, reader, limits, buildErr := ingress.enrolmentRow(e.f.context, e.f.records, e.bodies, e.approval, e.f.d.owner, e.args[0], e.g, e.args[1], e.args[2])
		require.NoError(t, buildErr)
		var proofs []scopedAuthorityProof
		var source scopedAuthorityReader = reader
		if change != nil {
			view, readErr := reader.ReadScopedAuthority(request)
			require.NoError(t, readErr)
			change(&view, &proofs)
			source = &protectedViewReader{view}
		}
		return verifyScopedAuthorityAt(e.f.context, e.f.records.codec, source, request, proofs, limits)
	}

	// The operation's reader: accepted, each proposed role's proof verified
	// once by the adopted (the writer's) verification.
	require.NoError(t, row(nil))
	verified := map[string]int{}
	require.NoError(t, row(func(view *scopedAuthorityView, _ *[]scopedAuthorityProof) {
		// The native reader now binds its own exact class purpose and
		// identity from the original committed scope before planning.
		require.NotNil(t, view.bootstrapIndependent)
		role, err := scopedBootstrapIndependentRole(view.request, *view)
		require.NoError(t, err)
		require.Equal(t, scopedPR, role)
		require.Equal(t, view.proposed[role].id, view.bootstrapIndependent.id)
		require.Equal(t, view.proposed[role].hash, view.bootstrapIndependent.hash)
		// The same ordinary native enrollment's approved binding is not
		// a holder decision class. No new authority or payload is supplied.
		otherClass := view.request
		otherClass.use = scopedDecisionWriter
		_, err = newScopedBootstrapIndependentBinding(otherClass, view.bootstrapIndependent.role, view.proposed[role])
		require.ErrorIs(t, err, errInvalidAuthoritySignatures)
		adopted := view.adoptedPossession
		view.adoptedPossession = func(role string, set scopedAuthoritySet) error {
			verified[role]++
			return adopted(role, set)
		}
	}))
	require.Equal(t, map[string]int{scopedIPAA: 1, scopedPR: 1}, verified, "part 1: the independent set as the Program Recovery Authority")

	sentinel := errors.New("a possession proof that does not verify")
	for label, c := range map[string]struct {
		change func(view *scopedAuthorityView, proofs *[]scopedAuthorityProof)
		want   error
	}{
		// Without the adopted evidence the row asks for its own two
		// certificates (SP2-27's form), and none is given.
		"no adopted evidence": {change: func(view *scopedAuthorityView, _ *[]scopedAuthorityProof) { view.adoptedPossession = nil },
			want: errInvalidAuthoritySignatures},
		"a proof of the table's own grammar beside it": {change: func(_ *scopedAuthorityView, proofs *[]scopedAuthorityProof) {
			*proofs = []scopedAuthorityProof{{requirement: scopedAuthorityRequirement{scopedIPAA, "possession", scopedProposed}}}
		}, want: errInvalidAuthoritySignatures},
		"the adopted verification refuses": {change: func(view *scopedAuthorityView, _ *[]scopedAuthorityProof) {
			view.adoptedPossession = func(string, scopedAuthoritySet) error { return sentinel }
		}, want: sentinel},
		"the Program Recovery Authority not proposed": {change: func(view *scopedAuthorityView, _ *[]scopedAuthorityProof) {
			delete(view.proposed, scopedPR)
		}, want: errInvalidAuthoritySignatures},
		"the two sets sharing a member": {change: func(view *scopedAuthorityView, _ *[]scopedAuthorityProof) {
			pr := view.proposed[scopedPR]
			members := append([][]byte{}, pr.members...)
			members[1] = bytes.Clone(view.proposed[scopedIPAA].members[0])
			pr.members = members
			view.proposed[scopedPR] = pr
		}, want: errInvalidAuthoritySignatures},
		"a scope already appointed": {change: func(view *scopedAuthorityView, _ *[]scopedAuthorityProof) {
			appointment := *view.scopeAppointment
			appointment.unappointed = false
			view.scopeAppointment = &appointment
		}, want: errInvalidAuthoritySignatures},
		"an actor other than the scope's owner": {change: func(view *scopedAuthorityView, _ *[]scopedAuthorityProof) {
			view.nativeActor = bytes.Repeat([]byte{9}, 32)
		}, want: errInvalidAuthoritySignatures},
		"no native authentication": {change: func(view *scopedAuthorityView, _ *[]scopedAuthorityProof) { view.nativeAuthentication = nil },
			want: errInvalidAuthoritySignatures},
		"not pre-token": {change: func(view *scopedAuthorityView, _ *[]scopedAuthorityProof) { view.preToken = false },
			want: errInvalidAuthoritySignatures},
		"a plane other than NORMAL": {change: func(view *scopedAuthorityView, _ *[]scopedAuthorityProof) { view.plane = "FROZEN" },
			want: errInvalidAuthoritySignatures},
	} {
		require.ErrorIs(t, row(c.change), c.want, label)
	}

	// The adopted evidence is that row's only. A view of the cancellation's
	// row that satisfies that row's every condition but its certificate,
	// carrying an adopted verification that admits: without the rule it would
	// stand in for the row's certificate; with it, it is refused. Control:
	// the same view without it asks for the row's certificate (none given).
	base, _, limits0, baseErr := ingress.enrolmentRow(e.f.context, e.f.records, e.bodies, e.approval, e.f.d.owner, e.args[0], e.g, e.args[1], e.args[2])
	require.NoError(t, baseErr)
	cancellation := scopedAuthorityRequest{use: scopedUnusedIntentCancellation, phase: scopedDirect, locus: base.locus,
		targetShard: base.targetShard, domain: base.domain, scope: base.scope, subject: base.subject,
		action: base.action, owner: base.owner, digest: base.digest}
	set := func() scopedAuthorityView {
		_, reader, _, buildErr := ingress.enrolmentRow(e.f.context, e.f.records, e.bodies, e.approval, e.f.d.owner, e.args[0], e.g, e.args[1], e.args[2])
		require.NoError(t, buildErr)
		v, readErr := reader.ReadScopedAuthority(base)
		require.NoError(t, readErr)
		v.request, v.intent = cancellation, "OPEN"
		v.current = map[string]scopedAuthoritySet{scopedIPAA: v.proposed[scopedIPAA]}
		v.bound = map[string]scopedAuthoritySet{scopedIPAA: v.proposed[scopedIPAA]}
		v.scopeAppointment, v.proposed = nil, nil
		return v
	}
	carrying := set()
	carrying.adoptedPossession = func(string, scopedAuthoritySet) error { return nil }
	require.ErrorIs(t, verifyScopedAuthorityAt(e.f.context, e.f.records.codec, &protectedViewReader{carrying}, cancellation, nil, limits0),
		errInvalidAuthoritySignatures, "another row's view carrying the adopted verification")
	require.ErrorIs(t, verifyScopedAuthorityAt(e.f.context, e.f.records.codec, &protectedViewReader{set()}, cancellation, nil, limits0),
		errInvalidAuthoritySignatures, "control: that row asks for its own certificate")

	// The same view under further rows' uses: refused.
	request, reader, limits, err := ingress.enrolmentRow(e.f.context, e.f.records, e.bodies, e.approval, e.f.d.owner, e.args[0], e.g, e.args[1], e.args[2])
	require.NoError(t, err)
	view, err := reader.ReadScopedAuthority(request)
	require.NoError(t, err)
	for _, use := range []scopedAuthorityUse{scopedIntent, scopedUnusedIntentCancellation, scopedAdmissionWithdrawal, scopedRoleRotation} {
		other := request
		other.use = use
		view.request = other
		require.ErrorIs(t, verifyScopedAuthorityAt(e.f.context, e.f.records.codec, &protectedViewReader{view}, other, nil, limits),
			errInvalidAuthoritySignatures, "use %d", use)
	}
}

// The enrolment's reader, called directly: it answers only the request of the
// enrolment it was built for, and its adopted verification only the two
// proposed roles, each for the set it presents.
func TestQualSP238TheEnrolmentReaderAnswersOnlyItsOwnRequest(t *testing.T) {
	e := sp238EnrolmentNew(t)
	frame, err := NewRegistrationCertificateFrame(&marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
	require.NoError(t, err)
	ingress, err := NewRegistrationIngress(ArgsRegistrationIngress{Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
		RecordBytes: 4096, Domain: func() []byte { return e.domain }, Limits: e.limits,
		FieldBytes: 2048, RoleBytes: 64, FamilyBytes: 64, MaxMembers: 10, MaxValidity: 100,
		AdmissionRole: []byte("admission\x00opaque"), IndependentRole: []byte("independent\xc3\xa9"), Certificates: frame,
		Supports: func([]byte) bool { return true }})
	require.NoError(t, err)
	request, reader, _, err := ingress.enrolmentRow(e.f.context, e.f.records, e.bodies, e.approval, e.f.d.owner, e.args[0], e.g, e.args[1], e.args[2])
	require.NoError(t, err)
	root, err := e.f.store.RootHash()
	require.NoError(t, err)
	journal := e.f.store.JournalLen()
	view, err := reader.ReadScopedAuthority(request)
	require.NoError(t, err, "control")
	after, err := e.f.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, e.f.store.JournalLen(), "the committed appointment observation is read-only")
	require.False(t, reader.IsInterfaceNil())
	require.True(t, (*enrolmentAuthorityView)(nil).IsInterfaceNil())

	for label, change := range map[string]func(r *scopedAuthorityRequest, v *enrolmentAuthorityView){
		"another use":    func(r *scopedAuthorityRequest, _ *enrolmentAuthorityView) { r.use = scopedIntent },
		"another phase":  func(r *scopedAuthorityRequest, _ *enrolmentAuthorityView) { r.phase = scopedPropose },
		"another domain": func(r *scopedAuthorityRequest, _ *enrolmentAuthorityView) { r.domain = []byte("another-domain") },
		"another scope": func(r *scopedAuthorityRequest, _ *enrolmentAuthorityView) {
			r.scope = qualRecordFrame(r.domain, r.owner, []byte("other"))
		},
		"no caller":         func(_ *scopedAuthorityRequest, v *enrolmentAuthorityView) { v.caller = nil },
		"no appointment":    func(_ *scopedAuthorityRequest, v *enrolmentAuthorityView) { v.appointment = nil },
		"no header context": func(_ *scopedAuthorityRequest, v *enrolmentAuthorityView) { v.context = nil },
	} {
		r, v := request, *reader
		change(&r, &v)
		_, readErr := v.ReadScopedAuthority(r)
		require.Error(t, readErr, label)
	}
	_, err = (*enrolmentAuthorityView)(nil).ReadScopedAuthority(request)
	require.ErrorIs(t, err, errInvalidAuthoritySignatures)

	// The adopted verification: each role for its own set only.
	admission, independent := view.proposed[scopedIPAA], view.proposed[scopedPR]
	require.NoError(t, view.adoptedPossession(scopedIPAA, admission))
	require.NoError(t, view.adoptedPossession(scopedPR, independent))
	require.ErrorIs(t, view.adoptedPossession(scopedPA, admission), errInvalidAuthoritySignatures, "a role neither of the two")
	require.ErrorIs(t, view.adoptedPossession(scopedIPAA, independent), errInvalidAuthoritySignatures, "the other role's set")
	require.ErrorIs(t, view.adoptedPossession(scopedPR, admission), errInvalidAuthoritySignatures, "the other role's set")
	changed := admission
	changed.version++
	require.ErrorIs(t, view.adoptedPossession(scopedIPAA, changed), errInvalidAuthoritySignatures, "another version of the set")

	// The row's builder: an appointment of another programme than the call's.
	_, _, _, err = ingress.enrolmentRow(e.f.context, e.f.records, e.bodies, e.approval, e.f.d.owner, []byte("other"), e.g, e.args[1], e.args[2])
	require.ErrorIs(t, err, errScopedAdmission)
	_, _, _, err = ingress.enrolmentRow(e.f.context, e.f.records, e.bodies, e.approval, e.f.d.owner, e.args[0], []byte("no appointment"), e.args[1], e.args[2])
	require.Error(t, err)
}

// sp238FaultyAccounts fails the system account's load (load) or, for a key
// with the given prefix, the account's read (read), the rest as the store.
type sp238FaultyAccounts struct {
	state.AccountsAdapter
	load error
	read []byte
}

type sp238FaultyAccount struct {
	state.UserAccountHandler
	read []byte
}

func (a *sp238FaultyAccount) RetrieveValue(key []byte) ([]byte, uint32, error) {
	if len(a.read) != 0 && bytes.HasPrefix(key, a.read) {
		return nil, 0, errors.New("a read of the store that fails")
	}
	return a.UserAccountHandler.RetrieveValue(key)
}

func (s *sp238FaultyAccounts) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	if s.load != nil {
		return nil, s.load
	}
	account, err := s.AccountsAdapter.GetExistingAccount(address)
	if err != nil {
		return nil, err
	}
	return &sp238FaultyAccount{UserAccountHandler: account.(state.UserAccountHandler), read: s.read}, nil
}

// A native account load, committed appointment read or purpose head read
// failure is a refusal; a supplied appointment body is no fallback.
func TestQualSP238TheEnrolmentReaderRefusesOnAStoreFault(t *testing.T) {
	e := sp238EnrolmentNew(t)
	frame, err := NewRegistrationCertificateFrame(&marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
	require.NoError(t, err)
	ingress, err := NewRegistrationIngress(ArgsRegistrationIngress{Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
		RecordBytes: 4096, Domain: func() []byte { return e.domain }, Limits: e.limits,
		FieldBytes: 2048, RoleBytes: 64, FamilyBytes: 64, MaxMembers: 10, MaxValidity: 100,
		AdmissionRole: []byte("admission\x00opaque"), IndependentRole: []byte("independent\xc3\xa9"), Certificates: frame,
		Supports: func([]byte) bool { return true }})
	require.NoError(t, err)
	loadFault := errors.New("a load of the store that fails")
	for label, faulty := range map[string]*sp238FaultyAccounts{
		"the system account's load": {load: loadFault},
		"the committed appointment": {read: []byte(scopedAdmissionPrefix + "initial@")},
		"a purpose head's read":     {read: []byte(scopedAdmissionPrefix + "current@")},
	} {
		faulty.AccountsAdapter = e.f.store
		records := *e.f.records
		codec := *records.codec
		codec.state = &protectedState{accounts: faulty}
		records.codec = &codec
		request, reader, _, buildErr := ingress.enrolmentRow(e.f.context, &records, e.bodies, e.approval, e.f.d.owner, e.args[0], e.g, e.args[1], e.args[2])
		require.NoError(t, buildErr, label)
		_, readErr := reader.ReadScopedAuthority(request)
		require.Error(t, readErr, label)
		if faulty.load != nil {
			require.ErrorIs(t, readErr, loadFault, label)
		}
	}
}
