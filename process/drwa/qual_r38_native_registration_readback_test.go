package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The local synthetic registration fixture produces the original record
// through the existing native ingress. This is a read-only source record
// observation, not a witness, ACK or actual admission.
func TestQualR38OriginalRegisteredFamilyReadback(t *testing.T) {
	r := sp238RegistrationNew(t, 1000, nil)
	r.install()
	code, err := r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	records, err := newRegistrationRecords(r.w.store, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
	require.NoError(t, err)
	intent, err := records.intent(r.ctx.intentID)
	require.NoError(t, err)
	require.Equal(t, "CONSUMED", intent.status)
	require.Equal(t, []byte(core.FungibleESDT), intent.body.requestedTokenFamily)
	root, err := r.w.store.Commit()
	require.NoError(t, err)
	account, err := r.w.store.GetExistingAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	system := account.(state.UserAccountHandler)
	require.NoError(t, records.verifyRegistrationAckSource(system, intent.tokenID, []byte(core.FungibleESDT)))
	// Normal readback for a different supported family is not a match
	// for this actual, unchanged registration. No source record is altered.
	require.ErrorIs(t, records.verifyRegistrationAckSource(system, intent.tokenID, []byte(core.SemiFungibleESDT)), errInvalidRegistrationRecord)
	// A valid registration remains unavailable if the observation lacks
	// its native membership record; the actual store is not altered.
	absent := &r57RegistrationReadUnavailable{UserAccountHandler: system,
		key: append([]byte(registryMemberKeyPrefix), intent.tokenID...)}
	require.ErrorIs(t, records.verifyRegistrationAckSource(absent, intent.tokenID, []byte(core.FungibleESDT)), errInvalidRegistrationRecord)
	rev17RequireReadAvailability(t, records, func(codec *registrationRecords) error {
		return codec.verifyRegistrationAckSource(system, intent.tokenID, []byte(core.FungibleESDT))
	})
	require.NoError(t, records.verifyRegistrationAckSource(system, intent.tokenID, []byte(core.FungibleESDT)))
	after, err := r.w.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Zero(t, r.w.store.JournalLen())
}

// Read the two ordinary lifecycle states of an already committed synthetic
// genesis appointment. The existing native enrollment owner alone writes
// the pair; the reader merely observes the current native purpose heads.
func TestQualR38OriginalEnrolmentReadback(t *testing.T) {
	e := sp238EnrolmentNew(t)
	frame, err := NewRegistrationCertificateFrame(&marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
	require.NoError(t, err)
	ingress, err := NewRegistrationIngress(ArgsRegistrationIngress{Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
		RecordBytes: 4096, Domain: func() []byte { return e.domain }, Limits: e.limits,
		FieldBytes: 2048, RoleBytes: 64, FamilyBytes: 64, MaxMembers: 10, MaxValidity: 100,
		AdmissionRole: []byte("admission\x00opaque"), IndependentRole: []byte("independent\xc3\xa9"), Certificates: frame,
		Supports: func([]byte) bool { return true }})
	require.NoError(t, err)

	observe := func(unappointed bool) scopedAuthorityView {
		t.Helper()
		request, reader, _, err := ingress.enrolmentRow(e.f.context, e.f.records, e.bodies, e.approval, e.f.d.owner, e.args[0], e.g, e.args[1], e.args[2])
		require.NoError(t, err)
		before, err := e.f.store.RootHash()
		require.NoError(t, err)
		view, err := reader.ReadScopedAuthority(request)
		require.NoError(t, err)
		require.Equal(t, unappointed, view.preToken)
		require.NotNil(t, view.scopeAppointment)
		require.Equal(t, unappointed, view.scopeAppointment.unappointed)
		require.Equal(t, request.scope, view.scopeAppointment.scope)
		require.Equal(t, e.f.d.owner, view.scopeAppointment.owner)
		require.NotNil(t, view.bootstrapIndependent)
		after, err := e.f.store.RootHash()
		require.NoError(t, err)
		require.Equal(t, before, after)
		require.Zero(t, e.f.store.JournalLen())
		return view
	}
	prior := observe(true)
	operation := e.operation(3_000_000)
	output, err, journal := e.run(operation, e.input(e.f.d.owner, 10_000_000), nil)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	require.Positive(t, journal)
	_, err = e.f.store.Commit()
	require.NoError(t, err)
	after := observe(false)
	require.Equal(t, prior.proposed, after.proposed)
	require.Equal(t, prior.bootstrapIndependent, after.bootstrapIndependent)
}

type r57RegistrationReadUnavailable struct {
	state.UserAccountHandler
	key []byte
}

func (a *r57RegistrationReadUnavailable) RetrieveValue(key []byte) ([]byte, uint32, error) {
	if bytes.Equal(a.key, key) {
		return nil, 0, nil
	}
	return a.UserAccountHandler.RetrieveValue(key)
}
