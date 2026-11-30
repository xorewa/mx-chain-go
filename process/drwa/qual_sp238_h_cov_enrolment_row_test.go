package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// Contract section 6 (Claude A's list of round 4b, moved from Lane E to Lane
// H): *RegistrationIngress.enrolmentRow. Records over a deployment domain so
// long that the scope (domain, owner, programme) cannot be framed within the
// record bound: the row refuses with the frame's error and builds no request.
// Reached only by a direct call, as the earlier rows' tests call the row:
// through the operation the call's mandate frames the same scope from the
// caller and the programme first (enrolmentMandate.go L29; MEASURED: the same
// 4096-byte domain through the operation is refused there, the row is not
// entered and nothing is journalled), and the row
// requires the appointment's programme to be that programme (L142); the
// identity frame after it (owner, programme) is smaller than the scope's and
// cannot fail once that succeeded.
func TestQualSP238TheEnrolmentRowRefusesAScopeItCannotFrame(t *testing.T) {
	e := sp238EnrolmentNew(t)
	frame, err := NewRegistrationCertificateFrame(&marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
	require.NoError(t, err)
	ingress, err := NewRegistrationIngress(ArgsRegistrationIngress{Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
		RecordBytes: 4096, Domain: func() []byte { return e.domain }, Limits: e.limits,
		FieldBytes: 2048, RoleBytes: 64, FamilyBytes: 64, MaxMembers: 10, MaxValidity: 100,
		AdmissionRole: []byte("admission\x00opaque"), IndependentRole: []byte("independent\xc3\xa9"), Certificates: frame,
		Supports: func([]byte) bool { return true }})
	require.NoError(t, err)

	// The control: the fixture's own records build the row.
	_, reader, _, err := ingress.enrolmentRow(e.f.context, e.f.records, e.bodies, e.approval, e.f.d.owner, e.args[0], e.g, e.args[1], e.args[2])
	require.NoError(t, err, "control")
	require.NotNil(t, reader)

	long := *e.f.records
	long.domain = bytes.Repeat([]byte{'d'}, e.f.records.codec.maxBytes)
	request, reader, limits, err := ingress.enrolmentRow(e.f.context, &long, e.bodies, e.approval, e.f.d.owner, e.args[0], e.g, e.args[1], e.args[2])
	require.ErrorIs(t, err, errInvalidRegistrationRecord, "the scope cannot be framed")
	require.Nil(t, reader)
	require.Nil(t, request.scope)
	require.Zero(t, limits.members)
}
