package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

// Read-only service availability on the existing labelled synthetic fixture.
// The request and stored data are unchanged; no mutation, new authorization,
// operation execution, or admission is attempted.
func TestQualR17EnrolmentReadSerializerAvailability(t *testing.T) {
	e := sp238EnrolmentNew(t)
	frame, err := NewRegistrationCertificateFrame(&marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
	require.NoError(t, err)
	ingress, err := NewRegistrationIngress(ArgsRegistrationIngress{
		Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
		RecordBytes: 4096, Domain: func() []byte { return e.domain }, Limits: e.limits,
		FieldBytes: 2048, RoleBytes: 64, FamilyBytes: 64, MaxMembers: 10, MaxValidity: 100,
		AdmissionRole: []byte("admission\x00opaque"), IndependentRole: []byte("independent\xc3\xa9"),
		Certificates: frame, Supports: func([]byte) bool { return true },
	})
	require.NoError(t, err)

	records := *e.f.records
	codec := *records.codec
	records.codec = &codec
	request, reader, _, err := ingress.enrolmentRow(e.f.context, &records, e.bodies, e.approval, e.f.d.owner, e.args[0], e.g, e.args[1], e.args[2])
	require.NoError(t, err)
	root, err := e.f.store.RootHash()
	require.NoError(t, err)
	journal := e.f.store.JournalLen()

	// Confirm the existing reader's nominal observation with its real codec.
	observed, err := reader.ReadScopedAuthority(request)
	require.NoError(t, err)
	require.NotNil(t, observed.scopeAppointment)
	native := codec.marshaller
	unavailable := errors.New("test-only serializer unavailable")

	// Only the local serialization service fails. The caller, request,
	// stored state and all previously supplied test data stay byte-identical.
	for _, failureAt := range []int{2, 3} {
		calls := 0
		codec.marshaller = &testscommon.MarshallerStub{
			MarshalCalled: func(obj interface{}) ([]byte, error) {
				calls++
				if calls == failureAt {
					return nil, unavailable
				}
				return native.Marshal(obj)
			},
			UnmarshalCalled: native.Unmarshal,
		}
		got, readErr := reader.ReadScopedAuthority(request)
		require.ErrorIs(t, readErr, unavailable)
		require.Equal(t, failureAt, calls)
		require.Equal(t, scopedAuthorityView{}, got)
		after, rootErr := e.f.store.RootHash()
		require.NoError(t, rootErr)
		require.Equal(t, root, after)
		require.Equal(t, journal, e.f.store.JournalLen())
	}
	codec.marshaller = native
	again, err := reader.ReadScopedAuthority(request)
	require.NoError(t, err)
	require.NotNil(t, again.scopeAppointment)
	after, err := e.f.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, e.f.store.JournalLen())
}
