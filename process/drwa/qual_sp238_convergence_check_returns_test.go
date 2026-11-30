package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/vm"
)

// The refusals of the registration's read-only phase check
// (registrationConvergence.check) that no test reached - found by the
// coverage of changed functions on the full line 11a2f259ab (15 of 19
// statements). Each is what the check must do there: refuse, write nothing.
//
// NOT covered here, because by reading it cannot happen: the error return of
// the check's own call of reservedByCreate (registrationIntentOwner.go, the
// call after the host's services are found). prepareCreate, two statements
// above it in the same function, calls reservedByCreate with the same
// transition on the same records and has just succeeded; the function is a
// pure computation of the transition and the records' bound
// (convergenceRecords.go, reservedByCreate: encode, then the value of a
// complete progress). Its second failure would need the first to have
// succeeded on the same input. Call site of check: RegistrationAdmission.
// checkAuthenticatedCreation only.

// sp238RefusingAsk is a convergence host whose read-only services refuse.
type sp238RefusingAsk struct {
	*sp238Phases
	writes, admits error
	asked          int
}

func (h *sp238RefusingAsk) IsInterfaceNil() bool { return h == nil }
func (h *sp238RefusingAsk) admissionWrites(binding []byte, retained uint64) ([]scopedAdmissionWrite, error) {
	h.asked++
	return nil, h.writes
}
func (h *sp238RefusingAsk) admitsRetained(...scopedAdmissionWrite) error { return h.admits }

func TestQualSP238ARegistrationWhoseHostRefusesToSayWhatItsPhaseRetainsIsDenied(t *testing.T) {
	refusal := errors.New("the host's refusal")
	r := sp238RegistrationNew(t, 1000, nil)
	host := &sp238RefusingAsk{sp238Phases: &sp238Phases{}, writes: refusal}
	ingress := r.install()
	ingress.convergence = host
	request, err := ingress.request(sp238DirectLease(t, r), sp238DirectInput(t, r))
	require.Nil(t, request)
	require.ErrorIs(t, err, ErrRegistrationIngress)
	require.ErrorIs(t, err, refusal, "the host's own error is the cause")
	require.Equal(t, 1, host.asked)

	code, err := r.run()
	require.NoError(t, err, "an ordinary denial")
	require.NotErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vmcommon.UserError, code)
	require.Zero(t, r.count())
	require.Equal(t, "OPEN", r.status())
	require.Empty(t, host.bindings, "the host authenticated no transition")
	require.Zero(t, host.admitted, "and charged nothing")
}

func TestQualSP238ThePhaseCheckRefusesATransitionThatIsNotThisRegistrationsOrDoesNotFit(t *testing.T) {
	marshaller, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	r := sp238RegistrationNew(t, 1000, nil)
	r.install()
	records, err := newRegistrationRecords(r.w.store, marshaller, hasher, 4096)
	require.NoError(t, err)
	bodies, err := newAuthorityBodyCodec(records, authorityBodyBounds{4096, 2048, 64, 8})
	require.NoError(t, err)
	stored, err := records.intent(r.ctx.intentID)
	require.NoError(t, err)
	require.NotNil(t, stored)
	token := []byte("TOKEN-abcdef")
	transition, err := bootstrapReadinessTransition(records, bodies, token, stored, ReservedManagerAddress(), 3)
	require.NoError(t, err)
	owner := &RegistrationIntentOwner{id: bytes.Clone(transition.action), digest: bytes.Clone(transition.digest), shards: 3}
	require.True(t, owner.matchesBootstrapReadiness(transition), "the control: this is the owner's transition")

	host := &sp238Phases{}
	phases := func(maxBytes int) *convergenceRecords {
		created, createErr := newConvergenceRecords(r.w.store, r.w.candidate.writer.boundary, marshaller, hasher, maxBytes, 3, host)
		require.NoError(t, createErr)
		return created
	}
	root, err := r.w.store.RootHash()
	require.NoError(t, err)
	unchanged := func(name string) {
		after, rootErr := r.w.store.RootHash()
		require.NoError(t, rootErr)
		require.Equal(t, root, after, name)
		require.Empty(t, host.bindings, name)
		require.Zero(t, host.admitted, name)
	}

	// The control: the transition, on records that hold its phase.
	writes, err := (&registrationConvergence{records: phases(4096), build: func([]byte) (convergenceTransition, error) { return transition, nil }}).
		check(owner, token, nil)
	require.NoError(t, err)
	require.Empty(t, writes, "this stub host retains nothing")
	unchanged("the control")

	// A transition formed for ANOTHER token.
	other := transition
	other.token = []byte("OTHER-abcdef")
	_, err = (&registrationConvergence{records: phases(4096), build: func([]byte) (convergenceTransition, error) { return other, nil }}).
		check(owner, token, nil)
	require.ErrorIs(t, err, errInvalidRegistrationRecord)
	unchanged("another token")

	// A transition for this token that is not this owner's intent.
	stranger := &RegistrationIntentOwner{id: []byte("another intent"), digest: bytes.Clone(transition.digest), shards: 3}
	_, err = (&registrationConvergence{records: phases(4096), build: func([]byte) (convergenceTransition, error) { return transition, nil }}).
		check(stranger, token, nil)
	require.ErrorIs(t, err, errInvalidRegistrationRecord)
	unchanged("another intent")

	// The owner's transition on records too small to hold its phase: the
	// phase's own preparation refuses it.
	_, err = (&registrationConvergence{records: phases(64), build: func([]byte) (convergenceTransition, error) { return transition, nil }}).
		check(owner, token, nil)
	require.Error(t, err)
	unchanged("a phase beyond the record bound")
}

// Two refusals of the effects owner's record key that no test reached
// (coverage of changed functions on 11a2f259ab: key 5 of 6, withheldBound 5
// of 6): a token identifier that is no native identifier, asked through the
// read-only bound; and a member whose key does not frame under the owner's
// record bound. The second cannot arise on an owner the constructor made
// (NewRegistrationEffectsOwner refuses a bound that does not hold every
// withheld record, holdsEveryWithheldRecord), so it is shown on an owner
// built by hand with a bound of one byte.
func TestQualSP238TheEffectsOwnersRecordKeyRefusesWhatItCannotName(t *testing.T) {
	marshaller, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	owner := &RegistrationEffectsOwner{codec: &registrationRecords{marshaller: marshaller, hasher: hasher, maxBytes: 4096}}
	bound, err := owner.withheldBound([]byte("TOKEN-abcdef"))
	require.NoError(t, err, "the control")
	require.Len(t, bound.value, 4096)
	require.True(t, bytes.HasPrefix(bound.key, []byte(registrationEffectsPrefix)))
	for _, identifier := range [][]byte{nil, []byte("token-abcdef"), []byte("TOKEN"), []byte("TOKEN-abcdeg"), []byte("TOKEN-abcdef-01")} {
		_, err = owner.withheldBound(identifier)
		require.ErrorIs(t, err, ErrRegistrationEffects, "%q", identifier)
		_, err = owner.key(identifier)
		require.ErrorIs(t, err, ErrRegistrationEffects, "%q", identifier)
	}
	tiny := &RegistrationEffectsOwner{codec: &registrationRecords{marshaller: marshaller, hasher: hasher, maxBytes: 1}}
	_, err = tiny.key([]byte("TOKEN-abcdef"))
	require.ErrorIs(t, err, ErrRegistrationEffects)
	_, err = tiny.withheldBound([]byte("TOKEN-abcdef"))
	require.ErrorIs(t, err, ErrRegistrationEffects)
}
