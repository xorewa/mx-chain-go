package drwa

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

// Existing stage-local synthetic suppliers. These compile-time bindings
// preserve the interface boundaries of later native consumers without
// installing any test owner in a production factory.
//
// SP2-27 constitution: current native view supplied by the owning consumers
// (including SP2-38/72/78) at their first use.
var _ scopedAuthorityReader = (*qualSP227Source)(nil)

// SP2-28 recovery: the actual token-to-programme scope and authoritative
// decision view are supplied by SP2-38/55/72.
var (
	_ scopedAuthorityReader    = (*sp228World)(nil)
	_ protectedProgrammeScopes = (*sp228World)(nil)
)

// SP2-29 pre-registration retained work: actual scoped mandate owner is
// bound by SP2-31/38/72; this earlier fixture supplies only unit premises.
var _ scopedAdmissionMandates = (*qualScopedMandates)(nil)

// Ordinary detached source availability; no signature, admission, action
// or native write is attempted. A missing supplied observation has no
// usable data and is not a synthetic appointment or a scope default.
func TestQualR41LayerScopedSupplierAvailability(t *testing.T) {
	unavailable := errors.New("test-scoped observation unavailable")
	var authority scopedAuthorityReader = &qualSP227Source{readErr: unavailable}
	view, err := authority.ReadScopedAuthority(scopedAuthorityRequest{})
	require.ErrorIs(t, err, unavailable)
	require.Equal(t, scopedAuthorityView{}, view)

	recovery := &sp228World{readerErr: unavailable, scopeErr: unavailable}
	var scopes protectedProgrammeScopes = recovery
	scope, err := scopes.ProgrammeScope([]byte("ordinary document label"))
	require.ErrorIs(t, err, unavailable)
	require.Empty(t, scope)
	authority = recovery
	view, err = authority.ReadScopedAuthority(scopedAuthorityRequest{})
	require.ErrorIs(t, err, unavailable)
	require.Equal(t, scopedAuthorityView{}, view)
}
