package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// Contract section 6 (Claude A's list from the CI-form coverage of
// ca41e66ef5): LANE E's *AdminEffectFunction.SetGenesisBindingSource 6/8,
// tested by Lane S at Claude A's direction. Its two refusals - no source
// (L198-200) and a second source (L203-205) - are exercised in
// factory/processing, which does not count for process/drwa's own profile;
// here in the package itself, on the shard world of SP2-36: the function
// takes one genesis source, refuses none and refuses another after it.
func TestQualCICovGenesisBindingSourceIsTakenOnceAndNeverNil(t *testing.T) {
	w := sp236New(t, core.NonFungibleV2)
	function := w.function
	require.ErrorIs(t, function.SetGenesisBindingSource(nil), ErrInvalidAdminEffect, "no source")
	var none *RegistrationBindingSource
	require.ErrorIs(t, function.SetGenesisBindingSource(none), ErrInvalidAdminEffect, "a nil source in an interface")
	source, err := NewRegistrationBindingSource(w.db, &marshal.GogoProtoMarshalizer{}, w.meta.meta.hasher, 4096)
	require.NoError(t, err)
	require.NoError(t, function.SetGenesisBindingSource(source), "the first source")
	another, err := NewRegistrationBindingSource(w.db, &marshal.GogoProtoMarshalizer{}, w.meta.meta.hasher, 4096)
	require.NoError(t, err)
	require.ErrorIs(t, function.SetGenesisBindingSource(another), ErrInvalidAdminEffect, "a second source")
	require.Same(t, source, function.genesis, "the first source stays")
}
