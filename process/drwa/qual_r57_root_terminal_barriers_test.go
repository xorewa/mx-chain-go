package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The retained native fixture supplies labelled synthetic observations only.
// Terminal validation is a read-only predicate; also check that the native
// consumer returns no observation and leaves the real store untouched.
func TestQualR57RootTerminalRequiresCompleteCurrentConvergence(t *testing.T) {
	const lineage = RootDrwaAuthAdmin
	for _, tc := range []struct {
		name   string
		change func(*RootTransitionProgress)
	}{
		{"current pointer", func(p *RootTransitionProgress) { p.Current = p.Old }},
		{"current acknowledgments", func(p *RootTransitionProgress) { p.CurrentACK = []uint32{0, 1} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, source, _, done := r57NativeRootFixture(t, RootFenceTerminal, false, lineage, 0)
			defer done()
			store := r.prior.codec.state.accounts.(*qualNativeStore)
			original := source.selected[lineage]
			validate := func(p RootTransitionProgress) error {
				t.Helper()
				unchanged := r57RootSourceStateUnchanged(t, store)
				err := p.Validate()
				unchanged()
				return err
			}
			read := func() (RootLocalEffectivityRead, error) {
				t.Helper()
				unchanged := r57RootSourceStateUnchanged(t, store)
				got, err := r.ReadVerifiedLocalRootEffectivity(0, lineage)
				unchanged()
				return got, err
			}
			require.NoError(t, validate(*original.progress))
			control, err := read()
			require.NoError(t, err)
			require.Equal(t, *original.progress, *control.Read.Transition)

			progress := *original.progress
			tc.change(&progress)
			require.ErrorIs(t, validate(progress), ErrRootEffectivity)
			changed := original
			changed.progress = &progress
			source.selected[lineage] = changed
			got, err := read()
			require.ErrorIs(t, err, ErrRootEffectivity)
			require.Equal(t, RootLocalEffectivityRead{}, got)

			source.selected[lineage] = original
			require.NoError(t, validate(*original.progress))
			got, err = read()
			require.NoError(t, err)
			require.Equal(t, control, got)
		})
	}
}
