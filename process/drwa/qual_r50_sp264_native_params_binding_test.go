package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/stretchr/testify/require"
)

// TEST ONLY: independently supplied current profile identity for a read-only
// evaluated native context. No state transition, release or appointment.
type qualR50NativeProfileSource struct {
	*sp222Source
	pin      [32]byte
	err      error
	observed *HeaderTimeContext
	onRead   func()
}

func (s *qualR50NativeProfileSource) ReadVerifiedActiveProfileDigestAt(ctx *HeaderTimeContext) ([32]byte, error) {
	s.observed = ctx
	if s.onRead != nil {
		s.onRead()
	}
	return s.pin, s.err
}

// Bind through the real receiving constructor, on the same native accounts
// and evaluated fixture source. This joins the owner contract, not a live
// runtime control-plane producer.
func qualR50NativeProfileParams(t *testing.T, w *sp228World, raw []byte) (*FinalityImport, *qualR50NativeProfileSource) {
	t.Helper()
	input := qualR50ProfileInput(t, raw)
	evidence := &qualR50NativeProfileSource{sp222Source: &sp222Source{}, pin: input.Minimum.ProfileDigest}
	f := &FinalityImport{args: ArgsFinalityImport{Accounts: w.store, SelfShardID: core.MetachainShardId, Source: evidence,
		MetaControlInitial: &input}}
	require.NoError(t, f.BindNativeActiveProfileParams(qualClockSource(w.clock, w.store)))
	require.NotNil(t, f.NativeActiveProfileParams())
	return f, evidence
}

func TestQualR50SP264NativeParamsBinding(t *testing.T) {
	w := sp228WorldNew(t, 4, 2, 2)
	const class = "TEST"
	root, err := w.store.RootHash()
	require.NoError(t, err)
	journal := w.store.JournalLen()
	f, evidence := qualR50NativeProfileParams(t, w, []byte(`{"params":{"min_timelock":{"TEST":5}}}`))
	p := f.NativeActiveProfileParams()
	v, err := p.MinTimelockForActionClass(class)
	require.NoError(t, err)
	require.Equal(t, HeaderMilliseconds(5), v)
	require.Same(t, w.ctx, evidence.observed)
	reader := p.current.(*nativeActiveProfileCommitment)
	require.False(t, reader.IsInterfaceNil())
	var absent *nativeActiveProfileCommitment
	require.True(t, absent.IsInterfaceNil())
	_, err = absent.ReadVerifiedActiveProfileDigest()
	require.ErrorIs(t, err, config.ErrDRWAProfileParams)
	_, err = (&nativeActiveProfileCommitment{}).ReadVerifiedActiveProfileDigest()
	require.ErrorIs(t, err, config.ErrDRWAProfileParams)

	evidence.err = errors.New("verified active profile unavailable")
	_, err = p.MinTimelockForActionClass(class)
	require.ErrorIs(t, err, config.ErrDRWAProfileParams)
	evidence.err = nil
	pin := evidence.pin
	evidence.pin = [32]byte{}
	_, err = p.MinTimelockForActionClass(class)
	require.ErrorIs(t, err, config.ErrDRWAProfileParams)
	evidence.pin = pin
	f.args.SelfShardID = 0
	_, err = p.MinTimelockForActionClass(class)
	require.ErrorIs(t, err, config.ErrDRWAProfileParams)
	f.args.SelfShardID = core.MetachainShardId
	// The one evaluated-header coordinate can become unavailable, both
	// before and after the independently supplied profile observation.
	clock, flags := qualHeaderTimeOwnerAndFlags(t)
	_ = qualGovernedContext(t, clock, core.MetachainShardId, 100)
	original := reader.time
	reader.time = qualClockSource(clock, w.store)
	enabled := flags.IsFlagEnabledInEpochCalled
	flags.IsFlagEnabledInEpochCalled = func(core.EnableEpochFlag, uint32) bool { return false }
	_, err = p.MinTimelockForActionClass(class)
	require.ErrorIs(t, err, config.ErrDRWAProfileParams)
	flags.IsFlagEnabledInEpochCalled = enabled
	evidence.onRead = func() { flags.IsFlagEnabledInEpochCalled = func(core.EnableEpochFlag, uint32) bool { return false } }
	_, err = p.MinTimelockForActionClass(class)
	require.ErrorIs(t, err, config.ErrDRWAProfileParams)
	evidence.onRead = nil
	reader.time = original
	// A missing supplier or a closed evaluated context stays unavailable.
	f.args.Source = &sp222Source{}
	_, err = p.MinTimelockForActionClass(class)
	require.ErrorIs(t, err, config.ErrDRWAProfileParams)
	f.args.Source = evidence
	w.clock.End(w.ctx)
	_, err = p.MinTimelockForActionClass(class)
	require.ErrorIs(t, err, config.ErrDRWAProfileParams)
	w.at(100)
	evidence.onRead = func() { w.clock.End(w.ctx) }
	_, err = p.MinTimelockForActionClass(class)
	require.ErrorIs(t, err, config.ErrDRWAProfileParams)
	evidence.onRead = nil
	w.at(100)
	next, nextSource := qualR50NativeProfileParams(t, w, []byte(`{"params":{"min_timelock":{"TEST":7}}}`))
	evidence.pin = nextSource.pin
	_, err = p.MinTimelockForActionClass(class)
	require.ErrorIs(t, err, config.ErrDRWAProfileParams)
	v, err = next.NativeActiveProfileParams().MinTimelockForActionClass(class)
	require.NoError(t, err)
	require.Equal(t, HeaderMilliseconds(7), v)
	after, err := w.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, w.store.JournalLen())
}

func TestQualR50SP264NativeParamsConstruction(t *testing.T) {
	var f *FinalityImport
	require.Nil(t, f.NativeActiveProfileParams())
	require.ErrorIs(t, f.BindNativeActiveProfileParams(nil), config.ErrDRWAProfileParams)
	f = &FinalityImport{}
	require.NoError(t, f.BindNativeActiveProfileParams(nil))
	require.Nil(t, f.NativeActiveProfileParams())
	w := sp228WorldNew(t, 4, 2, 2)
	input := qualR50ProfileInput(t, []byte(`{"params":{"min_timelock":{"TEST":5}}}`))
	f.args.Accounts = w.store
	copyInput := input
	f.args.MetaControlInitial = &copyInput
	require.ErrorIs(t, f.BindNativeActiveProfileParams(nil), config.ErrDRWAProfileParams)
	foreign := qualRegistrationStore(t, 0)
	require.ErrorIs(t, f.BindNativeActiveProfileParams(qualClockSource(w.clock, foreign)), config.ErrDRWAProfileParams)
	source := qualClockSource(w.clock, w.store)
	f.args.MetaControlInitial.Minimum.ProfileDigest = [32]byte{1}
	require.ErrorIs(t, f.BindNativeActiveProfileParams(source), config.ErrDRWAProfileParams)
	f.args.MetaControlInitial = &input
	require.NoError(t, f.BindNativeActiveProfileParams(source))
	require.ErrorIs(t, f.BindNativeActiveProfileParams(source), config.ErrDRWAProfileParams)
}
