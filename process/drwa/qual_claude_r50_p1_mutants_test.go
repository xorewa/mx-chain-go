package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/stretchr/testify/require"
)

// TEST ONLY guard-mutation kills for the R50 active-profile resolver and its
// native evaluated-header reader. No operation, appointment or profile update
// is installed; the supplied pins stand for an independently verified owner.

var qualClaudeR50TypedNilPin [32]byte

// A typed-nil evidence source that is nil-safe, so the only thing that can
// refuse it is the reader's own absent-source check.
type qualClaudeR50NilSafeSource struct {
	*sp222Source
}

func (s *qualClaudeR50NilSafeSource) IsInterfaceNil() bool { return s == nil }
func (s *qualClaudeR50NilSafeSource) ReadVerifiedActiveProfileDigestAt(*HeaderTimeContext) ([32]byte, error) {
	return qualClaudeR50TypedNilPin, nil
}

// A header-time source that reports a live context together with an error.
type qualClaudeR50FaultyTime struct {
	HeaderTimeSource
	ctx *HeaderTimeContext
	err error
}

func (s *qualClaudeR50FaultyTime) EvaluatedHeaderTimeContext() (*HeaderTimeContext, error) {
	return s.ctx, s.err
}

const qualClaudeR50Profile = `{"params":{"min_timelock":{"TEST":5}}}`

func qualClaudeR50Reader(t *testing.T, w *sp228World) (*FinalityImport, *qualR50NativeProfileSource, *ActiveProfileParams, *nativeActiveProfileCommitment) {
	t.Helper()
	f, evidence := qualR50NativeProfileParams(t, w, []byte(qualClaudeR50Profile))
	p := f.NativeActiveProfileParams()
	reader := p.current.(*nativeActiveProfileCommitment)
	digest, err := reader.ReadVerifiedActiveProfileDigest()
	require.NoError(t, err)
	require.Equal(t, evidence.pin, digest)
	return f, evidence, p, reader
}

func qualClaudeR50Refused(t *testing.T, reader ActiveProfileCommitmentReader, p *ActiveProfileParams) {
	t.Helper()
	digest, err := reader.ReadVerifiedActiveProfileDigest()
	require.ErrorIs(t, err, config.ErrDRWAProfileParams)
	require.Zero(t, digest)
	if p != nil {
		v, err := p.MinTimelockForActionClass("TEST")
		require.ErrorIs(t, err, config.ErrDRWAProfileParams)
		require.Zero(t, v)
	}
}

// An unavailable (all-zero) active profile is refused by the reader itself,
// not only by the downstream digest comparison.
func TestQualClaudeR50NativeReaderRefusesZeroDigest(t *testing.T) {
	w := sp228WorldNew(t, 4, 2, 2)
	_, evidence, p, reader := qualClaudeR50Reader(t, w)
	evidence.pin = [32]byte{}
	qualClaudeR50Refused(t, reader, p)
}

// The runtime reader rechecks that its header-time source evaluates the
// owner's own accounts; a foreign locus is refused at every lookup.
func TestQualClaudeR50NativeReaderForeignAccounts(t *testing.T) {
	w := sp228WorldNew(t, 4, 2, 2)
	_, evidence, p, reader := qualClaudeR50Reader(t, w)
	evidence.observed = nil
	reader.time = qualClockSource(w.clock, qualRegistrationStore(t, 0))
	qualClaudeR50Refused(t, reader, p)
	require.Nil(t, evidence.observed, "no profile read on a foreign locus")
}

// Absent owner accounts are refused even when the time source reports the
// same (absent) adapter. The positive control differs only in the accounts.
func TestQualClaudeR50NativeReaderAbsentAccounts(t *testing.T) {
	w := sp228WorldNew(t, 4, 2, 2)
	evidence := &qualR50NativeProfileSource{sp222Source: &sp222Source{}, pin: [32]byte{7}}
	owner := &FinalityImport{args: ArgsFinalityImport{Accounts: w.store, SelfShardID: core.MetachainShardId, Source: evidence}}
	control := &nativeActiveProfileCommitment{owner: owner, time: qualClockSource(w.clock, w.store)}
	digest, err := control.ReadVerifiedActiveProfileDigest()
	require.NoError(t, err)
	require.Equal(t, evidence.pin, digest)
	evidence.observed = nil
	absent := &nativeActiveProfileCommitment{owner: &FinalityImport{args: ArgsFinalityImport{SelfShardID: core.MetachainShardId, Source: evidence}},
		time: qualClockSource(w.clock, nil)}
	qualClaudeR50Refused(t, absent, nil)
	require.Nil(t, evidence.observed)
	// An owner without an evaluated-header source is refused, not dereferenced.
	qualClaudeR50Refused(t, &nativeActiveProfileCommitment{owner: owner}, nil)
	require.Nil(t, evidence.observed)
}

// A typed-nil evidence source is absent, even if it would answer.
func TestQualClaudeR50NativeReaderTypedNilSource(t *testing.T) {
	w := sp228WorldNew(t, 4, 2, 2)
	f, evidence, p, reader := qualClaudeR50Reader(t, w)
	qualClaudeR50TypedNilPin = evidence.pin
	defer func() { qualClaudeR50TypedNilPin = [32]byte{} }()
	f.args.Source = (*qualClaudeR50NilSafeSource)(nil)
	qualClaudeR50Refused(t, reader, p)
}

// An evaluated-header error is refused even when a context is also returned,
// and the profile source is then not consulted.
func TestQualClaudeR50NativeReaderHeaderError(t *testing.T) {
	w := sp228WorldNew(t, 4, 2, 2)
	_, evidence, p, reader := qualClaudeR50Reader(t, w)
	evidence.observed = nil
	reader.time = &qualClaudeR50FaultyTime{HeaderTimeSource: reader.time, ctx: w.ctx, err: ErrInactiveHeaderTime}
	qualClaudeR50Refused(t, reader, p)
	require.Nil(t, evidence.observed)
}

// A different live context installed during the source's own read is not the
// evaluated header the digest was read at; the answer is refused. The new
// context then answers on its own read.
func TestQualClaudeR50NativeReaderReplacedContext(t *testing.T) {
	w := sp228WorldNew(t, 4, 2, 2)
	_, evidence, p, reader := qualClaudeR50Reader(t, w)
	first := w.ctx
	evidence.onRead = func() {
		evidence.onRead = nil
		w.clock.End(w.ctx)
		w.at(100)
	}
	qualClaudeR50Refused(t, reader, nil)
	require.Same(t, first, evidence.observed)
	require.NotSame(t, first, w.ctx)
	v, err := p.MinTimelockForActionClass("TEST")
	require.NoError(t, err)
	require.Equal(t, HeaderMilliseconds(5), v)
	require.Same(t, w.ctx, evidence.observed)
}

// Configured startup data without params leaves the component uninstalled
// without consulting accounts or time; with params, absent accounts refuse.
func TestQualClaudeR50BindAbsentParamsAndAccounts(t *testing.T) {
	f := &FinalityImport{args: ArgsFinalityImport{MetaControlInitial: &ArgsMetaControlInitial{Minimum: config.DRWAMinimumGenesis{ProfileDigest: [32]byte{1}}}}}
	require.NoError(t, f.BindNativeActiveProfileParams(nil))
	require.Nil(t, f.NativeActiveProfileParams())
	w := sp228WorldNew(t, 4, 2, 2)
	input := qualR50ProfileInput(t, []byte(qualClaudeR50Profile))
	f = &FinalityImport{args: ArgsFinalityImport{SelfShardID: core.MetachainShardId, Source: &qualR50NativeProfileSource{sp222Source: &sp222Source{}, pin: input.Minimum.ProfileDigest},
		MetaControlInitial: &input}}
	require.ErrorIs(t, f.BindNativeActiveProfileParams(qualClockSource(w.clock, nil)), config.ErrDRWAProfileParams)
	require.Nil(t, f.NativeActiveProfileParams())
}

// A header-time source that overrides the error of selected calls while
// still reporting the live context, so each recheck can be exercised alone.
type qualClaudeR50SequenceTime struct {
	HeaderTimeSource
	errs  []error
	calls int
}

func (s *qualClaudeR50SequenceTime) EvaluatedHeaderTimeContext() (*HeaderTimeContext, error) {
	ctx, err := s.HeaderTimeSource.EvaluatedHeaderTimeContext()
	if s.calls < len(s.errs) && s.errs[s.calls] != nil {
		err = s.errs[s.calls]
	}
	s.calls++
	return ctx, err
}

// The post-read recheck refuses an evaluated-header error even when the same
// context is still reported; the source was read, the answer is not returned.
func TestQualClaudeR50NativeReaderPostReadHeaderError(t *testing.T) {
	w := sp228WorldNew(t, 4, 2, 2)
	_, evidence, p, reader := qualClaudeR50Reader(t, w)
	evidence.observed = nil
	sequence := &qualClaudeR50SequenceTime{HeaderTimeSource: reader.time, errs: []error{nil, ErrInactiveHeaderTime}}
	reader.time = sequence
	qualClaudeR50Refused(t, reader, nil)
	require.Equal(t, 2, sequence.calls)
	require.Same(t, w.ctx, evidence.observed)
	sequence.calls, sequence.errs = 0, nil
	v, err := p.MinTimelockForActionClass("TEST")
	require.NoError(t, err)
	require.Equal(t, HeaderMilliseconds(5), v)
}

// An unavailable evaluated-header lease is refused before the profile source
// is consulted, even if the lease becomes available during that read.
func TestQualClaudeR50NativeReaderPreReadLease(t *testing.T) {
	w := sp228WorldNew(t, 4, 2, 2)
	_, evidence, p, reader := qualClaudeR50Reader(t, w)
	clock, flags := qualHeaderTimeOwnerAndFlags(t)
	_ = qualGovernedContext(t, clock, core.MetachainShardId, 100)
	reader.time = qualClockSource(clock, w.store)
	enabled := flags.IsFlagEnabledInEpochCalled
	flags.IsFlagEnabledInEpochCalled = func(core.EnableEpochFlag, uint32) bool { return false }
	evidence.observed = nil
	evidence.onRead = func() { flags.IsFlagEnabledInEpochCalled = enabled }
	qualClaudeR50Refused(t, reader, p)
	require.Nil(t, evidence.observed, "no profile read on an unavailable lease")
	evidence.onRead = nil
	flags.IsFlagEnabledInEpochCalled = enabled
	v, err := p.MinTimelockForActionClass("TEST")
	require.NoError(t, err)
	require.Equal(t, HeaderMilliseconds(5), v)
}
