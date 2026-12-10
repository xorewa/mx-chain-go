package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/stretchr/testify/require"
)

// Entry 253: a local test supplier for the already established history
// interface. The exact detached data fixture is not a canonical predecessor,
// and the authoritative shard history remains explicitly unavailable.
type initialShardProfileHoldSource struct {
	*initialShardHistoryFixtureSource
	localBinding NativeInitialPlaneBinding
	canonicalErr error
	historyCalls int
}

func (s *initialShardProfileHoldSource) RetainNativeRecord(dataRetriever.UnitType, uint32, uint32, []byte, []byte, ...[]byte) error {
	return ErrFinalityImport
}

func (s *initialShardProfileHoldSource) ReleaseNativeRecord(dataRetriever.UnitType, []byte, []byte) error {
	return ErrFinalityImport
}

func (s *initialShardProfileHoldSource) VerifyNativeInitialCanonicalHistory(binding NativeInitialPlaneBinding) error {
	if !binding.equal(s.localBinding) {
		return ErrFinalityImport
	}
	return s.canonicalErr
}

func (s *initialShardProfileHoldSource) VerifyNativeInitialPlaneHistory(binding NativeInitialPlaneBinding) error {
	s.historyCalls++
	if !binding.equal(s.localBinding) {
		return ErrFinalityImport
	}
	return ErrInitialShardCanonicalHistoryUnavailable
}

func TestR17InitialShardProfileHistoryUnavailable(t *testing.T) {
	x := newInitialShardHistoryFixture(t, true)
	root, err := x.local.RootHash()
	require.NoError(t, err)
	root = bytes.Clone(root)
	journal := x.local.JournalLen()
	// Complete detached data is an intact positive DATA control only. It
	// must not lift the absent canonical-history source's typed refusal.
	require.NoError(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous))
	source := &initialShardProfileHoldSource{
		initialShardHistoryFixtureSource: x.source,
		localBinding:                     x.binding.clone(),
	}
	x.f.args.Source = source
	read := x.f.NativeInitialActiveProfileReader(source)
	require.NotNil(t, read)
	refuse := func(header *HeaderTimeContext, expected error) {
		t.Helper()
		digest, err := read(header)
		require.ErrorIs(t, err, expected)
		require.Equal(t, expected, err)
		require.Zero(t, digest)
		after, err := x.local.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, after)
		require.Equal(t, journal, x.local.JournalLen())
	}
	refuse(x.ctx, ErrInitialShardCanonicalHistoryUnavailable)
	require.Equal(t, 1, source.historyCalls)
	// The missing local canonical prerequisite takes precedence and the
	// history supplier is never consulted.
	source.canonicalErr = ErrFinalityImport
	refuse(x.ctx, ErrFinalityImport)
	require.Equal(t, 1, source.historyCalls)
	source.canonicalErr = nil
	foreign := x.binding.clone()
	foreign.Shard++
	source.localBinding = foreign
	refuse(x.ctx, ErrFinalityImport)
	require.Equal(t, 1, source.historyCalls)
	source.localBinding = x.binding.clone()
	x.clock.End(x.ctx)
	refuse(x.ctx, ErrFinalityImport)
	require.Equal(t, 1, source.historyCalls)
}
