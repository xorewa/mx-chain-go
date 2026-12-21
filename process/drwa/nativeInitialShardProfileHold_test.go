package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Entry 253: a local test supplier for the full retained native history.
// Legacy metachain callbacks do not establish shard history.
type initialShardProfileHoldSource struct {
	*initialShardHistoryFixtureSource
	localBinding NativeInitialPlaneBinding
	previous     []byte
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

func (s *initialShardProfileHoldSource) NativeSelectedMetaPredecessor(binding NativeInitialPlaneBinding) ([]byte, error) {
	if !binding.equal(s.localBinding) {
		// Lane I item 3: the replay classes its own returns. A binding other
		// than this node's own is its wiring (factory resume and one read:
		// selectedMetaConfig("replay shard")), node-local.
		return nil, vm.DRWAConfigFault("selected-meta replay shard", ErrFinalityImport)
	}
	return bytes.Clone(s.previous), nil
}

// SYNTHETIC TEST-ONLY: isolate the later unavailable-history refusal. This
// control does not provide a production release or admit an INITIAL plane.
func (s *initialShardProfileHoldSource) VerifyNativeInitialExecutedRelease(binding NativeInitialPlaneBinding) error {
	if !binding.equal(s.localBinding) || len(s.previous) == 0 {
		return ErrFinalityImport
	}
	return nil
}

type initialShardMissingSelectedSource struct {
	*initialShardHistoryFixtureSource
	binding      NativeInitialPlaneBinding
	historyCalls int
}

func (s *initialShardMissingSelectedSource) RetainNativeRecord(dataRetriever.UnitType, uint32, uint32, []byte, []byte, ...[]byte) error {
	return ErrFinalityImport
}

func (s *initialShardMissingSelectedSource) ReleaseNativeRecord(dataRetriever.UnitType, []byte, []byte) error {
	return ErrFinalityImport
}

func (s *initialShardMissingSelectedSource) VerifyNativeInitialCanonicalHistory(binding NativeInitialPlaneBinding) error {
	if !binding.equal(s.binding) {
		return ErrFinalityImport
	}
	return nil
}

func (s *initialShardMissingSelectedSource) VerifyNativeInitialPlaneHistory(NativeInitialPlaneBinding) error {
	s.historyCalls++
	return ErrInitialShardCanonicalHistoryUnavailable
}

func TestC2JCanonicalInitialPredecessorRequiresInstalledReader(t *testing.T) {
	x := newInitialShardHistoryFixture(t, true)
	source := &initialShardMissingSelectedSource{initialShardHistoryFixtureSource: x.source, binding: x.binding.clone()}
	x.f.args.Source = source
	holder := HolderAppliedPlaneBinding{Token: []byte("SYNTHETIC/entry-296/C1-token"),
		Shard: x.binding.Shard, Predecessor: bytes.Clone(x.binding.Predecessor),
		PredecessorRoot: bytes.Clone(x.binding.Root), NetworkDomain: bytes.Clone(x.binding.Domain)}
	require.ErrorIs(t, x.f.VerifyNativeShardInitialPlane(x.ctx, holder), ErrFinalityImport)
	require.Zero(t, source.historyCalls)
	read := x.f.NativeInitialActiveProfileReader(source)
	require.NotNil(t, read)
	digest, err := read(x.ctx)
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Zero(t, digest)
	require.Zero(t, source.historyCalls, "missing selected-context owner must stop before the history callback")
}

func TestC2JCanonicalInitialPredecessorRejectsStaleReader(t *testing.T) {
	x := newInitialShardHistoryFixture(t, true)
	source := &initialShardProfileHoldSource{
		initialShardHistoryFixtureSource: x.source,
		localBinding:                     x.binding.clone(),
		previous:                         x.f.args.Hasher.Compute("stale selected predecessor"),
	}
	x.f.args.Source = source
	holder := HolderAppliedPlaneBinding{Token: []byte("SYNTHETIC/entry-296/C1-token"),
		Shard: x.binding.Shard, Predecessor: bytes.Clone(x.binding.Predecessor),
		PredecessorRoot: bytes.Clone(x.binding.Root), NetworkDomain: bytes.Clone(x.binding.Domain)}
	require.ErrorIs(t, x.f.VerifyNativeShardInitialPlane(x.ctx, holder), ErrFinalityImport)
	require.Zero(t, source.historyCalls)
	read := x.f.NativeInitialActiveProfileReader(source)
	require.NotNil(t, read)
	digest, err := read(x.ctx)
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Zero(t, digest)
	require.Zero(t, source.historyCalls, "stale selected predecessor cannot reach history admission")
}

func TestR17InitialShardProfileHistoryUnavailable(t *testing.T) {
	x := newInitialShardHistoryFixture(t, true)
	root, err := x.local.RootHash()
	require.NoError(t, err)
	root = bytes.Clone(root)
	journal := x.local.JournalLen()
	// Complete detached data is an intact positive DATA control only. A
	// removed retained native record must still refuse the active profile.
	require.NoError(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous))
	source := &initialShardProfileHoldSource{
		initialShardHistoryFixtureSource: x.source,
		localBinding:                     x.binding.clone(),
		previous:                         bytes.Clone(x.previous),
	}
	x.f.args.Source = source
	var requested [][]byte
	source.afterReadHash = func(hash []byte) { requested = append(requested, bytes.Clone(hash)) }
	retained := bytes.Clone(source.retainedMetaFixture.raw[string(x.tip)])
	require.NotEmpty(t, retained)
	delete(source.retainedMetaFixture.raw, string(x.tip))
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
	// The removed record is this node's own retention (pruned or lost), not
	// a fact of the chain: node-local, never the public hold (coordinator
	// ruling on FINAL_REVIEW N-2, by cause). Nothing is written.
	refuseNodeLocal := func(header *HeaderTimeContext) {
		t.Helper()
		digest, err := read(header)
		require.ErrorIs(t, err, vm.ErrDRWAExecution)
		require.ErrorIs(t, err, ErrFinalityImport)
		require.Zero(t, digest)
		after, err := x.local.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, after)
		require.Equal(t, journal, x.local.JournalLen())
	}
	refuseNodeLocal(x.ctx)
	require.NotEmpty(t, requested)
	require.Equal(t, x.tip, requested[len(requested)-1], "the exact unavailable native dependency was requested")
	require.Zero(t, source.historyCalls)
	// Legacy callback answers cannot repair absent authenticated bytes.
	source.canonicalErr = ErrFinalityImport
	refuseNodeLocal(x.ctx)
	require.Zero(t, source.historyCalls)
	source.canonicalErr = nil
	source.retainedMetaFixture.raw[string(x.tip)] = retained
	// Deterministic cause, designed hold: the selected predecessor is a
	// retained, authenticated committed header that is not the executing
	// block's cross-notarized metachain predecessor. Committed data alone
	// decides it; the exact refusal is kept.
	source.previous = bytes.Clone(x.legacy)
	refuse(x.ctx, ErrFinalityImport)
	require.Zero(t, source.historyCalls)
	source.previous = bytes.Clone(x.previous)
	foreign := x.binding.clone()
	foreign.Shard++
	source.localBinding = foreign
	// The selected-meta predecessor source refuses this node's own binding:
	// a failure of the node's own selected history, which is node-local
	// (FINAL_REVIEW N-2). It is refused with the same cause and nothing is
	// written, and it is never a public refusal.
	digest, err := read(x.ctx)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Zero(t, digest)
	after, err := x.local.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, x.local.JournalLen())
	require.Zero(t, source.historyCalls)
	source.localBinding = x.binding.clone()
	x.clock.End(x.ctx)
	refuse(x.ctx, ErrFinalityImport)
	require.Zero(t, source.historyCalls)
}
