package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/stretchr/testify/require"
)

// claudeDirectFTInitialHistory is a SYNTHETIC independent INITIAL history,
// canonical and own-shard applicability supplier over the entry-253 shard
// history fixture. It cannot establish actual original executable or
// canonical history; each answer is a test-selected owner result. The
// native minimum data, roots, local genesis, selected-root traversal and
// store protection are real.
type claudeDirectFTInitialHistory struct {
	*initialShardHistoryFixtureSource
	canonicalErr, historyErr, localErr error
	onLocal                            func()
	canonical, history, local          int
	got                                []NativeInitialPlaneBinding
}

func (s *claudeDirectFTInitialHistory) IsInterfaceNil() bool { return s == nil }
func (s *claudeDirectFTInitialHistory) RetainNativeRecord(dataRetriever.UnitType, uint32, uint32, []byte, []byte, ...[]byte) error {
	return ErrFinalityImport
}
func (s *claudeDirectFTInitialHistory) ReleaseNativeRecord(dataRetriever.UnitType, []byte, []byte) error {
	return ErrFinalityImport
}
func (s *claudeDirectFTInitialHistory) VerifyNativeInitialCanonicalHistory(b NativeInitialPlaneBinding) error {
	s.canonical++
	s.got = append(s.got, b)
	return s.canonicalErr
}
func (s *claudeDirectFTInitialHistory) VerifyNativeInitialPlaneHistory(b NativeInitialPlaneBinding) error {
	s.history++
	s.got = append(s.got, b)
	return s.historyErr
}
func (s *claudeDirectFTInitialHistory) VerifyNativeInitialSelectedState(NativeInitialPlaneBinding, func([]byte, bool) error) error {
	return ErrFinalityImport // the metachain selected-state path is not this shard's
}
func (s *claudeDirectFTInitialHistory) VerifyNativeInitialOwnShardApplicability(_ *HeaderTimeContext, b NativeInitialPlaneBinding,
	verify func([]byte, bool) error) error {
	s.local++
	s.got = append(s.got, b)
	// The real native traversal of the selected local root.
	if err := verify(b.Root, false); err != nil {
		return err
	}
	if s.onLocal != nil {
		s.onLocal()
	}
	return s.localErr
}

func newClaudeDirectFTInitialPlane(t *testing.T) (*initialShardHistoryFixture, *claudeDirectFTInitialHistory) {
	t.Helper()
	x := newInitialShardHistoryFixture(t, true)
	history := &claudeDirectFTInitialHistory{initialShardHistoryFixtureSource: x.source}
	x.f.args.Source = history
	return x, history
}

// claudeDirectFTHistoryOnly is a SYNTHETIC history supplier without the
// canonical-history capability.
type claudeDirectFTHistoryOnly struct {
	*initialShardHistoryFixtureSource
	calls int
}

func (s *claudeDirectFTHistoryOnly) IsInterfaceNil() bool { return s == nil }
func (s *claudeDirectFTHistoryOnly) RetainNativeRecord(dataRetriever.UnitType, uint32, uint32, []byte, []byte, ...[]byte) error {
	return ErrFinalityImport
}
func (s *claudeDirectFTHistoryOnly) ReleaseNativeRecord(dataRetriever.UnitType, []byte, []byte) error {
	return ErrFinalityImport
}
func (s *claudeDirectFTHistoryOnly) VerifyNativeInitialPlaneHistory(NativeInitialPlaneBinding) error {
	s.calls++
	return nil
}

// plane runs the shard INITIAL plane check on the actual native candidate
// and asserts the local native store root and journal are unchanged.
func claudeDirectFTPlane(t *testing.T, x *initialShardHistoryFixture, candidate NativeInitialPlaneBinding) error {
	t.Helper()
	root, err := x.local.RootHash()
	require.NoError(t, err)
	journal := x.local.JournalLen()
	err = x.f.verifyNativeInitialPlane(x.ctx, candidate)
	after, e := x.local.RootHash()
	require.NoError(t, e)
	require.Equal(t, root, after)
	require.Equal(t, journal, x.local.JournalLen())
	return err
}

// Consumer qualification of the shard's INITIAL plane check: the actual native candidate is bound to the
// deployment genesis, the authenticated metachain genesis minimum and the
// own-shard local genesis; the synthetic canonical, history and own-shard
// applicability owners each see exactly that bound candidate, the real
// traversal of the selected local root runs, the protected native store is
// required, and the candidate is re-observed from the native root. An
// unprotected execution store is refused after the same owner answers.
func TestQualClaudeCovDirectFTInitialPlaneShardAccepted(t *testing.T) {
	x, h := newClaudeDirectFTInitialPlane(t)
	candidate, err := x.f.nativeInitialCandidate(x.ctx)
	require.NoError(t, err)
	require.Empty(t, candidate.InitialCommitment)
	require.ErrorIs(t, claudeDirectFTPlane(t, x, candidate), ErrFinalityImport)
	require.Equal(t, [3]int{1, 1, 1}, [3]int{h.canonical, h.history, h.local})

	require.NoError(t, x.local.EnforceDRWANetworkPlaneHead())
	h.got = nil
	require.NoError(t, claudeDirectFTPlane(t, x, candidate))
	require.Equal(t, [3]int{2, 2, 2}, [3]int{h.canonical, h.history, h.local})
	require.Len(t, h.got, 3)
	bound := h.got[0]
	require.Equal(t, uint32(1), bound.Shard)
	require.Equal(t, candidate.Root, bound.Root)
	require.Equal(t, candidate.Executing, bound.Executing)
	require.Equal(t, candidate.Domain, bound.Domain)
	require.NotEmpty(t, bound.GenesisHash)
	require.NotEmpty(t, bound.GenesisRoot)
	require.NotEmpty(t, bound.InitialCommitment)
	for _, got := range h.got[1:] {
		require.True(t, bound.equal(got))
	}
	// The plane check does not hand out the bound candidate.
	require.Empty(t, candidate.InitialCommitment)
}

// Each single change of an owner capability, owner answer, chain fact or
// input refuses at the plane check's own step with the exact cause, before
// any later owner, and leaves the native store unchanged.
func TestQualClaudeCovDirectFTInitialPlaneShardRefusals(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*testing.T, *initialShardHistoryFixture, *claudeDirectFTInitialHistory, *NativeInitialPlaneBinding)
		want   error
		calls  [3]int
	}{
		{name: "no deployment identity", want: ErrFinalityImport,
			change: func(_ *testing.T, x *initialShardHistoryFixture, _ *claudeDirectFTInitialHistory, _ *NativeInitialPlaneBinding) {
				x.f.args.InitialPlaneDeploymentIdentity = func() *DeploymentIdentity { return nil }
			}},
		{name: "no history capability", want: ErrFinalityImport,
			change: func(_ *testing.T, x *initialShardHistoryFixture, _ *claudeDirectFTInitialHistory, _ *NativeInitialPlaneBinding) {
				x.f.args.Source = x.source
			}},
		{name: "history without canonical capability", want: ErrFinalityImport,
			change: func(_ *testing.T, x *initialShardHistoryFixture, _ *claudeDirectFTInitialHistory, _ *NativeInitialPlaneBinding) {
				x.f.args.Source = &claudeDirectFTHistoryOnly{initialShardHistoryFixtureSource: x.source}
			}},
		{name: "candidate already carrying a commitment", want: ErrFinalityImport,
			change: func(_ *testing.T, _ *initialShardHistoryFixture, _ *claudeDirectFTInitialHistory, c *NativeInitialPlaneBinding) {
				c.InitialCommitment = []byte("labelled synthetic commitment")
			}},
		{name: "local genesis hash not the chain genesis", want: ErrFinalityImport,
			change: func(_ *testing.T, x *initialShardHistoryFixture, _ *claudeDirectFTInitialHistory, _ *NativeInitialPlaneBinding) {
				x.f.args.HolderPriorChain.SetGenesisHeaderHash(bytes.Repeat([]byte{7}, 32))
			}},
		{name: "canonical history refuses", want: errClaudeDirectFT, calls: [3]int{1, 0, 0},
			change: func(_ *testing.T, _ *initialShardHistoryFixture, h *claudeDirectFTInitialHistory, _ *NativeInitialPlaneBinding) {
				h.canonicalErr = errClaudeDirectFT
			}},
		{name: "plane history refuses", want: errClaudeDirectFT, calls: [3]int{1, 1, 0},
			change: func(_ *testing.T, _ *initialShardHistoryFixture, h *claudeDirectFTInitialHistory, _ *NativeInitialPlaneBinding) {
				h.historyErr = errClaudeDirectFT
			}},
		{name: "own-shard applicability refuses", want: errClaudeDirectFT, calls: [3]int{1, 1, 1},
			change: func(_ *testing.T, _ *initialShardHistoryFixture, h *claudeDirectFTInitialHistory, _ *NativeInitialPlaneBinding) {
				h.localErr = errClaudeDirectFT
			}},
		{name: "native candidate unavailable on re-observation", want: ErrFinalityImport, calls: [3]int{1, 1, 1},
			change: func(_ *testing.T, x *initialShardHistoryFixture, h *claudeDirectFTInitialHistory, _ *NativeInitialPlaneBinding) {
				h.onLocal = func() { x.f.args.SelfShardID = 2 }
			}},
		{name: "deployment identity withdrawn before re-observation", want: ErrFinalityImport, calls: [3]int{1, 1, 1},
			change: func(_ *testing.T, x *initialShardHistoryFixture, h *claudeDirectFTInitialHistory, _ *NativeInitialPlaneBinding) {
				h.onLocal = func() { x.f.args.InitialPlaneDeploymentIdentity = func() *DeploymentIdentity { return nil } }
			}},
		{name: "metachain genesis minimum withdrawn before re-observation", want: ErrFinalityImport, calls: [3]int{1, 1, 1},
			change: func(_ *testing.T, x *initialShardHistoryFixture, h *claudeDirectFTInitialHistory, _ *NativeInitialPlaneBinding) {
				h.onLocal = func() { x.f.args.MetaControlInitial = nil }
			}},
		{name: "local genesis changed before re-observation", want: ErrFinalityImport, calls: [3]int{1, 1, 1},
			change: func(_ *testing.T, x *initialShardHistoryFixture, h *claudeDirectFTInitialHistory, _ *NativeInitialPlaneBinding) {
				h.onLocal = func() { x.f.args.HolderPriorChain.SetGenesisHeaderHash(bytes.Repeat([]byte{7}, 32)) }
			}},
		{name: "candidate of another executing block", want: ErrFinalityImport, calls: [3]int{1, 1, 1},
			change: func(_ *testing.T, _ *initialShardHistoryFixture, _ *claudeDirectFTInitialHistory, c *NativeInitialPlaneBinding) {
				c.Executing = bytes.Repeat([]byte{9}, len(c.Executing))
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x, h := newClaudeDirectFTInitialPlane(t)
			require.NoError(t, x.local.EnforceDRWANetworkPlaneHead())
			candidate, err := x.f.nativeInitialCandidate(x.ctx)
			require.NoError(t, err)
			tc.change(t, x, h, &candidate)
			require.ErrorIs(t, claudeDirectFTPlane(t, x, candidate), tc.want)
			require.Equal(t, tc.calls, [3]int{h.canonical, h.history, h.local})
		})
	}
}
