package drwa

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-go/state"
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Lane J2: per-block extension of the INITIAL checkpoints (coordinator
// ruling on item 2). SYNTHETIC shard fixture (entry 253): real FinalityImport,
// plane composition, process metachain-header walk and AccountsDB; the
// factory capabilities are the labelled stand-ins of the N-2 harness.

func j2ExtensionFixture(t *testing.T) (*initialShardHistoryFixture, *claudePlaneTailSource) {
	x := newInitialShardHistoryFixture(t, true)
	require.NoError(t, x.local.EnforceDRWANetworkPlaneHead())
	source := &claudePlaneTailSource{initialShardProfileHoldSource: &initialShardProfileHoldSource{
		initialShardHistoryFixtureSource: x.source, localBinding: x.binding.clone(), previous: bytes.Clone(x.previous)}}
	x.f.args.Source = source
	// The holder admission's time source is the fixture's one clock (the
	// factory hands the hook's in production).
	require.NoError(t, x.f.BindNativeInitialCheckpointExtension(&j2TimeSource{qualUnboundHeaderTime: x.clock, accounts: x.f.args.Accounts}))
	return x, source
}

type j2TimeSource struct {
	*qualUnboundHeaderTime
	accounts state.AccountsAdapter
}

func (s *j2TimeSource) GetAccountsAdapter() state.AccountsAdapter { return s.accounts }

// The extension runs the INITIAL plane composition of the executing block
// (the walks read retained history), and it is consensus-neutral: the live
// account store keeps its root and journal, nothing is staged.
func TestQualClaudeJ2CheckpointExtensionRunsAndWritesNoState(t *testing.T) {
	x, source := j2ExtensionFixture(t)
	rootBefore, err := x.local.RootHash()
	require.NoError(t, err)
	journalBefore := x.local.JournalLen()
	readsBefore, releaseBefore := x.source.reads, source.releaseCalls
	var extErr error
	for attempt := 0; attempt < 16; attempt++ {
		extErr = x.f.ExtendNativeInitialCheckpoints(x.header)
		if !errorsIsPending(extErr) {
			break
		}
	}
	require.NoError(t, extErr)
	require.Greater(t, x.source.reads, readsBefore, "the retained metachain history was walked")
	require.Greater(t, source.releaseCalls, releaseBefore, "the full plane composition ran")
	rootAfter, err := x.local.RootHash()
	require.NoError(t, err)
	require.Equal(t, rootBefore, rootAfter, "no account state written")
	require.Equal(t, journalBefore, x.local.JournalLen(), "no journal entry")

	// The INITIAL operation of the same block keeps its own outcome.
	err = x.f.VerifyNativeShardInitialPlane(x.ctx, HolderAppliedPlaneBinding{Token: []byte("SYNTHETIC/entry-296/C1-token"),
		Shard: x.binding.Shard, Predecessor: bytes.Clone(x.binding.Predecessor),
		PredecessorRoot: bytes.Clone(x.binding.Root), NetworkDomain: bytes.Clone(x.binding.Domain)})
	require.NoError(t, err)
}

// A node without the INITIAL plane owners does nothing.
func TestQualClaudeJ2CheckpointExtensionNeedsThePlane(t *testing.T) {
	x, _ := j2ExtensionFixture(t)
	reads := x.source.reads
	x.f.args.Source = x.source.sp222Source // no INITIAL plane history capabilities
	require.NoError(t, x.f.ExtendNativeInitialCheckpoints(x.header))
	require.Equal(t, reads, x.source.reads)
	require.NoError(t, (*FinalityImport)(nil).ExtendNativeInitialCheckpoints(x.header))
}

func errorsIsPending(err error) bool {
	return err != nil && vm.ClassOfDRWAError(err) == vm.DRWAPending
}

type j2ExtensionPolicySource struct {
	*claudePlaneTailSource
	refused  []error
	verified []string
}

func (s *j2ExtensionPolicySource) InitialHistoryUnavailable(walk string, err error) error {
	if errors.Is(err, ErrInitialHistoryUnavailable) || errors.Is(err, ErrInitialHistoryCorrupt) ||
		errors.Is(err, ErrInitialCheckpointCorrupt) {
		s.refused = append(s.refused, err)
	}
	return err
}

func (s *j2ExtensionPolicySource) InitialHistoryVerified(walk string) {
	s.verified = append(s.verified, walk)
}

// Coordinator ruling: tampered or corrupt history found by the per-block
// extension reaches the policy point at once (marker, stop), even though the
// block ignores the extension's result; pending stays ignored.
func TestQualClaudeJ2CheckpointExtensionCorruptReachesPolicy(t *testing.T) {
	x, tail := j2ExtensionFixture(t)
	source := &j2ExtensionPolicySource{claudePlaneTailSource: tail}
	x.f.args.Source = source
	raw := append([]byte(nil), x.source.raw[string(x.legacy)]...)
	raw[len(raw)-1] ^= 0x01
	x.source.raw[string(x.legacy)] = raw
	var err error
	for attempt := 0; attempt < 16; attempt++ {
		err = x.f.ExtendNativeInitialCheckpoints(x.header)
		if !errorsIsPending(err) {
			break
		}
		require.Empty(t, source.refused, "pending is not reported")
	}
	require.ErrorIs(t, err, ErrInitialHistoryCorrupt)
	require.Len(t, source.refused, 1, "the extension itself reports the corruption to the policy point")
	require.ErrorIs(t, source.refused[0], ErrInitialHistoryCorrupt)
	require.Empty(t, source.verified)
}

// The extension uses only the bound one clock (SP2-24) and only its context
// of the block being executed.
func TestQualClaudeJ2CheckpointExtensionTimeBinding(t *testing.T) {
	x, _ := j2ExtensionFixture(t)
	require.ErrorIs(t, x.f.BindNativeInitialCheckpointExtension(&j2TimeSource{qualUnboundHeaderTime: x.clock, accounts: x.f.args.Accounts}),
		ErrFinalityImport, "bound once")
	other := &FinalityImport{args: x.f.args}
	require.NoError(t, other.BindNativeInitialCheckpointExtension(nil), "no owner: extension off")
	require.NoError(t, other.ExtendNativeInitialCheckpoints(x.header))
	require.ErrorIs(t, (&FinalityImport{args: x.f.args}).BindNativeInitialCheckpointExtension(
		&j2TimeSource{qualUnboundHeaderTime: x.clock, accounts: &claudeR1RootSpy{AccountsAdapter: x.f.args.Accounts}}), ErrFinalityImport, "another store's clock")
	// No live context of this block on the one clock: nothing is walked.
	reads := x.source.reads
	x.clock.End(x.ctx)
	require.Error(t, x.f.ExtendNativeInitialCheckpoints(x.header))
	require.Equal(t, reads, x.source.reads)
	// A context of another block: refused before any read.
	ctx, err := x.clock.Begin(x.header)
	require.NoError(t, err)
	defer x.clock.End(ctx)
	executing := x.f.executing
	x.f.executing = x.f.args.Hasher.Compute("another executing block")
	err = x.f.ExtendNativeInitialCheckpoints(x.header)
	x.f.executing = executing
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Equal(t, reads, x.source.reads)
}
