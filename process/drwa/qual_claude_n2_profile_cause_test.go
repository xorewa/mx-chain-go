package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC TEST-ONLY: the k-th GetTrie of a named root fails on this node
// (pruned between two reads), or a root opens another root's trie.
type claudeCountedRootFault struct {
	state.AccountsAdapter
	root    []byte
	failAt  int
	calls   int
	reroute map[string][]byte
}

func (f *claudeCountedRootFault) GetTrie(root []byte) (common.Trie, error) {
	if other, ok := f.reroute[string(root)]; ok {
		return f.AccountsAdapter.GetTrie(other)
	}
	if bytes.Equal(root, f.root) {
		f.calls++
		if f.calls == f.failAt {
			return nil, claudePlaneTrieMissing()
		}
	}
	return f.AccountsAdapter.GetTrie(root)
}

func claudeComposedPlane(t *testing.T) (*initialShardHistoryFixture, *claudePlaneTailSource, HolderAppliedPlaneBinding) {
	x := newInitialShardHistoryFixture(t, true)
	require.NoError(t, x.local.EnforceDRWANetworkPlaneHead())
	source := &claudePlaneTailSource{initialShardProfileHoldSource: &initialShardProfileHoldSource{
		initialShardHistoryFixtureSource: x.source, localBinding: x.binding.clone(), previous: bytes.Clone(x.previous)}}
	x.f.args.Source = source
	holder := HolderAppliedPlaneBinding{Token: []byte("SYNTHETIC/entry-296/C1-token"),
		Shard: x.binding.Shard, Predecessor: bytes.Clone(x.binding.Predecessor),
		PredecessorRoot: bytes.Clone(x.binding.Root), NetworkDomain: bytes.Clone(x.binding.Domain)}
	return x, source, holder
}

// Task 4, the first nativeInitialCandidate of the callers: the activation of
// the evaluated header is deterministic; the selected prior trie read is
// node-local for a missing node.
func TestQualClaudeN2CandidateActivationAndPriorRead(t *testing.T) {
	x, source, holder := claudeComposedPlane(t)
	read := x.f.NativeInitialActiveProfileReader(source)
	_, err := read(x.ctx)
	require.NoError(t, err, "positive control")

	priorRoot := bytes.Clone(x.binding.Root)
	restore := claudeFaultRoots(x, priorRoot)
	_, err = x.f.nativeInitialCandidate(x.ctx)
	requireClaudeNodeLocal(t, err, errClaudePlaneTrieUnavailable)
	requireClaudeNodeLocal(t, x.f.VerifyNativeShardInitialPlane(x.ctx, holder), errClaudePlaneTrieUnavailable)
	_, err = read(x.ctx)
	requireClaudeNodeLocal(t, err, errClaudePlaneTrieUnavailable)
	restore()

	inactive := errors.New("SYNTHETIC: DRWA is inactive for this epoch and round")
	activation := x.f.holderPrior.activation
	x.f.holderPrior.activation = func(uint32, uint64) error { return inactive }
	_, err = x.f.nativeInitialCandidate(x.ctx)
	requireClaudeDeterministic(t, err, inactive)
	_, err = read(x.ctx)
	requireClaudeDeterministic(t, err, ErrFinalityImport)
	x.f.holderPrior.activation = activation
}

// Task 4, readNativeInitialMinimum: every failure of this node's identity
// record and every trie read of the genesis root along the reader is
// node-local; a minimum mismatch of committed genesis stays the refusal.
func TestQualClaudeN2ProfileReaderSplitsByCause(t *testing.T) {
	x, source, _ := claudeComposedPlane(t)
	read := x.f.NativeInitialActiveProfileReader(source)
	expected, err := read(x.ctx)
	require.NoError(t, err)

	identity := x.f.args.InitialPlaneDeploymentIdentity
	calls := 0
	x.f.args.InitialPlaneDeploymentIdentity = func() *DeploymentIdentity { calls++; return identity() }
	_, err = read(x.ctx)
	require.NoError(t, err)
	total := calls
	require.Greater(t, total, 3)
	for n := 1; n <= total; n++ {
		calls = 0
		x.f.args.InitialPlaneDeploymentIdentity = func() *DeploymentIdentity {
			calls++
			if calls == n {
				return nil
			}
			return identity()
		}
		x.f.initialShardHistory = nil
		digest, readErr := read(x.ctx)
		requireClaudeNodeLocal(t, readErr, ErrFinalityImport)
		require.Zero(t, digest, "identity read %d", n)
	}
	x.f.args.InitialPlaneDeploymentIdentity = identity

	genesisRoot := x.roots[2]
	actual := x.f.holderPrior.codec.state.accounts
	counter := &claudeCountedRootFault{AccountsAdapter: actual, root: genesisRoot}
	x.f.holderPrior.codec.state.accounts = counter
	_, err = read(x.ctx)
	require.NoError(t, err)
	reads := counter.calls
	require.Greater(t, reads, 2)
	for k := 1; k <= reads; k++ {
		counter.calls, counter.failAt = 0, k
		x.f.initialShardHistory = nil
		x.source.cursor = nil
		digest, readErr := read(x.ctx)
		// Node-local at every read; a repeat read (the re-observation of the
		// history data or of the plane) reports the repeat, not the cause.
		require.ErrorIs(t, readErr, vm.ErrDRWAExecution, "genesis read %d", k)
		require.NotErrorIs(t, readErr, vm.ErrDRWANativeWorkPending, "genesis read %d", k)
		require.Zero(t, digest, "genesis read %d", k)
	}
	x.f.holderPrior.codec.state.accounts = actual

	digest, err := read(x.ctx)
	require.NoError(t, err)
	require.Equal(t, expected, digest)
	// Deterministic: committed genesis without the admitted minimum.
	x.f.args.MetaControlInitial.Minimum.MaxEverTokens++
	_, err = read(x.ctx)
	requireClaudeDeterministic(t, err, ErrFinalityImport)
	x.f.args.MetaControlInitial.Minimum.MaxEverTokens--
}

// Task 4 verdicts on the content checks: a trie opened at another root and an
// unavailable executing block are this node's own state.
func TestQualClaudeN2ContentCheckVerdicts(t *testing.T) {
	x := newInitialShardHistoryFixture(t, true)
	actual := x.f.holderPrior.codec.state.accounts
	x.f.holderPrior.codec.state.accounts = &claudeCountedRootFault{AccountsAdapter: actual,
		reroute: map[string][]byte{string(x.roots[2]): x.roots[0]}}
	network := x.binding.clone()
	network.InitialCommitment = nil
	_, err := x.f.bindNativeShardNetworkGenesis(network.clone())
	requireClaudeNodeLocal(t, err, ErrHolderDecisionAdmission)
	x.f.holderPrior.codec.state.accounts = actual
	_, err = x.f.bindNativeShardNetworkGenesis(network.clone())
	require.NoError(t, err)

	executing := x.f.executing
	x.f.executing = nil
	err = x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous)
	requireClaudeNodeLocal(t, err, ErrFinalityImport)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	x.f.executing = executing
	require.NoError(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous))
}
