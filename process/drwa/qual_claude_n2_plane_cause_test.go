package drwa

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Coordinator ruling on FINAL_REVIEW N-2: the remaining failures of the
// INITIAL plane's shard branch are classified by cause. A cause in this
// node's own storage, retention, cursor, budget progress or construction
// state is node-local (vm.ErrDRWAExecution, cause kept); a cause decided by
// committed chain state alone keeps its public class exactly.

func requireClaudeNodeLocal(t *testing.T, err error, cause error) {
	t.Helper()
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.ErrorIs(t, err, cause, "the cause is kept")
}

func requireClaudeDeterministic(t *testing.T, err error, expected error) {
	t.Helper()
	require.Equal(t, expected, err)
	require.NotErrorIs(t, err, vm.ErrDRWAExecution)
}

// SYNTHETIC TEST-ONLY: this node's trie storage no longer holds the named
// committed roots (pruned or lost). All other reads are delegated.
var errClaudePlaneTrieUnavailable = errors.New("SYNTHETIC: this node's retained trie node is unavailable")

// claudePlaneTrieMissing is the synthetic root fault as the upstream trie
// reports a node missing from this node's storage (a getNodeFromDB error;
// the real AccountsDB.GetTrie answer in qual_claude_r8_separate_meta_store_test.go),
// with the synthetic cause kept for errors.Is. Error classes rule P (r1
// §1.2, lane I): only such positive store evidence is node-local.
func claudePlaneTrieMissing() error {
	return fmt.Errorf("%s: %w", core.GetNodeFromDBErrorString, errClaudePlaneTrieUnavailable)
}

type claudePlaneRootFault struct {
	state.AccountsAdapter
	roots map[string]bool
}

func (f *claudePlaneRootFault) GetTrie(root []byte) (common.Trie, error) {
	if f.roots[string(root)] {
		return nil, claudePlaneTrieMissing()
	}
	return f.AccountsAdapter.GetTrie(root)
}

func claudeFaultRoots(x *initialShardHistoryFixture, roots ...[]byte) func() {
	actual := x.f.holderPrior.codec.state.accounts
	fault := &claudePlaneRootFault{AccountsAdapter: actual, roots: map[string]bool{}}
	for _, root := range roots {
		fault.roots[string(root)] = true
	}
	x.f.holderPrior.codec.state.accounts = fault
	return func() { x.f.holderPrior.codec.state.accounts = actual }
}

func claudeExecutingRaw(t *testing.T, x *initialShardHistoryFixture) []byte {
	t.Helper()
	_, raw, _, err := x.f.ExecutingBlock()
	require.NoError(t, err)
	return raw
}

// Split N-1: nativeInitialShardMetaReader.read. A retained record this node
// no longer holds, or holds unauthenticated, is node-local; an authenticated
// committed record over the admitted ceiling stays a refusal.
func TestQualClaudeN2PlaneCauseRetainedMetaRecord(t *testing.T) {
	x := newInitialShardHistoryFixture(t, true)
	raw := bytes.Clone(x.source.raw[string(x.tip)])
	require.NotEmpty(t, raw)
	reader := &nativeInitialShardMetaReader{owner: x.f, source: x.source, remaining: x.f.args.RecipientEvidenceBytes}
	got, err := reader.read(x.tip)
	require.NoError(t, err)
	require.Equal(t, raw, got)

	delete(x.source.raw, string(x.tip))
	_, err = reader.read(x.tip)
	requireClaudeNodeLocal(t, err, ErrFinalityImport)
	require.NotErrorIs(t, err, vm.ErrDRWANativeWorkPending, "a genuine retention fault is not pending work")
	// The plane's detached history read reaches the same retained record.
	err = x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous)
	requireClaudeNodeLocal(t, err, ErrFinalityImport)

	x.source.raw[string(x.tip)] = append(bytes.Clone(raw), 0)
	_, err = reader.read(x.tip)
	requireClaudeNodeLocal(t, err, ErrFinalityImport)

	// Deterministic: an authenticated committed predecessor that is not the
	// executing block's cross-notarized one (the anchor selection refuses).
	x.source.raw[string(x.tip)] = raw
	anchorErr := x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.legacy)
	require.ErrorIs(t, anchorErr, ErrFinalityImport)
	require.ErrorIs(t, anchorErr, errInvalidMetaContext, "retain the selector's authenticated predecessor mismatch")
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(anchorErr))
	require.NotErrorIs(t, anchorErr, vm.ErrDRWAExecution)
	// Deterministic: the authenticated record exceeds the per-type bound,
	// identical on every node. Lane J2, old -> new (R-6): the ceiling was the
	// AggregateBytes frame (RecipientEvidenceBytes = len(raw)+len(hash)-1);
	// native records are now bounded by NativeHeaderMaxBytes, and the frame
	// bounds transaction-supplied data only.
	over := bytes.Repeat([]byte{0x4f}, NativeHeaderMaxBytes+1)
	overHash := x.f.args.Hasher.Compute(string(over))
	x.source.raw[string(overHash)] = over
	reader.remaining = 2 * NativeRecordStepBytes(len(overHash))
	_, err = reader.read(overHash)
	requireClaudeDeterministic(t, err, ErrFinalityImport)
	_, err = reader.read(x.tip[:len(x.tip)-1])
	requireClaudeDeterministic(t, err, ErrFinalityImport)
}

// Split N-2: nativeInitialShardMetaReader.verify. The cursor walk's
// incompleteness depends on this node's own progress: node-local, sentinel
// kept. The pre-walk reads at a fixed budget stay the designed refusal.
func TestQualClaudeN2PlaneCauseWalkIncomplete(t *testing.T) {
	x := newInitialShardHistoryFixture(t, true)
	exec := claudeExecutingRaw(t, x)
	size := len(x.tip)
	origin, tip := x.source.raw[string(x.origin)], x.source.raw[string(x.tip)]
	pre := len(exec) + size + len(origin) + size + len(tip)

	// Lane J2, old -> new (R-6, approved bound change): the pre-walk reads
	// and the walk were charged to one aggregate budget, so budget pre-1
	// refused (deterministic) and pre+tip+1 left the walk pending. Each read
	// is now metered per record and each step per step under the per-type
	// bound, so neither budget-made case exists: both budgets complete in
	// one invocation. Pending by steps (node-local, retried, never latched)
	// is TestQualClaudeJ2LaggingShardWalkRetriedAcrossBlockFailureNeverLatched.
	_ = tip
	x.f.args.RecipientEvidenceBytes = pre - 1
	require.NoError(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous))
	x.f.initialShardHistory = nil
	x.f.args.RecipientEvidenceBytes = pre + size + len(x.source.raw[string(x.tip)]) + 1
	require.NoError(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous))
	x.f.initialShardHistory = nil

	// The retry continues from the node's progress and completes.
	x.f.args.RecipientEvidenceBytes = 64 * 1024
	require.NoError(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous))
}

// Split N-3: the shard cursor store. The saved checkpoint is this node's own
// record; a read, write or replay disagreement is node-local.
type claudeShardCursorReadFault struct {
	*initialShardHistoryFixtureSource
}

var errClaudeCursorStore = errors.New("SYNTHETIC: this node's cursor store is unavailable")

func (*claudeShardCursorReadFault) ReadInitialShardHistoryCursor() ([]byte, error) {
	return nil, errClaudeCursorStore
}

func TestQualClaudeN2PlaneCauseShardCursorStore(t *testing.T) {
	x := newInitialShardHistoryFixture(t, true)
	size := x.f.args.Hasher.Size()
	cursor := &initialShardHistoryCursor{Version: 1, Identity: x.f.args.Hasher.Compute("identity"),
		Next: x.f.args.Hasher.Compute("next"), CarriedDigest: make([]byte, size)}
	require.NoError(t, x.f.saveShardHistoryCursor(cursor))
	loaded, err := x.f.loadShardHistoryCursor()
	require.NoError(t, err)
	require.True(t, sameShardHistoryCursor(cursor, loaded))

	saved := bytes.Clone(x.source.cursor)
	x.source.cursor = []byte("not a cursor")
	_, err = x.f.loadShardHistoryCursor()
	requireClaudeNodeLocal(t, err, ErrFinalityImport)
	x.source.cursor = saved

	x.f.args.Source = &claudeShardCursorReadFault{x.source}
	_, err = x.f.loadShardHistoryCursor()
	requireClaudeNodeLocal(t, err, ErrFinalityImport)
	x.f.args.Source = &x58UnavailableShardCursorWriter{x.source}
	requireClaudeNodeLocal(t, x.f.saveShardHistoryCursor(cursor), ErrFinalityImport)
	x.f.args.Source = x.source

	// Deterministic: a checkpoint over its fixed size bound stays a refusal.
	large := *cursor
	large.Next = bytes.Repeat([]byte{1}, x.f.shardCursorMaxBytes())
	requireClaudeDeterministic(t, x.f.saveShardHistoryCursor(&large), ErrFinalityImport)
}

func TestQualClaudeN2PlaneCauseShardCursorReplay(t *testing.T) {
	x := newInitialShardHistoryFixture(t, true)
	exec := claudeExecutingRaw(t, x)
	size := len(x.tip)
	origin, tip := x.source.raw[string(x.origin)], x.source.raw[string(x.tip)]
	// Lane J2, old -> new (R-6): the unfinished progress record was produced
	// by an aggregate budget that fit one ancestor; under per-step metering
	// it is produced by one resume step (one ancestor), as in
	// TestR17InitialShardHistoryCursorColdReplay.
	_, _, _ = exec, origin, tip
	step := &nativeInitialShardMetaReader{owner: x.f, source: x.source, remaining: 2 * NativeRecordStepBytes(size)}
	require.ErrorIs(t, step.resume(nativeInitialShardHistoryData{binding: x.binding, anchor: x.anchor},
		func([]byte, bool) error { return nil }), ErrInitialHistoryIncomplete)
	require.NotEmpty(t, x.source.cursor)
	// Tamper this node's saved checkpoint consistently with its digest.
	var saved initialShardHistoryCursor
	require.NoError(t, json.Unmarshal(x.source.cursor, &saved))
	saved.PendingCount++
	digest, err := x.f.shardCursorDigest(&saved)
	require.NoError(t, err)
	saved.Digest = digest
	x.source.cursor, err = json.Marshal(&saved)
	require.NoError(t, err)
	x.f.initialShardHistory = nil // cold open replays the saved checkpoint
	x.f.args.RecipientEvidenceBytes = 64 * 1024
	err = x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous)
	requireClaudeNodeLocal(t, err, ErrFinalityImport)
	require.NotErrorIs(t, err, ErrInitialHistoryIncomplete)
}

// Split N-4: the shard pending-carrier spill. Its locator is this node's own
// record: a read failure or a locator naming the wrong carrier is node-local.
type claudeShardPendingFault struct {
	*initialShardHistoryFixtureSource
	locator []byte
	err     error
}

func (s *claudeShardPendingFault) ReadInitialShardPendingCarrier([]byte, []byte) ([]byte, error) {
	return bytes.Clone(s.locator), s.err
}

func TestQualClaudeN2PlaneCauseShardPendingSpill(t *testing.T) {
	x := newInitialShardHistoryFixture(t, true)
	fault := &claudeShardPendingFault{initialShardHistoryFixtureSource: x.source, err: errClaudeCursorStore}
	x.f.args.Source = fault
	reader := &nativeInitialShardMetaReader{owner: x.f, source: fault, remaining: x.f.args.RecipientEvidenceBytes}
	cursor := &initialShardHistoryCursor{Identity: x.f.args.Hasher.Compute("identity")}
	_, err := reader.readShardPending(cursor, x.origin)
	requireClaudeNodeLocal(t, err, ErrFinalityImport)
	fault.err, fault.locator = nil, []byte{1}
	_, err = reader.readShardPending(cursor, x.origin)
	requireClaudeNodeLocal(t, err, ErrFinalityImport)
	// The authenticated tip carries only the origin's result.
	fault.locator = bytes.Clone(x.tip)
	found, err := reader.readShardPending(cursor, x.origin)
	require.NoError(t, err)
	require.NotNil(t, found)
	_, err = reader.readShardPending(cursor, x.legacy)
	requireClaudeNodeLocal(t, err, ErrFinalityImport)
}

// Split N-5: authenticated state reads of committed roots. A trie node this
// node no longer holds is node-local; a content refusal keeps its class.
func TestQualClaudeN2PlaneCauseStateReads(t *testing.T) {
	x := newInitialShardHistoryFixture(t, true)
	genesisRoot, originRoot := x.roots[2], x.roots[0]
	localGenesisRoot := x.f.args.HolderPriorChain.GetGenesisHeader().GetRootHash()

	network := x.binding.clone()
	network.InitialCommitment = nil
	_, err := x.f.bindNativeShardNetworkGenesis(network.clone())
	require.NoError(t, err)
	restore := claudeFaultRoots(x, genesisRoot)
	_, err = x.f.bindNativeShardNetworkGenesis(network.clone())
	requireClaudeNodeLocal(t, err, errClaudePlaneTrieUnavailable)
	restore()

	require.NoError(t, x.f.verifyNativeShardInitialLocalGenesis(x.binding))
	restore = claudeFaultRoots(x, localGenesisRoot)
	requireClaudeNodeLocal(t, x.f.verifyNativeShardInitialLocalGenesis(x.binding), errClaudePlaneTrieUnavailable)
	restore()

	// R-8 M1: the detached history reads the metachain genesis state only;
	// a missing node of that root is node-local. A later committed
	// metachain root is never opened, so its absence is not a failure.
	restore = claudeFaultRoots(x, genesisRoot)
	err = x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous)
	requireClaudeNodeLocal(t, err, errClaudePlaneTrieUnavailable)
	restore()
	x.f.initialShardHistory = nil
	x.source.cursor = nil
	restore = claudeFaultRoots(x, originRoot)
	require.NoError(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous))
	restore()
	x.f.initialShardHistory = nil
	x.source.cursor = nil
	require.NoError(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous))

	// The selected-state callback of the own-shard applicability owner.
	selected := &claudeOwnShardStateSource{initialShardHistoryFixtureSource: x.source, root: originRoot}
	x.f.args.Source = selected
	require.NoError(t, x.f.verifyNativeInitialSelectedState(x.ctx, x.binding))
	restore = claudeFaultRoots(x, originRoot)
	requireClaudeNodeLocal(t, x.f.verifyNativeInitialSelectedState(x.ctx, x.binding), errClaudePlaneTrieUnavailable)
	restore()
	x.f.args.Source = x.source

	// Deterministic: committed genesis that does not carry the admitted
	// minimum inventory stays the refusal.
	x.f.args.MetaControlInitial.Minimum.MaxEverTokens++
	_, err = x.f.bindNativeShardNetworkGenesis(network.clone())
	requireClaudeDeterministic(t, err, ErrFinalityImport)
	x.f.args.MetaControlInitial.Minimum.MaxEverTokens--
}

type claudeOwnShardStateSource struct {
	*initialShardHistoryFixtureSource
	root []byte
}

func (s *claudeOwnShardStateSource) VerifyNativeInitialCanonicalHistory(NativeInitialPlaneBinding) error {
	return nil
}

func (s *claudeOwnShardStateSource) VerifyNativeInitialSelectedState(NativeInitialPlaneBinding, func([]byte, bool) error) error {
	return ErrFinalityImport
}

func (s *claudeOwnShardStateSource) VerifyNativeInitialOwnShardApplicability(_ *HeaderTimeContext,
	_ NativeInitialPlaneBinding, verify func([]byte, bool) error) error {
	return verify(bytes.Clone(s.root), false)
}

// Split N-6: a repeat of a check that already passed in the same invocation
// can fail only through this node's own state changing: node-local.
func TestQualClaudeN2PlaneCauseHistoryReobservation(t *testing.T) {
	x := newInitialShardHistoryFixture(t, true)
	domain := x.f.args.HolderPriorDomain
	x.source.afterReadHash = func(hash []byte) {
		if bytes.Equal(hash, x.binding.GenesisHash) {
			// This node's identity record changes under the walk.
			x.f.args.HolderPriorDomain = func() []byte { return x.f.args.Hasher.Compute("another domain") }
		}
	}
	err := x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous)
	requireClaudeNodeLocal(t, err, ErrFinalityImport)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	x.source.afterReadHash = nil
	x.f.args.HolderPriorDomain = domain
	// Deterministic: a caller's binding that is not this block's binding.
	wrong := x.binding.clone()
	wrong.Root[0] ^= 1
	requireClaudeDeterministic(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, wrong, x.previous), ErrFinalityImport)
}

// SYNTHETIC TEST-ONLY: a complete shard plane composition. The own-shard
// state callback and release observation are labelled stand-ins.
type claudePlaneTailSource struct {
	*initialShardProfileHoldSource
	releaseCalls, failRelease int
	afterState                func()
}

func (s *claudePlaneTailSource) VerifyNativeInitialExecutedRelease(binding NativeInitialPlaneBinding) error {
	s.releaseCalls++
	if s.releaseCalls == s.failRelease {
		return ErrFinalityImport
	}
	return s.initialShardProfileHoldSource.VerifyNativeInitialExecutedRelease(binding)
}

func (s *claudePlaneTailSource) VerifyNativeInitialSelectedState(NativeInitialPlaneBinding, func([]byte, bool) error) error {
	return ErrFinalityImport
}

func (s *claudePlaneTailSource) VerifyNativeInitialOwnShardApplicability(_ *HeaderTimeContext,
	_ NativeInitialPlaneBinding, _ func([]byte, bool) error) error {
	if s.afterState != nil {
		s.afterState()
	}
	return nil
}

func TestQualClaudeN2PlaneCauseTailReobservation(t *testing.T) {
	x := newInitialShardHistoryFixture(t, true)
	require.NoError(t, x.local.EnforceDRWANetworkPlaneHead())
	source := &claudePlaneTailSource{initialShardProfileHoldSource: &initialShardProfileHoldSource{
		initialShardHistoryFixtureSource: x.source, localBinding: x.binding.clone(), previous: bytes.Clone(x.previous)}}
	x.f.args.Source = source
	plane := func() error {
		source.releaseCalls = 0
		x.f.initialShardHistory = nil
		// As VerifyNativeShardInitialPlane: the unbound local candidate.
		candidate, err := x.f.nativeInitialCandidate(x.ctx)
		require.NoError(t, err)
		return x.f.verifyNativeInitialPlane(x.ctx, candidate)
	}
	require.NoError(t, plane(), "positive control: the composition completes")
	require.Equal(t, 3, source.releaseCalls)

	// Deterministic for this predicate: the first release observation is the
	// source's own result, returned as the source classified it.
	source.failRelease = 1
	requireClaudeDeterministic(t, plane(), ErrFinalityImport)
	// The second and third observations repeat the first: node-local.
	for _, n := range []int{2, 3} {
		source.failRelease = n
		requireClaudeNodeLocal(t, plane(), ErrFinalityImport)
	}
	source.failRelease = 0

	// The re-observed identity record changes after the state walk.
	domain := x.f.args.HolderPriorDomain
	source.afterState = func() {
		x.f.args.HolderPriorDomain = func() []byte { return x.f.args.Hasher.Compute("another domain") }
	}
	requireClaudeNodeLocal(t, plane(), ErrFinalityImport)
	source.afterState = nil
	x.f.args.HolderPriorDomain = domain
	require.NoError(t, plane())
}

// Split N-7: the exclusive reservation of this node's live store.
func TestQualClaudeN2PlaneCauseProtection(t *testing.T) {
	x := newInitialShardHistoryFixture(t, true)
	requireClaudeNodeLocal(t, x.f.verifyNativeInitialProtection(), ErrFinalityImport)
	require.NoError(t, x.local.EnforceDRWANetworkPlaneHead())
	require.NoError(t, x.f.verifyNativeInitialProtection())
	// Deterministic: wiring identical on every node by construction.
	accounts := x.f.args.Accounts
	x.f.args.Accounts = &claudePlaneRootFault{AccountsAdapter: accounts}
	requireClaudeDeterministic(t, x.f.verifyNativeInitialProtection(), ErrFinalityImport)
	x.f.args.Accounts = accounts
}

// Split N-8: this node's open deployment identity record.
func TestQualClaudeN2PlaneCauseDeploymentIdentity(t *testing.T) {
	x := newInitialShardHistoryFixture(t, true)
	identity := x.f.args.InitialPlaneDeploymentIdentity
	x.f.args.InitialPlaneDeploymentIdentity = func() *DeploymentIdentity { return nil }
	_, err := x.f.bindInitialDeployment(x.binding.clone())
	requireClaudeNodeLocal(t, err, ErrFinalityImport)
	network := x.binding.clone()
	network.InitialCommitment = nil
	_, err = x.f.bindNativeShardNetworkGenesis(network)
	requireClaudeNodeLocal(t, err, ErrFinalityImport)
	reader := &nativeInitialShardMetaReader{owner: x.f, source: x.source, remaining: x.f.args.RecipientEvidenceBytes}
	err = reader.resume(nativeInitialShardHistoryData{binding: x.binding.clone(), anchor: x.anchor},
		func([]byte, bool) error { return nil })
	requireClaudeNodeLocal(t, err, ErrFinalityImport)
	x.f.args.InitialPlaneDeploymentIdentity = identity

	// Deterministic: a binding of another network domain.
	other := x.binding.clone()
	other.Domain = x.f.args.Hasher.Compute("another domain")
	_, err = x.f.bindInitialDeployment(other)
	requireClaudeDeterministic(t, err, ErrFinalityImport)
}
