package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/accounts"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

type y09PriorStorageFault struct {
	common.StorageManager
	target []byte
	err    error
	hit    bool
}

func (s *y09PriorStorageFault) Get(key []byte) ([]byte, error) {
	if bytes.Equal(key, s.target) {
		s.hit = true
		return nil, s.err
	}
	return s.StorageManager.Get(key)
}

func (s *y09PriorStorageFault) GetFromCurrentEpoch(key []byte) ([]byte, error) {
	if bytes.Equal(key, s.target) {
		s.hit = true
		return nil, s.err
	}
	return s.StorageManager.GetFromCurrentEpoch(key)
}

type y09PriorTrieWithStorage struct {
	common.Trie
	storage common.StorageManager
}

func (t *y09PriorTrieWithStorage) GetStorageManager() common.StorageManager { return t.storage }

type y09PriorFaultAccounts struct {
	state.AccountsAdapter
	selectedRoot []byte
	storage      *y09PriorStorageFault
}

type y09ProfileLineageSource struct {
	FinalityEvidenceSource
	reads int
}

func (s *y09ProfileLineageSource) ReadNativeRetainedHolderAssociationData(_ *HeaderTimeContext,
	_ []byte, _ NativeHolderCanonicalHead, _, _ []byte) (NativeHolderSuccessRead, error) {
	s.reads++
	return NativeHolderSuccessRead{}, errors.New("profile attempted a historical association read")
}

func (a *y09PriorFaultAccounts) GetTrie(root []byte) (common.Trie, error) {
	main, err := a.AccountsAdapter.GetTrie(root)
	if err != nil || !bytes.Equal(root, a.selectedRoot) {
		return main, err
	}
	return &y09PriorTrieWithStorage{Trie: main, storage: a.storage}, nil
}

func y09PriorProtectedLeafHash(t *testing.T, c *claudeHolderWorld, key []byte) []byte {
	t.Helper()
	store := c.n.imp.holderPrior.codec.state.accounts
	main, err := store.GetTrie(c.history.root)
	require.NoError(t, err)
	raw, _, err := main.Get(core.SystemAccountAddress)
	require.NoError(t, err)
	require.NotEmpty(t, raw)
	var system accounts.UserAccountData
	require.NoError(t, c.n.imp.args.Marshaller.Unmarshal(&system, raw))
	child, err := store.GetTrie(system.RootHash)
	require.NoError(t, err)
	var proof [][]byte
	var value []byte
	for _, physical := range [][]byte{key, c.n.imp.args.Hasher.Compute(string(key))} {
		proof, value, err = child.GetProof(physical)
		require.NoError(t, err)
		if len(value) != 0 {
			break
		}
	}
	require.NotEmpty(t, value, "the selected protected key has a committed leaf")
	require.NotEmpty(t, proof)
	leafHash := c.n.imp.args.Hasher.Compute(string(proof[len(proof)-1]))
	require.NotEqual(t, system.RootHash, leafHash, "the targeted protected leaf is below the data root")
	return leafHash
}

func TestQualY09CurrentHolderReadersRefuseMalformedHeadInputs(t *testing.T) {
	c := newClaudeHolderWorld(t, 0, true)
	req, view, _, _, ctx := c.firstFinal(HolderEligibilityDecision)
	defer c.clock.End(ctx)
	decision, d, err := c.n.imp.Final(view.Key)
	require.NoError(t, err)
	profileKey, err := c.codec.profileKey(req.Holder)
	require.NoError(t, err)
	profile, p, err := c.n.imp.Final(profileKey)
	require.NoError(t, err)
	root, journal := qualSP224State(t, c.n.store)
	_, err = c.n.imp.currentHolderDecisionSuccess(nil, view.Key, decision, d)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	_, err = c.n.imp.currentHolderProfileSuccess(nil, profileKey, profile, p)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	_, err = c.n.imp.currentHolderDecisionSuccess(ctx, profileKey, decision, d)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	_, err = c.n.imp.currentHolderProfileSuccess(ctx, view.Key, profile, p)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	malformed := []byte("malformed committed envelope")
	digest := c.n.imp.args.Hasher.Compute(string(malformed))
	_, err = c.n.imp.currentHolderDecisionSuccess(ctx, view.Key, malformed, digest)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	_, err = c.n.imp.currentHolderProfileSuccess(ctx, profileKey, malformed, digest)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	owner := c.writer.decision.owner().(*holderNativeClassOwner)
	_, _, err = owner.finishCanonical(c.n.imp, ctx, view.Key, holderPriorObservation{}, decision, d, holderCanonicalHead{})
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err), "a changed selected prior is never public")
	after, at := qualSP224State(t, c.n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, at)
}

func TestQualY09CurrentProfileReaderRefusesAdmittedUndersizedRecordLimit(t *testing.T) {
	c := newClaudeHolderWorld(t, 0, true)
	req, _, _, _, ctx := c.firstFinal(HolderEligibilityDecision)
	defer c.clock.End(ctx)
	key, err := c.codec.profileKey(req.Holder)
	require.NoError(t, err)
	raw, profile, err := c.n.imp.Final(key)
	require.NoError(t, err)

	args := c.n.imp.args
	args.MaxRecordBytes = holderSyntheticFieldBytes - 1
	bounded, err := NewFinalityImport(args)
	require.NoError(t, err, "the general importer accepts this positive native record limit")
	require.NotNil(t, bounded.holderPrior)
	root, journal := qualSP224State(t, c.n.store)
	_, err = bounded.currentHolderProfileSuccess(ctx, key, raw, profile)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission, "the holder codec rejects the undersized limit")
	after, at := qualSP224State(t, c.n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, at)
}

func TestQualY09CurrentProfileLineageUsesCommittedBindingWithoutHistory(t *testing.T) {
	c := newClaudeHolderWorld(t, 0, true)
	_, _, key, promoting, ctx := c.firstFinal(HolderEligibilityDecision)
	c.clock.End(ctx)
	c.n.commit(promoting)
	c.header = c.n.next(false)
	ctx = c.open(c.header)
	defer c.clock.End(ctx)
	raw, profile, err := c.n.imp.Final(key)
	require.NoError(t, err)
	source := &y09ProfileLineageSource{FinalityEvidenceSource: c.n.imp.args.Source}
	c.n.imp.args.Source = source
	defer func() { c.n.imp.args.Source = source.FinalityEvidenceSource }()
	root, journal := qualSP224State(t, c.n.store)
	prior, err := c.n.imp.currentHolderLineage(ctx, key, raw, profile)
	require.NoError(t, err)
	require.Equal(t, raw, prior.encoded)
	require.Equal(t, profile, prior.commitment)
	require.Zero(t, source.reads, "a profile uses its committed link, not retained history")
	after, at := qualSP224State(t, c.n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, at)
}

func TestQualY09CurrentDecisionRejectsSemanticallyBadBoundAssociation(t *testing.T) {
	c := newClaudeHolderWorld(t, 0, true)
	_, view, _, b, ctx := c.firstFinal(HolderEligibilityDecision)
	raw, commitment, err := c.n.imp.Final(view.Key)
	require.NoError(t, err)
	c.clock.End(ctx)
	c.n.commit(b)
	key, err := c.codec.holderBindingKey(commitment)
	require.NoError(t, err)
	records := &pendingFinalRecords{codec: c.a.codec}
	binding, err := records.read(key)
	require.NoError(t, err)
	require.NotEmpty(t, binding)
	bound, err := c.codec.decodeHolderBinding(binding)
	require.NoError(t, err)
	malformed := []byte("malformed association")
	bound.associationDigest = c.a.codec.hasher.Compute(string(malformed))
	binding, err = c.codec.encodeHolderBinding(bound)
	require.NoError(t, err)
	associationKey, err := c.codec.holderSuccessKey(commitment)
	require.NoError(t, err)
	qualRecordPut(t, c.n.store, key, binding)
	qualRecordPut(t, c.n.store, associationKey, malformed)
	_, err = c.n.store.Commit()
	require.NoError(t, err)
	c.header = c.n.next(false)
	ctx = c.open(c.header)
	defer c.clock.End(ctx)
	got, err := c.n.imp.currentHolderDecisionSuccess(ctx, view.Key, raw, commitment)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.Empty(t, got.Association)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
}

func TestQualY09CurrentProfileReadRefusesChangedSelectedParent(t *testing.T) {
	c := newClaudeHolderWorld(t, 0, true)
	req, _, _, _, ctx := c.firstFinal(HolderEligibilityDecision)
	defer c.clock.End(ctx)
	key, err := c.codec.profileKey(req.Holder)
	require.NoError(t, err)
	raw, digest, err := c.n.imp.Final(key)
	require.NoError(t, err)
	spy := &claudeR1RootSpy{AccountsAdapter: c.n.imp.holderPrior.codec.state.accounts}
	c.n.imp.holderPrior.codec.state.accounts = spy
	defer func() { c.n.imp.holderPrior.codec.state.accounts = spy.AccountsAdapter }()
	parent := bytes.Clone(c.history.root)
	spy.during = func() { c.selectParent(sp226Hash([]byte("changed selected parent"))) }
	_, err = c.n.imp.currentHolderProfileSuccess(ctx, key, raw, digest)
	require.Error(t, err)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	c.selectParent(parent)
}

func TestQualY09CurrentHolderReadersKeepProtectedLeafStoreFault(t *testing.T) {
	c := newClaudeHolderWorld(t, 0, true)
	req, view, _, _, ctx := c.firstFinal(HolderEligibilityDecision)
	defer c.clock.End(ctx)
	decision, d, err := c.n.imp.Final(view.Key)
	require.NoError(t, err)
	profileKey, err := c.codec.profileKey(req.Holder)
	require.NoError(t, err)
	profile, p, err := c.n.imp.Final(profileKey)
	require.NoError(t, err)
	bindingKey, err := c.codec.holderBindingKey(d)
	require.NoError(t, err)
	associationKey, err := c.codec.holderSuccessKey(d)
	require.NoError(t, err)
	for _, tc := range []struct {
		name string
		key  []byte
		read func() error
	}{
		{"decision binding", bindingKey, func() error { _, e := c.n.imp.currentHolderDecisionSuccess(ctx, view.Key, decision, d); return e }},
		{"profile association", associationKey, func() error { _, e := c.n.imp.currentHolderProfileSuccess(ctx, profileKey, profile, p); return e }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := y09PriorProtectedLeafHash(t, c, tc.key)
			saved := c.n.imp.holderPrior.codec.state.accounts
			missing := core.NewGetNodeFromDBErrWithKey(target, errors.New("missing protected leaf"), "synthetic local store")
			fault := &y09PriorStorageFault{StorageManager: func() common.StorageManager {
				main, e := saved.GetTrie(c.history.root)
				require.NoError(t, e)
				return main.GetStorageManager()
			}(), target: target, err: missing}
			c.n.imp.holderPrior.codec.state.accounts = &y09PriorFaultAccounts{AccountsAdapter: saved,
				selectedRoot: c.history.root, storage: fault}
			err := tc.read()
			c.n.imp.holderPrior.codec.state.accounts = saved
			require.True(t, fault.hit, "the protected leaf was read from native trie storage")
			require.True(t, core.IsGetNodeFromDBError(err), "the native trie reports a missing stored node: %v", err)
			require.ErrorContains(t, err, "missing protected leaf")
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		})
	}
}
