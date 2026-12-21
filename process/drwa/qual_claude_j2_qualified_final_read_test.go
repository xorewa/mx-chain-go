package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type j2RootErrorView struct {
	state.AccountsAdapter
	err error
}

func (v j2RootErrorView) RootHash() ([]byte, error) { return nil, v.err }

func TestQualClaudeJ2FinalViewRootErrorKeepsNodeLocalClass(t *testing.T) {
	rootFailure := errors.New("root unavailable")
	view := j2RootErrorView{err: vm.DRWALocalRecordFault("final root", rootFailure)}
	err := requireFinalView(view, []byte("expected root"))
	require.ErrorIs(t, err, rootFailure)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
}

// Lane J2, item 5 (S-1 / C-5): the qualified current-final read for holder
// decision and profile heads. SYNTHETIC holder world (entry 253): real
// original writer, import, promotion and AccountsDB.

// j2StoreSpy records every root opened and every mutating call.
type j2StoreSpy struct {
	state.AccountsAdapter
	opened  [][]byte
	mutated []string
	reads   int
}

func (s *j2StoreSpy) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	s.reads++
	return s.AccountsAdapter.GetExistingAccount(address)
}

func (s *j2StoreSpy) GetTrie(root []byte) (common.Trie, error) {
	s.opened = append(s.opened, bytes.Clone(root))
	return s.AccountsAdapter.GetTrie(root)
}
func (s *j2StoreSpy) RecreateTrie(options common.RootHashHolder) error {
	s.mutated = append(s.mutated, "RecreateTrie")
	return s.AccountsAdapter.RecreateTrie(options)
}
func (s *j2StoreSpy) SaveAccount(account vmcommon.AccountHandler) error {
	s.mutated = append(s.mutated, "SaveAccount")
	return s.AccountsAdapter.SaveAccount(account)
}
func (s *j2StoreSpy) LoadAccount(address []byte) (vmcommon.AccountHandler, error) {
	s.mutated = append(s.mutated, "LoadAccount")
	return s.AccountsAdapter.LoadAccount(address)
}
func (s *j2StoreSpy) Commit() ([]byte, error) {
	s.mutated = append(s.mutated, "Commit")
	return s.AccountsAdapter.Commit()
}
func (s *j2StoreSpy) RevertToSnapshot(snapshot int) error {
	s.mutated = append(s.mutated, "RevertToSnapshot")
	return s.AccountsAdapter.RevertToSnapshot(snapshot)
}
func (s *j2StoreSpy) RemoveAccount(address []byte) error {
	s.mutated = append(s.mutated, "RemoveAccount")
	return s.AccountsAdapter.RemoveAccount(address)
}

func TestQualClaudeJ2QualifiedCurrentFinalHolderRead(t *testing.T) {
	c := newClaudeHolderWorld(t, 0, true)
	req, view, _, b, ctx := c.firstFinal(HolderEligibilityDecision)
	_, decisionDigest, err := c.n.imp.Final(view.Key)
	require.NoError(t, err)
	profileKey, err := c.codec.profileKey(req.Holder)
	require.NoError(t, err)
	_, profileDigest, err := c.n.imp.Final(profileKey)
	require.NoError(t, err)
	c.clock.End(ctx)
	c.n.commit(b)
	final, err := c.n.store.RootHash()
	require.NoError(t, err)
	args := c.n.imp.args
	spy := &j2StoreSpy{AccountsAdapter: c.n.store}
	read := func(key []byte) (HolderQualifiedFinalHead, error) {
		return ReadQualifiedHolderFinalHead(spy, final, args.Marshaller, args.Hasher, args.MaxRecordBytes, args.SelfShardID, key)
	}

	decision, err := read(view.Key)
	require.NoError(t, err)
	require.False(t, decision.Profile)
	require.Equal(t, decisionDigest, decision.Commitment)
	require.NotEmpty(t, decision.Association)
	profile, err := read(profileKey)
	require.NoError(t, err)
	require.True(t, profile.Profile)
	require.Equal(t, profileDigest, profile.Commitment)

	// Read-only, current final root only.
	require.Empty(t, spy.mutated, "no mutating call")
	for _, root := range spy.opened {
		require.Equal(t, final, root, "only the current final root is opened")
	}
	after, err := c.n.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, final, after)
	require.Zero(t, c.n.store.JournalLen())

	// Another root than the view's is refused before any state read.
	spy.reads = 0
	_, err = ReadQualifiedHolderFinalHead(spy, args.Hasher.Compute("another root"), args.Marshaller, args.Hasher,
		args.MaxRecordBytes, args.SelfShardID, view.Key)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.Zero(t, spy.reads, "nothing is read from a view that is not at the final root")
	// Not a holder key: refused.
	_, err = read([]byte("DRWA@other@class"))
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)

	// A head without its record or link is refused by rule (R1 option (i)).
	records := &pendingFinalRecords{codec: c.a.codec}
	for _, tc := range []struct {
		name string
		key  func() []byte
		read []byte
	}{
		{"decision record missing", func() []byte { k, _ := c.codec.holderBindingKey(decisionDigest); return k }, view.Key},
		{"profile link missing", func() []byte { k, _ := c.codec.holderProfileBindingKey(profileDigest); return k }, profileKey},
		{"profile link of another origin", func() []byte { k, _ := c.codec.holderProfileBindingKey(profileDigest); return k }, profileKey},
		{"decision record of another commitment", func() []byte { k, _ := c.codec.holderBindingKey(decisionDigest); return k }, view.Key},
	} {
		key := tc.key()
		saved, e := records.read(key)
		require.NoError(t, e)
		require.NotEmpty(t, saved, tc.name)
		var changed []byte
		if tc.name == "decision record of another commitment" {
			record, de := c.codec.decodeHolderBinding(saved)
			require.NoError(t, de)
			record.commitment = bytes.Repeat([]byte{8}, 32)
			changed, de = c.codec.encodeHolderBinding(record)
			require.NoError(t, de)
		}
		if tc.name == "profile link of another origin" {
			link, de := c.codec.decodeHolderProfileLink(saved)
			require.NoError(t, de)
			link.origin = bytes.Repeat([]byte{9}, 32)
			changed, de = c.codec.encodeHolderProfileLink(link)
			require.NoError(t, de)
		}
		qualRecordPut(t, c.n.store, key, changed)
		root, e := c.n.store.Commit()
		require.NoError(t, e)
		_, e = ReadQualifiedHolderFinalHead(c.n.store, root, args.Marshaller, args.Hasher, args.MaxRecordBytes, args.SelfShardID, tc.read)
		require.ErrorIs(t, e, ErrHolderDecisionAdmission, tc.name)
		qualRecordPut(t, c.n.store, key, saved)
		root, e = c.n.store.Commit()
		require.NoError(t, e)
		_, e = ReadQualifiedHolderFinalHead(c.n.store, root, args.Marshaller, args.Hasher, args.MaxRecordBytes, args.SelfShardID, tc.read)
		require.NoError(t, e, tc.name)
	}
}
