package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Read the exact committed native trie at the inventory seam. The public
// reader also checks its anchor before this seam, so malformed counters can
// correctly stop there without exercising the inventory's own refusal.
func x64ReadRetentionInventory(t *testing.T, w *registrySettlementWorld, root []byte, scanBudget ...int) (map[string]struct{}, error) {
	t.Helper()
	f := w.imp
	codec, err := newRegistrationRecords(f.args.Accounts, f.args.Marshaller, f.args.Hasher, f.args.MaxRecordBytes)
	require.NoError(t, err)
	reader := &holderPriorReader{codec: codec, shard: f.args.SelfShardID,
		flags: f.args.RecipientProofFlags, trieDepth: f.args.RecipientProofTrieDepth}
	origins := make(map[string]struct{})
	err = reader.withNativeSystemTrieMode(root, true, true, func(tracker state.DataTrieTracker) error {
		if len(scanBudget) != 0 {
			// The native root is opened under the normal proof budget. Limit only
			// the subsequent ordinal scan to exercise its own byte refusal.
			saved := f.args.RecipientEvidenceBytes
			f.args.RecipientEvidenceBytes = scanBudget[0]
			defer func() { f.args.RecipientEvidenceBytes = saved }()
		}
		return w.registry.settlement.readRetentionOrigins(reader, tracker, origins, nil)
	})
	return origins, err
}

// The retained origin set is derived from every exact ordinal, never from a
// duplicate token or a count beyond the selected native inventory limit.
func TestX64Round46RetentionOriginsBoundedOrdinalInventory(t *testing.T) {
	w := qualT4World(t)
	w.registry.settlement.maxTokens = 2
	read := w.registry.settlement.retentionOriginReader()
	require.NotNil(t, read)
	first := []byte("TOKEN-abcdef")
	second := []byte("OTHER-abcdef")
	values := qualT4PendingMember(first)
	values[registryRecordedCountKey] = qualT4U64(2)
	values[string(registryPendingOrdinalKey(1))] = second
	values[string(qualT4RecordKey("pending", second))] = qualT4Record(second, 1)
	root := qualT4Commit(t, w, values)
	qualT4Accepted(t, w, read, root)
	origins, err := x64ReadRetentionInventory(t, w, root)
	require.NoError(t, err)
	require.Equal(t, map[string]struct{}{string(qualT4Origin()): {}}, origins)
	journal := w.store.JournalLen()
	partial, err := x64ReadRetentionInventory(t, w, root, 7)
	require.ErrorIs(t, err, ErrInvalidRegistryDelta, "the 8-byte native counter cannot fit a 7-byte scan budget")
	require.Empty(t, partial, "a capped read does not release any origin")
	require.Equal(t, root, w.root())
	require.Equal(t, journal, w.store.JournalLen())

	root = qualT4Commit(t, w, map[string][]byte{string(registryPendingOrdinalKey(1)): first})
	qualT4Refused(t, w, read, root)
	_, err = x64ReadRetentionInventory(t, w, root)
	require.ErrorIs(t, err, ErrInvalidRegistryDelta)
	// The committed recorded count against the admitted programme's token
	// bound, and against the committed applied count, is the same refusal
	// on every node: deterministic, never this node's fault.
	committedCountRefusal := func(err error) {
		t.Helper()
		require.ErrorIs(t, err, ErrInvalidRegistryDelta)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
		require.NotErrorIs(t, err, vm.ErrDRWAExecution)
	}
	root = qualT4Commit(t, w, map[string][]byte{string(registryPendingOrdinalKey(1)): second,
		registryRecordedCountKey: qualT4U64(3)})
	qualT4Refused(t, w, read, root)
	_, err = x64ReadRetentionInventory(t, w, root)
	committedCountRefusal(err)
	root = qualT4Commit(t, w, map[string][]byte{registryRecordedCountKey: qualT4U64(1),
		localMembershipCountKey: qualT4U64(2)})
	qualT4Refused(t, w, read, root)
	_, err = x64ReadRetentionInventory(t, w, root)
	committedCountRefusal(err)
	root = qualT4Commit(t, w, map[string][]byte{localMembershipCountKey: []byte{1}})
	qualT4Refused(t, w, read, root)
	_, err = x64ReadRetentionInventory(t, w, root)
	require.ErrorIs(t, err, ErrInvalidRegistryDelta)
}
