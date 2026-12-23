package drwa

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestQualR22NativeRegistrationSelectionRequiresRunningOwner(t *testing.T) {
	t.Run("public binding refuses a pending application outside the admitted database", func(t *testing.T) {
		// Use the production binding. A real native pending application in
		// this ordinary temporary directory is missing admitted observer custody.
		path := filepath.Join(t.TempDir(), "observer0", "db", "local-testnet")
		require.NoError(t, os.MkdirAll(path, 0700))
		w := buildClaudeRegackWorld(t, true, func(s *RegistrationAckShardSelection) error {
			return s.BindNativeApplicationRetention(path)
		})
		root, err := w.store.RootHash()
		require.NoError(t, err)
		require.NotEqual(t, w.root, root)
		journal := w.store.JournalLen()
		require.Positive(t, journal)
		require.Nil(t, w.observer.selected)
		// Missing local observer custody is a node-local admission fault;
		// the public refusal and every no-write assertion remain required.
		fault := w.owner.PrepareRegistrationApplicationCommit(w.nextHash)
		require.ErrorIs(t, fault, ErrRegistrationAckUnavailable)
		require.ErrorIs(t, fault, vm.ErrDRWAExecution)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(fault))
		after, err := w.store.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, after)
		require.Equal(t, journal, w.store.JournalLen())
		require.Nil(t, w.observer.selected)
		require.Empty(t, w.observer.refs)
		require.False(t, w.app().prepared)
		require.Empty(t, w.app().pendingRoot)
		w.owner.EndBlock(false)
		require.NoError(t, w.store.RevertToSnapshot(0))
		restored, err := w.store.RootHash()
		require.NoError(t, err)
		require.Equal(t, w.root, restored)
		require.Zero(t, w.store.JournalLen())
	})
	t.Run("deterministic failed application remains an exact refusal", func(t *testing.T) {
		w := newClaudeRegackPendingWorld(t)
		root, err := w.store.RootHash()
		require.NoError(t, err)
		journal := w.store.JournalLen()
		w.app().failed = true
		require.Equal(t, ErrRegistrationAckUnavailable, w.owner.PrepareRegistrationApplicationCommit(w.nextHash))
		after, err := w.store.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, after)
		require.Equal(t, journal, w.store.JournalLen())
		require.Nil(t, w.observer.selected)
	})

	t.Run("native owner mints exact pending records under synthetic component binding", func(t *testing.T) {
		w := newClaudeRegackPendingWorld(t)
		root, err := w.store.RootHash()
		require.NoError(t, err)
		journal := w.store.JournalLen()
		require.Positive(t, journal)
		require.Nil(t, w.observer.selected)
		require.NoError(t, w.owner.PrepareRegistrationApplicationCommit(w.nextHash))
		require.NotNil(t, w.observer.selected)
		ref, records := w.observer.selected.Snapshot()
		require.Equal(t, w.token, ref.Token)
		require.Equal(t, w.ids[1], ref.Effect)
		require.Equal(t, w.next.ShardID, ref.Shard)
		require.Equal(t, ref.Shard, ref.Leg)
		require.Equal(t, []RegistrationAckReferenceSnapshot{ref}, w.observer.refs)
		require.Greater(t, len(records), 1)
		require.Equal(t, RegistrationAckRecordSnapshot{Unit: dataRetriever.BlockHeaderUnit, Shard: w.next.ShardID,
			Epoch: w.next.Epoch, Hash: w.nextHash, Record: w.nextRaw}, records[0])
		hasher := blake2b.NewBlake2b()
		rootFound := false
		for _, record := range records[1:] {
			require.Equal(t, dataRetriever.UserAccountsUnit, record.Unit)
			require.Equal(t, w.next.ShardID, record.Shard)
			require.Equal(t, w.next.Epoch, record.Epoch)
			require.Equal(t, hasher.Compute(string(record.Record)), record.Hash)
			if string(record.Hash) == string(root) {
				rootFound = true
			}
		}
		require.True(t, rootFound)
		after, err := w.store.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, after)
		require.Equal(t, journal, w.store.JournalLen())
		w.owner.EndBlock(false)
		require.NoError(t, w.store.RevertToSnapshot(0))
	})
}
