package drwa

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/factory"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/trie"
	"github.com/stretchr/testify/require"
)

// SP2-22 22.4 T4: each case below reaches one retention-inventory guard of
// readRetentionOrigins with every earlier check satisfied. All inventories are
// labelled synthetic detached fixture data, authenticated only as committed
// trie bytes; none is a registry enrollment or a production origin. Record and
// key bytes are built with the independent qualRecordFrame vector encoder.

var qualT4Token = []byte("TOKEN-abcdef")

func qualT4Origin() []byte {
	return blake2b.NewBlake2b().Compute("labelled synthetic registry retention origin")
}

func qualT4Body(ordinal uint64) []byte {
	body := binary.BigEndian.AppendUint64(nil, ordinal)
	body = binary.BigEndian.AppendUint64(body, 1)
	return append(body, bytes.Repeat([]byte{0x33}, 64)...)
}

func qualT4Record(recordToken []byte, ordinal uint64) []byte {
	return qualRecordFrame(registryFinalKey(recordToken), make([]byte, 8), nil, qualT4Body(ordinal), qualT4Origin())
}

func qualT4RecordKey(kind string, token []byte) []byte {
	return append([]byte(pendingFinalPrefix+kind+"@"), qualRecordFrame(registryFinalKey(token))...)
}

func qualT4U64(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }

// One complete pending member at ordinal 0: no applied count, no marker.
func qualT4PendingMember(token []byte) map[string][]byte {
	return map[string][]byte{
		registryRecordedCountKey:                  qualT4U64(1),
		string(registryPendingOrdinalKey(0)):      token,
		string(qualT4RecordKey("pending", token)): qualT4Record(token, 0),
	}
}

// One complete final member at ordinal 0, optionally without its marker.
func qualT4FinalMember(token []byte, marker bool) map[string][]byte {
	values := map[string][]byte{
		localMembershipCountKey:                 qualT4U64(1),
		registryRecordedCountKey:                qualT4U64(1),
		string(localMembershipEntryKey(0)):      token,
		string(qualT4RecordKey("final", token)): qualT4Record(token, 0),
	}
	if marker {
		values[string(shardMemberKey(token))] = []byte{1}
	}
	return values
}

func qualT4World(t *testing.T) *registrySettlementWorld {
	t.Helper()
	w := newRegistrySettlementWorld(t, true)
	w.imp.args.RecipientProofFlags = enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	w.imp.args.RecipientProofTrieDepth = 5
	w.imp.args.RecipientEvidenceBytes = 1 << 16
	return w
}

func qualT4Commit(t *testing.T, w *registrySettlementWorld, values map[string][]byte) []byte {
	t.Helper()
	for key, value := range values {
		qualRecordPut(t, w.store, []byte(key), value)
	}
	root, err := w.store.Commit()
	require.NoError(t, err)
	require.Equal(t, root, w.root())
	return root
}

func qualT4Accepted(t *testing.T, w *registrySettlementWorld, read registryRetentionOriginReader, root []byte) {
	t.Helper()
	journal := w.store.JournalLen()
	got, err := read(root)
	require.NoError(t, err)
	require.Equal(t, map[string]struct{}{string(qualT4Origin()): {}}, got)
	require.Equal(t, root, w.root())
	require.Equal(t, journal, w.store.JournalLen())
}

func qualT4Refused(t *testing.T, w *registrySettlementWorld, read registryRetentionOriginReader, root []byte) {
	t.Helper()
	journal := w.store.JournalLen()
	got, err := read(root)
	require.ErrorIs(t, err, ErrInvalidRegistryDelta)
	require.Nil(t, got)
	require.Equal(t, root, w.root())
	require.Equal(t, journal, w.store.JournalLen())
}

func TestQualClaudeSP222T4RetentionInventoryGuards(t *testing.T) {
	t.Run("accepted-pending-and-final-controls", func(t *testing.T) {
		w := qualT4World(t)
		read := w.registry.settlement.retentionOriginReader()
		require.NotNil(t, read)
		qualT4Accepted(t, w, read, qualT4Commit(t, w, qualT4PendingMember(qualT4Token)))
		w = qualT4World(t)
		read = w.registry.settlement.retentionOriginReader()
		qualT4Accepted(t, w, read, qualT4Commit(t, w, qualT4FinalMember(qualT4Token, true)))
	})

	// registryRetentionOrigins.go:48: the evidence budget bounds the total
	// bytes of every read (two counts, ordinal, marker, record).
	t.Run("evidence-budget-one-byte-short", func(t *testing.T) {
		w := qualT4World(t)
		read := w.registry.settlement.retentionOriginReader()
		values := qualT4PendingMember(qualT4Token)
		root := qualT4Commit(t, w, values)
		total := 8 + len(qualT4Token) + len(values[string(qualT4RecordKey("pending", qualT4Token))])
		w.imp.args.RecipientEvidenceBytes = total
		qualT4Accepted(t, w, read, root)
		w.imp.args.RecipientEvidenceBytes = total - 1
		qualT4Refused(t, w, read, root)
	})

	// registryRetentionOrigins.go:65: a count that is not exactly eight bytes
	// is refused as a value: never decoded from a prefix, never a panic.
	t.Run("count-of-wrong-length", func(t *testing.T) {
		for _, key := range []string{localMembershipCountKey, registryRecordedCountKey} {
			for _, raw := range [][]byte{{0}, append(qualT4U64(0), 0)} {
				w := qualT4World(t)
				read := w.registry.settlement.retentionOriginReader()
				root := qualT4Commit(t, w, map[string][]byte{key: qualT4U64(0)})
				journal := w.store.JournalLen()
				got, err := read(root)
				require.NoError(t, err, "an exact eight-byte zero count is a complete empty inventory")
				require.NotNil(t, got)
				require.Empty(t, got)
				require.Equal(t, root, w.root())
				require.Equal(t, journal, w.store.JournalLen())
				root = qualT4Commit(t, w, map[string][]byte{key: raw})
				require.NotPanics(t, func() { qualT4Refused(t, w, read, root) })
			}
		}
	})

	// registryRetentionOrigins.go:86: a present but malformed token is
	// refused even when its marker and member record are otherwise complete.
	t.Run("malformed-token-with-complete-record", func(t *testing.T) {
		w := qualT4World(t)
		read := w.registry.settlement.retentionOriginReader()
		qualT4Accepted(t, w, read, qualT4Commit(t, w, qualT4PendingMember(qualT4Token)))
		bad := []byte("token-abcdef")
		root := qualT4Commit(t, w, qualT4PendingMember(bad))
		qualT4Refused(t, w, read, root)
	})

	// registryRetentionOrigins.go:94 (final branch): a complete final member
	// lacking only the shard member marker.
	t.Run("final-member-without-marker", func(t *testing.T) {
		w := qualT4World(t)
		read := w.registry.settlement.retentionOriginReader()
		root := qualT4Commit(t, w, qualT4FinalMember(qualT4Token, false))
		qualT4Refused(t, w, read, root)
		root = qualT4Commit(t, w, map[string][]byte{string(shardMemberKey(qualT4Token)): {1}})
		qualT4Accepted(t, w, read, root)
	})

	// registryRetentionOrigins.go:94 (pending branch): a complete pending
	// member that also carries a shard member marker.
	t.Run("pending-member-with-marker", func(t *testing.T) {
		w := qualT4World(t)
		read := w.registry.settlement.retentionOriginReader()
		qualT4Accepted(t, w, read, qualT4Commit(t, w, qualT4PendingMember(qualT4Token)))
		root := qualT4Commit(t, w, map[string][]byte{string(shardMemberKey(qualT4Token)): {1}})
		qualT4Refused(t, w, read, root)
	})

	// registryRetentionOrigins.go:102: the record is present and unframes to
	// five fields, but names another ordinal or another token.
	for _, tc := range []struct {
		name   string
		record []byte
	}{
		{"member-record-for-another-ordinal", qualT4Record(qualT4Token, 1)},
		{"member-record-for-another-token", qualT4Record([]byte("OTHER-abcdef"), 0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := qualT4World(t)
			read := w.registry.settlement.retentionOriginReader()
			qualT4Accepted(t, w, read, qualT4Commit(t, w, qualT4PendingMember(qualT4Token)))
			fields, err := qualT4Codec(t, w.registry.settlement).unframe(tc.record, 5)
			require.NoError(t, err)
			require.Len(t, fields, 5)
			root := qualT4Commit(t, w, map[string][]byte{string(qualT4RecordKey("pending", qualT4Token)): tc.record})
			qualT4Refused(t, w, read, root)
		})
	}

	// registryRetentionOrigins.go:52: an empty logical read is not
	// nonmembership. The member is committed in the auto-balanced (hashed key)
	// data-trie layout; a reader whose flags predate that layout sees empty
	// logical values and must refuse rather than report an empty inventory.
	t.Run("member-hidden-by-data-trie-layout", func(t *testing.T) {
		w := qualT4World(t)
		root := qualT4CommitAutoBalanced(t, w, qualT4PendingMember(qualT4Token))
		w.imp.args.RecipientProofFlags = enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.AutoBalanceDataTriesFlag)
		current := w.registry.settlement.retentionOriginReader()
		require.NotNil(t, current)
		qualT4Accepted(t, w, current, root)
		w.imp.args.RecipientProofFlags = enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
		earlier := w.registry.settlement.retentionOriginReader()
		require.NotNil(t, earlier)
		qualT4Refused(t, w, earlier, root)
	})
}

func qualT4Codec(t *testing.T, s *registrySettlement) *registrationRecords {
	t.Helper()
	f := s.importer
	codec, err := newRegistrationRecords(f.args.Accounts, f.args.Marshaller, f.args.Hasher, f.args.MaxRecordBytes)
	require.NoError(t, err)
	return codec
}

// Write through the real upstream AccountsDB with the auto-balanced data-trie
// flag over the world's own backing store, then select that committed root as
// the world's canonical root.
func qualT4CommitAutoBalanced(t *testing.T, w *registrySettlementWorld, values map[string][]byte) []byte {
	t.Helper()
	args, _ := qualContainmentArgs(t, w.store.backing)
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.AutoBalanceDataTriesFlag)
	tr, err := trie.NewTrie(args.Trie.GetStorageManager(), args.Marshaller, args.Hasher, flags, 5)
	require.NoError(t, err)
	creator, err := factory.NewAccountCreator(factory.ArgsAccountCreator{
		Hasher: args.Hasher, Marshaller: args.Marshaller, EnableEpochsHandler: flags, StateAccessesCollector: args.StateAccessesCollector,
	})
	require.NoError(t, err)
	args.Trie, args.AccountFactory = tr, creator
	writer, err := state.NewAccountsDB(args)
	require.NoError(t, err)
	require.NoError(t, writer.RecreateTrie(holders.NewDefaultRootHashesHolder(w.root())))
	account, err := writer.GetExistingAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	for key, value := range values {
		require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue([]byte(key), value))
	}
	require.NoError(t, writer.SaveAccount(account))
	root, err := writer.Commit()
	require.NoError(t, err)
	require.NoError(t, w.store.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
	require.Equal(t, root, w.root())
	return root
}
