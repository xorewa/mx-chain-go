package drwa

import (
	"bytes"
	"math/big"
	"path/filepath"
	"sort"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// Existing independent structural vectors are immutable ordinary documents
// here, not native authority heads. The native user's data trie must retain
// every literal vector and an unrelated ordinary value across a real disk
// close/reopen under the two existing data-trie configurations.
func TestQualR38SP213OrdinaryStructuralVectorDiskReadback(t *testing.T) {
	vectors := qualRemainingVectors(t)
	names := make([]string, 0, len(vectors.Records))
	for name := range vectors.Records {
		names = append(names, name)
	}
	sort.Strings(names)
	// Same named representation inventory as TestQualDRWARemainingRecordCanonicalKAT;
	// a missing or substituted vector must not be silently omitted from reopen.
	require.Equal(t, []string{"activation", "admin_ack", "association", "binding", "bootstrap", "envelope",
		"grant_closed", "grant_consumed", "grant_open", "intent_consumed", "intent_open",
		"local_pointer", "progress_complete", "progress_pending", "projection", "requalification_envelope"}, names)
	codec := &marshal.GogoProtoMarshalizer{}
	for _, mode := range []struct {
		name     string
		balanced bool
	}{{"legacy", false}, {"balanced", true}} {
		t.Run(mode.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "accounts")
			store, closeStore := qualConvergenceDiskOpen(t, path, mode.balanced)
			addr := bytes.Repeat([]byte{42}, 32)
			const prefix = "fixture/ordinary/t07-document/"
			ordinaryKey, ordinaryValue := []byte("fixture/ordinary/unrelated"), []byte("retained ordinary bytes")
			account, err := store.LoadAccount(addr)
			require.NoError(t, err)
			user := account.(state.UserAccountHandler)
			require.NoError(t, user.AddToBalance(big.NewInt(19)))
			require.NoError(t, user.SaveKeyValue(ordinaryKey, ordinaryValue))
			for _, name := range names {
				require.NoError(t, user.SaveKeyValue([]byte(prefix+name), vectors.record(t, name)))
			}
			require.NoError(t, store.SaveAccount(user))
			root, err := store.Commit()
			require.NoError(t, err)
			root = bytes.Clone(root)
			check := func(s *qualNativeStore) {
				t.Helper()
				gotRoot, err := s.RootHash()
				require.NoError(t, err)
				require.Equal(t, root, gotRoot)
				require.Zero(t, s.JournalLen())
				account, err := s.GetExistingAccount(addr)
				require.NoError(t, err)
				user := account.(state.UserAccountHandler)
				require.Equal(t, big.NewInt(19), user.GetBalance())
				got, _, err := user.RetrieveValue(ordinaryKey)
				require.NoError(t, err)
				require.Equal(t, ordinaryValue, got)
				for _, name := range names {
					raw, _, err := user.RetrieveValue([]byte(prefix + name))
					require.NoError(t, err, name)
					require.Equal(t, vectors.record(t, name), raw, name)
					var decoded batch.Batch
					require.NoError(t, codec.Unmarshal(&decoded, raw), name)
					fields := vectors.fields(t, name)
					require.Len(t, decoded.Data, len(fields), name)
					for i, field := range fields {
						require.True(t, bytes.Equal(field, decoded.Data[i]), "%s field %d", name, i)
					}
					encoded, err := codec.Marshal(&decoded)
					require.NoError(t, err, name)
					require.Equal(t, raw, encoded, name)
				}
				after, err := s.RootHash()
				require.NoError(t, err)
				require.Equal(t, root, after)
				require.Zero(t, s.JournalLen())
			}
			check(store)
			closeStore()
			store, closeStore = qualConvergenceDiskOpen(t, path, mode.balanced)
			defer closeStore()
			require.NoError(t, store.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
			check(store)
		})
	}
}
