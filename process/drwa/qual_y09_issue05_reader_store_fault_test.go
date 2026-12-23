package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/state/accounts"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// The source is the committed system account's data trie. Faulting one stored
// leaf after root recreation exercises the installed registry reader, rather
// than supplying an error from a replacement registry callback.
func TestY09Issue05RegistryReadersKeepNativeStoreFaultAtEveryInventoryRead(t *testing.T) {
	token := bytes.Clone(qualT4Token)
	for _, site := range []struct {
		name string
		key  []byte
	}{
		{"recorded count", []byte(registryRecordedCountKey)},
		{"ordinal", localMembershipEntryKey(0)},
		{"member marker", shardMemberKey(token)},
		{"member record", qualT4RecordKey("final", token)},
	} {
		for _, readerName := range []string{"origins", "last use"} {
			t.Run(site.name+"/"+readerName, func(t *testing.T) {
				w := qualT4World(t)
				values := qualT4FinalMember(token, true)
				values[registryRetentionAnchorKey] = w.imp.args.Hasher.Compute("labelled synthetic registry anchor")
				root := qualT4Commit(t, w, values)
				journal := w.store.JournalLen()

				main, err := w.imp.args.Accounts.GetTrie(root)
				require.NoError(t, err)
				raw, _, err := main.Get(core.SystemAccountAddress)
				require.NoError(t, err)
				var system accounts.UserAccountData
				require.NoError(t, w.imp.args.Marshaller.Unmarshal(&system, raw))
				child, err := w.imp.args.Accounts.GetTrie(system.RootHash)
				require.NoError(t, err)
				proof, value, err := child.GetProof(site.key)
				require.NoError(t, err)
				require.NotEmpty(t, value, "the fault targets a real committed registry leaf")
				require.NotEmpty(t, proof)
				leaf := w.imp.args.Hasher.Compute(string(proof[len(proof)-1]))
				require.NotEqual(t, system.RootHash, leaf, "root recreation must succeed before the leaf read fails")

				storeFault := errors.New("TEST ONLY native registry leaf unavailable")
				storage := &y09PriorStorageFault{StorageManager: main.GetStorageManager(), target: leaf, err: storeFault}
				w.imp.args.RetentionAccounts = &y09PriorFaultAccounts{AccountsAdapter: w.imp.args.Accounts,
					selectedRoot: root, storage: storage}
				var read registryRetentionOriginReader
				if readerName == "origins" {
					read = w.registry.settlement.retentionOriginReader()
				} else {
					read = w.registry.settlement.retentionLastUseReader()
				}
				require.NotNil(t, read)
				got, err := read(root)
				require.True(t, storage.hit, "the native trie must request the faulted stored leaf")
				require.Nil(t, got)
				// The upstream trie formats the storage-manager error into its
				// getNodeFromDB error, so it does not retain ErrorIs identity.
				// Keep that exact native diagnostic and its local class rather
				// than replacing it with the deterministic registry sentinel.
				require.ErrorContains(t, err, storeFault.Error())
				require.NotErrorIs(t, err, ErrInvalidRegistryDelta)
				require.True(t, core.IsGetNodeFromDBError(vm.DRWAOriginalError(err)))
				require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
				require.ErrorIs(t, err, vm.ErrDRWAExecution)
				require.Equal(t, root, w.root())
				require.Equal(t, journal, w.store.JournalLen())
			})
		}
	}
}
