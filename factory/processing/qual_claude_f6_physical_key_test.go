package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/trie"
	"github.com/stretchr/testify/require"
)

// F6, state path reader: the pending registration item's path on a
// multi-node auto-balanced data trie, and on a legacy one.
func TestQualClaudeF6StatePathReaderPhysicalKey(t *testing.T) {
	mar, hash := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	for _, balanced := range []bool{false, true} {
		accounts := nativeHistoryTestAccounts(t, mar, hash, balanced)
		handler, err := accounts.LoadAccount(core.SystemAccountAddress)
		require.NoError(t, err)
		user := handler.(state.UserAccountHandler)
		for i := 0; i < 64; i++ {
			require.NoError(t, user.SaveKeyValue(hash.Compute(string(rune(i))+"f6 other item"), []byte("f6 other value")))
		}
		require.NoError(t, accounts.SaveAccount(user))
		_, err = accounts.Commit()
		require.NoError(t, err)
		key := append([]byte(common.DRWAAdminAppliedPrefix), hash.Compute("f6 effect")...)
		handler, err = accounts.LoadAccount(core.SystemAccountAddress)
		require.NoError(t, err)
		user = handler.(state.UserAccountHandler)
		require.NoError(t, user.SaveKeyValue(key, []byte("f6 applied value")))
		require.NoError(t, accounts.SaveAccount(user))
		root, accountPath, dataPath, err := accounts.ReadRegistrationApplicationPaths(key, 1<<20)
		require.NoError(t, err, "balanced=%v", balanced)
		require.Len(t, root, hash.Size())
		require.NotEmpty(t, accountPath)
		require.GreaterOrEqual(t, len(dataPath), 2, "a multi-node data trie path")
	}
}

// The physical key is the hashed key (auto-balanced item) or the raw key
// (legacy item), never both and never neither.
func TestQualClaudeF6RegistrationDataTrieProofExactlyOne(t *testing.T) {
	mar, hash := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	key := append([]byte(common.DRWAAdminAppliedPrefix), hash.Compute("f6 exactly one")...)
	newTrie := func(keys ...[]byte) common.Trie {
		args := storageMock.GetStorageManagerArgs()
		args.MainStorer, args.Marshalizer, args.Hasher = testscommon.CreateMemUnit(), mar, hash
		storage, err := trie.NewTrieStorageManager(args)
		require.NoError(t, err)
		tr, err := trie.NewTrie(storage, mar, hash, enableEpochsHandlerMock.NewEnableEpochsHandlerStub(), 5)
		require.NoError(t, err)
		for i := 0; i < 16; i++ {
			require.NoError(t, tr.Update(hash.Compute(string(rune(i))+"other"), []byte("other")))
		}
		for _, k := range keys {
			require.NoError(t, tr.Update(k, []byte("item")))
		}
		require.NoError(t, tr.Commit())
		return tr
	}
	for name, tc := range map[string]struct {
		keys [][]byte
		ok   bool
	}{
		"hashed": {[][]byte{hash.Compute(string(key))}, true},
		"raw":    {[][]byte{key}, true},
		"both":   {[][]byte{key, hash.Compute(string(key))}, false},
		"none":   {nil, false},
	} {
		path, err := state.RegistrationDataTrieProof(newTrie(tc.keys...), hash, key)
		if tc.ok {
			require.NoError(t, err, name)
			require.NotEmpty(t, path, name)
		} else {
			require.Error(t, err, name)
		}
	}
}
