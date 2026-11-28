package state

import "github.com/multiversx/mx-chain-go/common"

// QualSP220WrapMainTrie replaces the store's main trie handle with a wrapper
// of it, so a test can make one native trie call of a real store fail.
func QualSP220WrapMainTrie(adb *AccountsDB, wrap func(common.Trie) common.Trie) {
	adb.mutOp.Lock()
	defer adb.mutOp.Unlock()
	adb.mainTrie = wrap(adb.mainTrie)
}

// QualSP220WrapStagedChild wraps the staged child trie of one protected record.
func QualSP220WrapStagedChild(adb *AccountsDB, address, key []byte, wrap func(DataTrie) DataTrie) bool {
	adb.mutOp.Lock()
	defer adb.mutOp.Unlock()
	staged := adb.protectedChildren[protectedChildKey{string(address), string(key)}]
	if staged == nil {
		return false
	}
	staged.trie = wrap(staged.trie)
	return true
}
