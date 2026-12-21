package state

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-go/common"
)

var errRegistrationApplicationPaths = errors.New("native registration application paths unavailable")

// ReadRegistrationApplicationPaths reads the existing selected account and data
// trie path of an applied admin LEG from the actual pending account journal.
// The native registration fresh-write owner must identify the exact LEG and
// authenticate its contents; this local state read establishes neither
// registration scope, accepted execution nor finality. It cannot recreate a
// historical root, accept an arbitrary account or write/commit any state.
func (adb *AccountsDB) ReadRegistrationApplicationPaths(key []byte, maximumBytes int) ([]byte, [][]byte, [][]byte, error) {
	if adb == nil || maximumBytes <= 0 || !bytes.HasPrefix(key, []byte(common.DRWAAdminAppliedPrefix)) {
		return nil, nil, nil, errRegistrationApplicationPaths
	}
	adb.mutOp.RLock()
	defer adb.mutOp.RUnlock()
	if len(key) != len(common.DRWAAdminAppliedPrefix)+adb.hasher.Size() || len(adb.entries) == 0 ||
		adb.protectedCommitFailure != nil || adb.rollbackFailure != nil {
		return nil, nil, nil, errRegistrationApplicationPaths
	}
	root, err := adb.mainTrie.RootHash()
	if err != nil || len(root) != adb.hasher.Size() {
		return nil, nil, nil, errRegistrationApplicationPaths
	}
	accountPath, raw, err := adb.mainTrie.GetProof(core.SystemAccountAddress)
	if err != nil || len(raw) == 0 {
		return nil, nil, nil, errRegistrationApplicationPaths
	}
	account, err := adb.accountFactory.CreateAccount(core.SystemAccountAddress)
	if err != nil || check.IfNil(account) {
		return nil, nil, nil, errRegistrationApplicationPaths
	}
	user, ok := account.(UserAccountHandler)
	if !ok || adb.marshaller.Unmarshal(user, raw) != nil || !bytes.Equal(user.AddressBytes(), core.SystemAccountAddress) {
		return nil, nil, nil, errRegistrationApplicationPaths
	}
	// SaveAccount's original saveDataTrie already owns the dirty child.
	// Recreate from storage would require a prematurely committed root.
	child := adb.dataTries.Get(core.SystemAccountAddress)
	if check.IfNil(child) {
		return nil, nil, nil, errRegistrationApplicationPaths
	}
	childRoot, err := child.RootHash()
	if err != nil || len(childRoot) != adb.hasher.Size() || !bytes.Equal(childRoot, user.GetRootHash()) {
		return nil, nil, nil, errRegistrationApplicationPaths
	}
	dataPath, err := RegistrationDataTrieProof(child, adb.hasher, key)
	if err != nil {
		return nil, nil, nil, errRegistrationApplicationPaths
	}
	remaining := maximumBytes
	accountPath, err = copyRegistrationApplicationPath(accountPath, &remaining)
	if err != nil {
		return nil, nil, nil, err
	}
	dataPath, err = copyRegistrationApplicationPath(dataPath, &remaining)
	if err != nil {
		return nil, nil, nil, err
	}
	return bytes.Clone(root), accountPath, dataPath, nil
}

func copyRegistrationApplicationPath(path [][]byte, remaining *int) ([][]byte, error) {
	if len(path) == 0 {
		return nil, errRegistrationApplicationPaths
	}
	detached := make([][]byte, 0, len(path))
	for _, node := range path {
		if len(node) == 0 || len(node) > *remaining {
			return nil, errRegistrationApplicationPaths
		}
		*remaining -= len(node)
		detached = append(detached, bytes.Clone(node))
	}
	return detached, nil
}

// RegistrationDataTrieProof returns the data-trie path of a DRWA item at its
// physical key. An item written after auto-balanced data tries is stored at
// the hash of its key, a legacy item at the key itself; the item has exactly
// one of them. The order and the two keys are upstream's own data-trie proof
// read (node.GetProofDataTrie, node/node.go:1480-1486); the native
// VerifyProof checks the same two keys (trie/patriciaMerkleTrie.go:619-632).
func RegistrationDataTrieProof(dataTrie common.Trie, hasher hashing.Hasher, key []byte) ([][]byte, error) {
	if check.IfNil(dataTrie) || check.IfNil(hasher) || len(key) == 0 {
		return nil, errRegistrationApplicationPaths
	}
	var found [][]byte
	held := 0
	for _, physical := range [][]byte{hasher.Compute(string(key)), key} {
		path, value, err := dataTrie.GetProof(physical)
		if err != nil || len(path) == 0 || len(value) == 0 {
			continue
		}
		found = path
		held++
	}
	if held != 1 {
		return nil, errRegistrationApplicationPaths
	}
	return found, nil
}
