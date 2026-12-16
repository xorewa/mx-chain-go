//go:build drwa_op02_qualification

package processing

import (
	"bytes"
	"fmt"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/accounts"
)

type op02ColdTrieProof struct {
	Root, ChildRoot, PhysicalKey []byte
	Account, Data                [][]byte
}

// op02ColdPortableProof collects a portable native proof only after the full
// INITIAL predicate has accepted the selected history. Both paths are rooted
// in the same authenticated genesis root and are independently verified.
func op02ColdPortableProof(db *state.AccountsDB, mar marshal.Marshalizer, hash hashing.Hasher,
	root, key []byte, maxBytes int) (op02ColdTrieProof, error) {
	var none op02ColdTrieProof
	if db == nil || check.IfNil(mar) || check.IfNil(hash) || len(root) != hash.Size() || len(key) == 0 || maxBytes <= 0 {
		return none, errOP02ColdCopy
	}
	main, err := db.GetTrie(root)
	if err != nil || check.IfNil(main) {
		return none, fmt.Errorf("main reopen: %w", errOP02ColdCopy)
	}
	actual, err := main.RootHash()
	if err != nil || !bytes.Equal(actual, root) {
		return none, fmt.Errorf("main root: %w", errOP02ColdCopy)
	}
	accountPath, raw, err := main.GetProof(core.SystemAccountAddress)
	if err != nil || len(raw) == 0 {
		return none, fmt.Errorf("main proof: %w", errOP02ColdCopy)
	}
	valid, err := main.VerifyProof(root, core.SystemAccountAddress, accountPath)
	if err != nil || !valid {
		return none, fmt.Errorf("main verify: %w", errOP02ColdCopy)
	}
	var account accounts.UserAccountData
	if mar.Unmarshal(&account, raw) != nil ||
		!bytes.Equal(account.Address, core.SystemAccountAddress) || len(account.RootHash) != len(root) {
		return none, fmt.Errorf("account decode: %w", errOP02ColdCopy)
	}
	child, err := main.Recreate(holders.NewDefaultRootHashesHolder(account.RootHash))
	if err != nil || check.IfNil(child) {
		return none, fmt.Errorf("child recreate: %w", errOP02ColdCopy)
	}
	childRoot, err := child.RootHash()
	if err != nil || !bytes.Equal(childRoot, account.RootHash) {
		return none, fmt.Errorf("child root: %w", errOP02ColdCopy)
	}
	proof := op02ColdTrieProof{Root: bytes.Clone(root), ChildRoot: bytes.Clone(childRoot), Account: accountPath}
	for _, physical := range [][]byte{key, hash.Compute(string(key))} {
		path, value, e := child.GetProof(physical)
		if e != nil {
			continue
		}
		if len(value) == 0 {
			continue
		}
		valid, e = child.VerifyProof(childRoot, physical, path)
		if e != nil || !valid || len(proof.PhysicalKey) != 0 {
			return none, fmt.Errorf("child verify proof: %w", errOP02ColdCopy)
		}
		proof.PhysicalKey, proof.Data = bytes.Clone(physical), path
	}
	if len(proof.PhysicalKey) == 0 {
		return none, fmt.Errorf("no physical key: %w", errOP02ColdCopy)
	}
	remaining := maxBytes
	for _, path := range [][][]byte{proof.Account, proof.Data} {
		for _, node := range path {
			if len(node) == 0 || len(node) > remaining {
				return none, fmt.Errorf("proof bounds: %w", errOP02ColdCopy)
			}
			remaining -= len(node)
		}
	}
	return proof, nil
}
