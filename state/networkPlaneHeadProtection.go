package state

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// ErrDRWANetworkPlaneHead means a classified native persistence operation
// could not preserve the reserved R2 head. No runtime owner or transition is
// admitted by Owner210; all writes to the head remain closed for now.
var ErrDRWANetworkPlaneHead = errors.New("unqualified native DRWA network-plane head operation")

// EnforceDRWANetworkPlaneHead installs the classified store's native freeze
// for the exact reserved key. It is a construction-time safety control, not
// an INITIAL latch or evidence of past enforcement. No write capability is
// issued until the actual canonical NG/own-shard owners are admitted, and no
// existing or restored unsupported runtime head is accepted.
func (adb *AccountsDB) EnforceDRWANetworkPlaneHead() error {
	adb.mutOp.Lock()
	defer adb.mutOp.Unlock()
	if adb.networkPlaneHeadProtected {
		return nil
	}
	// Installation never adopts an in-flight native account journal.
	if len(adb.entries) != 0 {
		return ErrDRWANetworkPlaneHead
	}
	if err := adb.requireFrozenNetworkPlaneMain(adb.mainTrie); err != nil {
		return err
	}
	adb.networkPlaneHeadProtected = true
	return nil
}

// VerifyDRWANetworkPlaneHeadProtection checks that this actual native store
// is under the classified persistence reservation. It is not a history
// attestation, an INITIAL receipt, a value read or a mutation capability.
func (adb *AccountsDB) VerifyDRWANetworkPlaneHeadProtection() error {
	adb.mutOp.RLock()
	defer adb.mutOp.RUnlock()
	if !adb.networkPlaneHeadProtected {
		return ErrDRWANetworkPlaneHead
	}
	return nil
}

func (adb *AccountsDB) protectedNetworkPlaneAccount(address []byte) bool {
	if !bytes.Equal(address, core.SystemAccountAddress) {
		return false
	}
	adb.mutOp.RLock()
	defer adb.mutOp.RUnlock()
	return adb.networkPlaneHeadProtected
}

// requireFrozenNetworkPlaneMain reads the actual stored native system
// account, not a caller-selected detached account or a tracker cache. Only
// the caller's existing native root restoration owner chooses this trie.
func (adb *AccountsDB) requireFrozenNetworkPlaneMain(main common.Trie) error {
	return adb.requireFrozenNetworkPlaneMainWithCache(main, nil)
}

// A live native commit may still have its actual child in the native cache.
// The cache is usable only when it rechecks against the stored account root;
// a detached/cache-only value cannot supply a different authoritative root.
func (adb *AccountsDB) requireFrozenNetworkPlaneMainWithCache(main, cached common.Trie) error {
	raw, _, err := main.Get(core.SystemAccountAddress)
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return nil
	}
	account, err := adb.accountFactory.CreateAccount(core.SystemAccountAddress)
	if err != nil {
		return err
	}
	base, ok := account.(baseAccountHandler)
	if !ok || check.IfNil(base) {
		return ErrDRWANetworkPlaneHead
	}
	if err = adb.marshaller.Unmarshal(account, raw); err != nil {
		return err
	}
	if !bytes.Equal(account.AddressBytes(), core.SystemAccountAddress) {
		return ErrDRWANetworkPlaneHead
	}
	return adb.requireFrozenNetworkPlaneRoot(main, base.GetRootHash(), cached)
}

// requireFrozenNetworkPlaneRoot checks the exact native child identified by
// the stored account. For a live uncommitted save its existing native cache
// may supply the same root; an unrelated cache cannot substitute for it.
func (adb *AccountsDB) requireFrozenNetworkPlaneRoot(main common.Trie, root []byte, cached common.Trie) error {
	if common.IsEmptyTrie(root) {
		return nil
	}
	if !check.IfNil(cached) {
		actual, err := cached.RootHash()
		if err != nil {
			return err
		}
		if bytes.Equal(actual, root) {
			return adb.requireFrozenNetworkPlaneTrie(cached)
		}
	}
	tr, err := main.Recreate(holders.NewDefaultRootHashesHolder(root))
	if err != nil {
		return err
	}
	if check.IfNil(tr) {
		return ErrDRWANetworkPlaneHead
	}
	actual, err := tr.RootHash()
	if err != nil {
		return err
	}
	if !bytes.Equal(actual, root) {
		return ErrDRWANetworkPlaneHead
	}
	return adb.requireFrozenNetworkPlaneTrie(tr)
}

// The native tracker supports both legacy raw and auto-balanced hashed data
// keys. In the present frozen phase neither physical coordinate may hold a
// record, regardless of the leaf version. This is a mutation guard, not an
// authenticated INITIAL nonmembership or a semantic plane decoder.
func (adb *AccountsDB) requireFrozenNetworkPlaneTrie(tr common.Trie) error {
	key := []byte(common.DRWANetworkPlaneHeadKey)
	for _, physical := range [][]byte{key, adb.hasher.Compute(string(key))} {
		held, _, err := tr.Get(physical)
		if err != nil {
			return err
		}
		if len(held) != 0 {
			return ErrDRWANetworkPlaneHead
		}
	}
	return nil
}

// frozenNetworkPlaneWriteKeys are the system-account keys no write may touch
// once the freeze is installed: the reserved head, and the INITIAL minimum
// genesis inventory (R-8 M1 premise: every committed metachain state after
// genesis keeps the genesis minimum). Only the head must also stay absent.
var frozenNetworkPlaneWriteKeys = []string{
	common.DRWANetworkPlaneHeadKey,
	common.DRWAGenesisPlaneStateKey,
	common.DRWAMinimumProfileKey,
	common.DRWAMaxEverRegulatedTokensKey,
	common.DRWARegistryProofBytesKey,
}

// verifyFrozenNetworkPlaneAccount runs under the native account store lock,
// before journalization or dirty-data writes. Both the persisted root and
// the account's actual pending tracker are checked. Other system-account
// items continue through the existing native writer, never a second store.
func (adb *AccountsDB) verifyFrozenNetworkPlaneAccount(old, next vmcommon.AccountHandler) error {
	if !check.IfNil(old) {
		prior, ok := old.(baseAccountHandler)
		if !ok || check.IfNil(prior) {
			return ErrDRWANetworkPlaneHead
		}
		cached := adb.dataTries.Get(core.SystemAccountAddress)
		if err := adb.requireFrozenNetworkPlaneRoot(adb.mainTrie, prior.GetRootHash(), cached); err != nil {
			return err
		}
	}
	account, ok := next.(interface {
		baseAccountHandler
		HasDirtyDataKey([]byte) (bool, bool)
	})
	if !ok || check.IfNil(account) {
		return ErrDRWANetworkPlaneHead
	}
	for _, frozen := range frozenNetworkPlaneWriteKeys {
		key := []byte(frozen)
		for _, physical := range [][]byte{key, adb.hasher.Compute(string(key))} {
			dirty, qualified := account.HasDirtyDataKey(physical)
			if !qualified || dirty {
				return ErrDRWANetworkPlaneHead
			}
		}
	}
	var dataTrie common.Trie
	if !check.IfNil(account.DataTrie()) {
		dataTrie, ok = account.DataTrie().(common.Trie)
		if !ok || check.IfNil(dataTrie) {
			return ErrDRWANetworkPlaneHead
		}
		// This is the trie SaveDirtyData actually mutates, even if the
		// account's separately stored root refers to another trie.
		if err := adb.requireFrozenNetworkPlaneTrie(dataTrie); err != nil {
			return err
		}
	}
	return adb.requireFrozenNetworkPlaneRoot(adb.mainTrie, account.GetRootHash(), dataTrie)
}
