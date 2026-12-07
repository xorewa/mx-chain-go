package state

import (
	"errors"

	"github.com/multiversx/mx-chain-core-go/core/check"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// AccountJournalEffect is an in-memory projection owned by the caller of a
// journaled account save. Callbacks run under the native journal lock; they
// must not call the account store. They must not perform persistent writes.
type AccountJournalEffect struct {
	Apply      func()
	Revert     func()
	Invalidate func()
}

// AccountJournalEffectWriter is the optional native processing-store
// capability for a journaled projection. Ordinary account saves are unchanged.
type AccountJournalEffectWriter interface {
	SaveAccountWithJournalEffect(vmcommon.AccountHandler, AccountJournalEffect) error
}

type accountJournalEffect struct {
	index       int
	effect      AccountJournalEffect
	invalidated bool
}

var errInvalidAccountJournalEffect = errors.New("invalid account journal effect")

// SaveAccountWithJournalEffect binds publication of an ephemeral projection to
// the same native journal boundary as the account save. It introduces no
// extra account journal entry or state-access collection index.
func (adb *AccountsDB) SaveAccountWithJournalEffect(account vmcommon.AccountHandler, effect AccountJournalEffect) error {
	if check.IfNil(account) || effect.Apply == nil || effect.Revert == nil || effect.Invalidate == nil {
		return errInvalidAccountJournalEffect
	}
	adb.mutOp.Lock()
	defer adb.mutOp.Unlock()

	before := len(adb.entries)
	if err := adb.saveAccount(account); err != nil {
		return err
	}
	return adb.bindAccountJournalEffect(before, effect)
}

// bindAccountJournalEffect checks the completed native save's journal index
// before publishing the side effect. The caller holds mutOp.
func (adb *AccountsDB) bindAccountJournalEffect(before int, effect AccountJournalEffect) error {
	after := len(adb.entries)
	if after <= before {
		effect.Invalidate()
		return errInvalidAccountJournalEffect
	}
	adb.journalEffects = append(adb.journalEffects, accountJournalEffect{index: after, effect: effect})
	effect.Apply()
	return nil
}

// revertJournalEffects follows a successful native journal restoration, in
// reverse save order. Snapshot zero also covers the native trie recreation
// fast path, which discards rather than replays account journal entries.
func (adb *AccountsDB) revertJournalEffects(snapshot int) {
	for i := len(adb.journalEffects) - 1; i >= 0; i-- {
		entry := adb.journalEffects[i]
		if entry.index <= snapshot {
			break
		}
		entry.effect.Revert()
		adb.journalEffects[i] = accountJournalEffect{}
		adb.journalEffects = adb.journalEffects[:i]
	}
}

// A failed restoration or commit has not proven correspondence between state
// and projection. The projection owner must re-establish it before use.
func (adb *AccountsDB) invalidateJournalEffects() {
	for i := range adb.journalEffects {
		entry := &adb.journalEffects[i]
		if !entry.invalidated {
			entry.effect.Invalidate()
			entry.invalidated = true
		}
	}
}
