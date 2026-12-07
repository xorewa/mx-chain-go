package drwa

import (
	"sync"

	"github.com/multiversx/mx-chain-go/state"
)

// shardRegistryOverlay is one execution's journal-owned local membership.
// Its lock is independent of the registry lifecycle lock: native journal
// callbacks never enter the account store or acquire the lifecycle lock.
type shardRegistryOverlay struct {
	mu      sync.RWMutex
	members map[string]struct{}
	invalid bool
}

func newShardRegistryOverlay() *shardRegistryOverlay {
	return &shardRegistryOverlay{}
}

func (o *shardRegistryOverlay) classify(committed map[string]struct{}, member string) (bool, error) {
	o.mu.RLock()
	defer o.mu.RUnlock()
	if o.invalid {
		return false, ErrClassificationUnresolved
	}
	if _, ok := committed[member]; ok {
		return true, nil
	}
	_, ok := o.members[member]
	return ok, nil
}

func (o *shardRegistryOverlay) isValid() bool {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return !o.invalid
}

func (o *shardRegistryOverlay) snapshot() (map[string]struct{}, bool) {
	o.mu.RLock()
	defer o.mu.RUnlock()
	if o.invalid {
		return nil, false
	}
	if len(o.members) == 0 {
		return nil, true
	}
	members := make(map[string]struct{}, len(o.members))
	for member := range o.members {
		members[member] = struct{}{}
	}
	return members, true
}

func (o *shardRegistryOverlay) effect(member string) state.AccountJournalEffect {
	return state.AccountJournalEffect{
		Apply: func() {
			o.mu.Lock()
			defer o.mu.Unlock()
			if o.members == nil {
				o.members = make(map[string]struct{})
			}
			o.members[member] = struct{}{}
		},
		Revert: func() {
			o.mu.Lock()
			defer o.mu.Unlock()
			delete(o.members, member)
		},
		Invalidate: func() {
			o.mu.Lock()
			defer o.mu.Unlock()
			o.invalid = true
		},
	}
}
