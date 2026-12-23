package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// activationPreflightReads shares only native, read-only observations within
// one activation's preflight. The same system account and unchanged native
// root/journal stamp are required before each independent budget owner's
// calculation and after the entire preflight. It carries neither an admission
// result nor a write permission and is never used by a native writer.
type activationPreflightReads struct {
	store  state.AccountsAdapter
	stamp  currentLocalStamp
	values map[string][]byte
}

func newActivationPreflightReads(store state.AccountsAdapter) (*activationPreflightReads, error) {
	root, err := store.RootHash()
	if err != nil {
		return nil, vm.DRWALocalRecordFault("activation preflight root", err)
	}
	if len(root) == 0 {
		// No reusable native stamp: retain independent actual account reads.
		return nil, nil
	}
	return &activationPreflightReads{store: store, stamp: currentLocalStamp{root: bytes.Clone(root), journal: store.JournalLen()}, values: make(map[string][]byte)}, nil
}

func (v *activationPreflightReads) unchanged() error {
	if v == nil {
		return nil
	}
	root, err := v.store.RootHash()
	if err != nil {
		return vm.DRWALocalRecordFault("activation preflight root recheck", err)
	}
	if !v.stamp.equal(currentLocalStamp{root: root, journal: v.store.JournalLen()}) {
		return ErrActivationIngress
	}
	return nil
}

// readFor never accepts a caller-supplied value or a different owner's store.
// Every first read is still made through that owner's actual native account.
func (v *activationPreflightReads) readFor(codec *registrationRecords, account state.UserAccountHandler) (retainedRead, error) {
	native := accountRetainedRead(account)
	if v == nil {
		return native, nil
	}
	if codec.state.accounts != v.store || !bytes.Equal(account.AddressBytes(), core.SystemAccountAddress) {
		return nil, ErrActivationIngress
	}
	if err := v.unchanged(); err != nil {
		return nil, err
	}
	return func(key []byte) ([]byte, error) {
		identity := string(key)
		if value, found := v.values[identity]; found {
			return bytes.Clone(value), nil
		}
		value, err := native(key)
		if err != nil {
			return nil, vm.DRWALocalRecordFault("activation preflight account item", err)
		}
		v.values[identity] = bytes.Clone(value)
		return bytes.Clone(value), nil
	}, nil
}
