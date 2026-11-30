package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Contract section 6, the changed functions under 90% (Claude A's list from
// the CI-form coverage of ca41e66ef5): newSupplyNativeOperation, 23/27. Its
// four uncovered returns are measured here as not reachable with the pinned
// native constructor - evidence for the per-line proof (owner decision 114
// item 1), not a coverage substitute:
//   - L76-78 (Get fails) and L80-82 (not a supply-gated function): each of the
//     five names the switch admits is in the native container and carries
//     the DRWA supply gate;
//   - L60-62 and L83-85 (the guard observed an error during construction):
//     constructing the operation makes NO call on the account store, so the
//     guard cannot observe one - shown with a store whose every method
//     fails and counts.

// qualCICovFailingAccounts fails and counts every call that reaches it.
type qualCICovFailingAccounts struct {
	vmcommon.AccountsAdapter
	calls int
}

var errQualCICovStore = errors.New("ci-cov: the store refuses every call")

func (a *qualCICovFailingAccounts) LoadAccount([]byte) (vmcommon.AccountHandler, error) {
	a.calls++
	return nil, errQualCICovStore
}
func (a *qualCICovFailingAccounts) GetExistingAccount([]byte) (vmcommon.AccountHandler, error) {
	a.calls++
	return nil, errQualCICovStore
}
func (a *qualCICovFailingAccounts) RootHash() ([]byte, error) {
	a.calls++
	return nil, errQualCICovStore
}
func (a *qualCICovFailingAccounts) SaveAccount(vmcommon.AccountHandler) error {
	a.calls++
	return errQualCICovStore
}
func (a *qualCICovFailingAccounts) RemoveAccount([]byte) error {
	a.calls++
	return errQualCICovStore
}
func (a *qualCICovFailingAccounts) Commit() ([]byte, error) {
	a.calls++
	return nil, errQualCICovStore
}
func (a *qualCICovFailingAccounts) RevertToSnapshot(int) error {
	a.calls++
	return errQualCICovStore
}
func (a *qualCICovFailingAccounts) JournalLen() int {
	a.calls++
	return 0
}
func (a *qualCICovFailingAccounts) IsInterfaceNil() bool { return a == nil }

func TestQualCICovSupplyNativeOperationConstructionTouchesNoStore(t *testing.T) {
	names := []string{core.BuiltInFunctionESDTLocalMint, core.BuiltInFunctionESDTLocalBurn,
		core.BuiltInFunctionESDTNFTCreate, core.BuiltInFunctionESDTNFTAddQuantity, core.BuiltInFunctionESDTNFTBurn}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			f := qualSupplyOperationFixture(t, name)
			args := f.args
			failing := &qualCICovFailingAccounts{AccountsAdapter: args.Accounts}
			args.Accounts = failing
			op, err := newSupplyNativeOperation(args, name)
			require.NoError(t, err, "the native container has %s and it carries the DRWA supply gate", name)
			require.NotNil(t, op.function)
			require.Equal(t, name, op.name)
			require.Zero(t, failing.calls, "construction makes no call on the store: the guard can observe nothing")
			require.NoError(t, op.guard.first, "nothing observed")
		})
	}
	// The switch admits nothing else: another built-in name is refused before
	// any construction.
	f := qualSupplyOperationFixture(t, core.BuiltInFunctionESDTTransfer)
	_, err := newSupplyNativeOperation(f.args, core.BuiltInFunctionESDTTransfer)
	require.ErrorIs(t, err, errRouteNativeGuard)
}
