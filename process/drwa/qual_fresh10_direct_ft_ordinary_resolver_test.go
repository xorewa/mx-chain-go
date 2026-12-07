package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Both native account loaders have a read-only account resolution role. The
// ordinary wallet fixtures contain native fungible and semi-fungible balances;
// no original admission, protected credit, completion or settlement is called.
func TestQualFresh10DirectFTOrdinaryResolverReadback(t *testing.T) {
	type loadAccounts func(vmcommon.AccountsAdapter, *vmcommon.ContractCallInput) (vmcommon.UserAccountHandler, vmcommon.UserAccountHandler, error)
	for _, tc := range []struct {
		name, function, side string
		load                 loadAccounts
		selfCall             bool
	}{
		{"multi transfer local self-call", core.BuiltInFunctionMultiESDTNFTTransfer, "source", resolveOriginalNativeValueAccounts, true},
		{"fungible local recipient", core.BuiltInFunctionESDTTransfer, "receiver", resolveDirectFTRecipientAccounts, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := routeOperationTransferFixture(t, tc.function, tc.side)
			root, err := f.store.RootHash()
			require.NoError(t, err)
			root = bytes.Clone(root)
			journal := f.store.JournalLen()
			sourceFT, destinationFT := f.balance(t, f.source), f.balance(t, f.destination)
			sourceSFT, destinationSFT := f.sftBalance(t, f.source), f.sftBalance(t, f.destination)

			op := f.operation(t)
			s, d, err := tc.load(op.accounts, f.input)
			require.NoError(t, err)
			require.NotNil(t, d)
			if tc.selfCall {
				require.NotNil(t, s)
				require.Equal(t, f.source, s.AddressBytes())
				require.Same(t, s, d)
			} else {
				require.Nil(t, s)
				require.Equal(t, f.destination, d.AddressBytes())
			}
			require.NoError(t, op.guard.finish())

			// An unavailable ordinary account must not be substituted or
			// created. Its read failure must remain a failure on closure.
			unavailable := f.operation(t)
			s, d, err = tc.load(unavailable.accounts, nil)
			require.Error(t, err)
			require.Nil(t, s)
			require.Nil(t, d)
			absent := bytes.Clone(f.destination)
			if tc.selfCall {
				absent = bytes.Clone(f.source)
			}
			absent[0] = 7
			_, err = f.store.GetExistingAccount(absent)
			require.Error(t, err)

			r := *f.input
			r.RecipientAddr = absent
			if tc.selfCall {
				r.CallerAddr = absent
			}
			s, d, err = tc.load(unavailable.accounts, &r)
			require.Error(t, err)
			require.ErrorIs(t, unavailable.guard.finish(), err)
			require.Nil(t, s)
			require.Nil(t, d)
			_, err = f.store.GetExistingAccount(absent)
			require.Error(t, err)

			require.Equal(t, sourceFT, f.balance(t, f.source))
			require.Equal(t, destinationFT, f.balance(t, f.destination))
			require.Equal(t, sourceSFT, f.sftBalance(t, f.source))
			require.Equal(t, destinationSFT, f.sftBalance(t, f.destination))
			after, err := f.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after)
			require.Equal(t, journal, f.store.JournalLen())
		})
	}
}
