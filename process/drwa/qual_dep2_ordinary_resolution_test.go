package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// Only native local account reads with ordinary token balances. No transfer,
// original authentication, result publication or authority is supplied.
func TestDep2OrdinaryNativeValueAccountResolution(t *testing.T) {
	f := routeOperationTransferFixture(t, core.BuiltInFunctionMultiESDTNFTTransfer, "sender")
	t.Cleanup(func() { require.NoError(t, f.store.Close()) })
	before, journal := qualSP224State(t, f.store)
	before = bytes.Clone(before)
	unchanged := func() {
		t.Helper()
		after, at := qualSP224State(t, f.store)
		require.Equal(t, before, after)
		require.Equal(t, journal, at)
	}
	from, to, err := resolveOriginalNativeValueAccounts(f.store, f.input)
	require.ErrorIs(t, err, errRouteNativeGuard)
	require.Nil(t, from)
	require.Nil(t, to)
	unchanged()
	guard, accounts, err := newRouteNativeGuard(f.store)
	require.NoError(t, err)
	from, to, err = resolveOriginalNativeValueAccounts(accounts, f.input)
	require.NoError(t, err)
	require.Same(t, from, to)
	require.Equal(t, f.source, from.AddressBytes())
	require.Equal(t, big.NewInt(100), f.balance(t, f.source))
	require.Equal(t, big.NewInt(20), f.balance(t, f.destination))
	require.NoError(t, guard.finish())
	after, afterJournal := qualSP224State(t, f.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
}

func TestDep2OrdinaryNativeAccountResolutionUnavailable(t *testing.T) {
	// An account not yet present in the isolated ordinary store is not
	// materialized by either read-only resolution method.
	for _, recipient := range []bool{false, true} {
		name := "original"
		if recipient {
			name = "recipient"
		}
		t.Run(name, func(t *testing.T) {
			f := routeOperationFixture(t)
			t.Cleanup(func() { require.NoError(t, f.store.Close()) })
			missing := bytes.Repeat([]byte{0x63}, 32)
			missing[31] = 1
			before, journal := qualSP224State(t, f.store)
			before = bytes.Clone(before)
			unchanged := func() {
				t.Helper()
				after, at := qualSP224State(t, f.store)
				require.Equal(t, before, after)
				require.Equal(t, journal, at)
			}
			_, err := f.store.GetExistingAccount(missing)
			require.ErrorIs(t, err, state.ErrAccNotFound)
			unchanged()
			guard, accounts, err := newRouteNativeGuard(f.store)
			require.NoError(t, err)
			if recipient {
				f.input.RecipientAddr = missing
				from, to, err := resolveDirectFTRecipientAccounts(f.store, f.input)
				require.ErrorIs(t, err, errDirectHolderRoute)
				require.Nil(t, from)
				require.Nil(t, to)
				unchanged()
				from, to, err = resolveDirectFTRecipientAccounts(accounts, f.input)
				require.ErrorIs(t, err, state.ErrAccNotFound)
				require.Nil(t, from)
				require.Nil(t, to)
				unchanged()
			} else {
				f.input.Function = core.BuiltInFunctionMultiESDTNFTTransfer
				f.input.CallerAddr, f.input.RecipientAddr = missing, missing
				from, to, err := resolveOriginalNativeValueAccounts(accounts, f.input)
				require.ErrorIs(t, err, state.ErrAccNotFound)
				require.Nil(t, from)
				require.Nil(t, to)
				unchanged()
			}
			require.ErrorIs(t, guard.finish(), state.ErrAccNotFound)
			unchanged()
			_, err = f.store.GetExistingAccount(missing)
			require.ErrorIs(t, err, state.ErrAccNotFound)
			unchanged()
			after, afterJournal := qualSP224State(t, f.store)
			require.Equal(t, before, after)
			require.Equal(t, journal, afterJournal)
		})
	}
}
