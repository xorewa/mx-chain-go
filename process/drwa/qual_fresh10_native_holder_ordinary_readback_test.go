package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// Read the genuine native ordinary source without executing a transfer or
// constructing any admission evidence. The lookup must not change balances,
// journal or root, and it must not return an account for the remote holder.
func TestQualFresh10NativeHolderOrdinarySourceReadback(t *testing.T) {
	fixture := routeOperationTransferFixture(t, core.BuiltInFunctionESDTTransfer, "source")
	before, err := fixture.store.RootHash()
	require.NoError(t, err)
	before = bytes.Clone(before)
	journal := fixture.store.JournalLen()
	sourceBefore := fixture.balance(t, fixture.source)
	destinationBefore := fixture.balance(t, fixture.destination)
	assertUnchanged := func() {
		t.Helper()
		require.Equal(t, sourceBefore, fixture.balance(t, fixture.source))
		require.Equal(t, destinationBefore, fixture.balance(t, fixture.destination))
		after, err := fixture.store.RootHash()
		require.NoError(t, err)
		require.Equal(t, before, after)
		require.Equal(t, journal, fixture.store.JournalLen())
	}
	native := fixture.operation(t)

	source, destination, err := resolveDirectFTSourceAccounts(native.accounts, fixture.input)
	require.NoError(t, err)
	require.NotNil(t, source)
	require.Equal(t, fixture.source, source.AddressBytes())
	require.Nil(t, destination)
	require.NoError(t, native.guard.finish())
	assertUnchanged()

	// A read request with no ordinary request data or with an uncreated local
	// wallet must not report a holder, create an account, or substitute another
	// account. No transfer or holder admission is called.
	unavailable := fixture.operation(t)
	source, destination, err = resolveDirectFTSourceAccounts(unavailable.accounts, nil)
	require.ErrorIs(t, err, errDirectHolderRoute)
	require.Nil(t, source)
	require.Nil(t, destination)
	assertUnchanged()
	absent := bytes.Clone(fixture.other)
	absent[0] = 7
	_, err = fixture.store.GetExistingAccount(absent)
	require.ErrorIs(t, err, state.ErrAccNotFound)
	assertUnchanged()
	request := *fixture.input
	request.CallerAddr = absent
	source, destination, err = resolveDirectFTSourceAccounts(unavailable.accounts, &request)
	require.ErrorIs(t, err, state.ErrAccNotFound)
	require.ErrorIs(t, unavailable.guard.finish(), err)
	require.Nil(t, source)
	require.Nil(t, destination)
	assertUnchanged()
	_, err = fixture.store.GetExistingAccount(absent)
	require.ErrorIs(t, err, state.ErrAccNotFound)

	require.Equal(t, sourceBefore, fixture.balance(t, fixture.source))
	require.Equal(t, destinationBefore, fixture.balance(t, fixture.destination))
	after, err := fixture.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.Equal(t, journal, fixture.store.JournalLen())
}

// Detached byte-size accounting only: the labels are illustrative data lengths,
// not native carrier content, authenticated proof or an operational resource cap.
func TestQualFresh10NativeHolderOrdinaryByteAccounting(t *testing.T) {
	remaining := 9
	require.True(t, recipientCharge(&remaining, []byte("abc"), []byte("de")))
	require.Equal(t, 4, remaining)
	require.True(t, recipientCharge(&remaining, []byte("four")))
	require.Zero(t, remaining)
	remaining = 3
	require.False(t, recipientCharge(&remaining, []byte("four")))
	require.Equal(t, 3, remaining)
}

// Ordinary value-copy ownership: the source byte slices and the independent
// detached result must not alias. Equality here says nothing about provenance.
func TestQualFresh10NativeHolderOrdinaryValueCopy(t *testing.T) {
	original := valueEffectIdentity{"fixture", []byte("one"), []byte("two"), []byte("three")}
	copyOfValue := detachNativeValueEffect(original)
	require.Equal(t, original, copyOfValue)
	require.True(t, sameNativeValueEffect(original, copyOfValue))
	copyOfValue.token[0] = 'O'
	copyOfValue.effect[0] = 'T'
	copyOfValue.commitment[0] = 'T'
	require.Equal(t, []byte("one"), original.token)
	require.Equal(t, []byte("two"), original.effect)
	require.Equal(t, []byte("three"), original.commitment)
	require.Equal(t, "fixture", copyOfValue.class)
}

func TestQualFresh10NativeHolderOrdinaryRepresentationReadback(t *testing.T) {
	require.Equal(t, []byte{0}, directFTFlag(false))
	require.Equal(t, []byte{1}, directFTFlag(true))
	zero := directFTFlag(false)
	zero[0] = 9
	require.Equal(t, []byte{0}, directFTFlag(false))

	// The accessor returns the already supplied value. It does not evaluate
	// time, finality or any holder policy.
	require.Equal(t, uint32(0), (&recipientSourceEpochFlags{}).GetCurrentEpoch())
	require.Equal(t, uint32(12), (&recipientSourceEpochFlags{epoch: 12}).GetCurrentEpoch())
}

// The interface identity methods do not execute protected owner operations.
func TestQualFresh10NativeHolderOrdinaryInterfaceIdentity(t *testing.T) {
	require.True(t, (*nativeDirectPositionContext)(nil).IsInterfaceNil())
	require.False(t, (&nativeDirectPositionContext{}).IsInterfaceNil())
	require.True(t, (*nativeRecipientSettlementGate)(nil).IsInterfaceNil())
	require.False(t, (&nativeRecipientSettlementGate{}).IsInterfaceNil())
	require.True(t, (*directHolderPayability)(nil).IsInterfaceNil())
	require.False(t, (&directHolderPayability{}).IsInterfaceNil())
	require.True(t, (*boundNativeBatchSource)(nil).IsInterfaceNil())
	require.True(t, (&boundNativeBatchSource{}).IsInterfaceNil())
}
