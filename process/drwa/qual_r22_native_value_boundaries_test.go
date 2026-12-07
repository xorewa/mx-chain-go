package drwa

import (
	"bytes"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// A normal signed original reaches the real selector and native owner.
// Ordinary envelopes are not selected, and signature-only authentication
// does not create native source authority. The existing fixture subsequently
// runs its complete paid native refusal and checks unchanged token balances.
func TestQualR22NativeValueSelectionOrdinaryAndUnavailable(t *testing.T) {
	for _, relay := range []bool{false, true} {
		t.Run(fmt.Sprint("relay-", relay), func(t *testing.T) {
			qualNativeDirectHolderOwnerRefusesUnavailable(t, false, relay, qualValueRemoteFTSource, false, func(owner *NativeDirectHolderOwner, tx *nativeTx.Transaction) {
				selected, err := owner.selectedOriginal(tx)
				require.NoError(t, err)
				require.Equal(t, tx.RcvAddr, selected.destination)
				require.Equal(t, core.BuiltInFunctionESDTTransfer, selected.function)
				ordinary := *tx
				ordinary.Data = []byte(fmt.Sprintf("ESDTTransfer@%x@01", []byte("ORDINARY-abcdef")))
				require.False(t, owner.SelectOriginal(&ordinary))
				ordinary.Data = nil
				ordinary.Value = big.NewInt(1)
				require.False(t, owner.SelectOriginal(&ordinary))
				require.False(t, owner.SelectOriginal(nil))

				// The same native hook's EOA payability decision is preserved
				// when used for the actual selected source and recipient.
				payable := &directHolderPayability{native: owner.args.Payable, sender: tx.SndAddr, recipient: tx.RcvAddr}
				want, wantErr := owner.args.Payable.IsPayable(tx.SndAddr, tx.RcvAddr)
				got, e := payable.IsPayable(tx.SndAddr, tx.RcvAddr)
				require.Equal(t, want, got)
				require.Equal(t, wantErr, e)
				require.False(t, payable.IsInterfaceNil())
				var unavailable *directHolderPayability
				require.True(t, unavailable.IsInterfaceNil())
				got, e = unavailable.IsPayable(tx.SndAddr, tx.RcvAddr)
				require.False(t, got)
				require.ErrorIs(t, e, errDirectHolderRoute)

				auth, e := nativeValidation.AuthenticateLeaseOriginal(owner.args.Source, tx)
				require.NoError(t, e)
				require.Nil(t, auth.NativeSourceAuthorization())
				input := &vmcommon.ContractCallInput{Function: selected.function, RecipientAddr: bytes.Clone(tx.RcvAddr),
					VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(tx.SndAddr), Arguments: cloneFields(selected.arguments), CallValue: big.NewInt(0),
						GasPrice: tx.GasPrice, GasProvided: tx.GasLimit, RelayerAddr: bytes.Clone(tx.RelayerAddr), CurrentTxHash: auth.Hash(), OriginalTxHash: auth.Hash(), PrevTxHash: auth.Hash()}}
				require.True(t, sameNativeOriginalRelayer(tx, input, auth))
				require.False(t, sameNativeOriginalRelayer(tx, input, nil))
				// Signature-only observation cannot substitute for native
				// source admission, even with the genuine signed original.
				output, e := owner.ExecuteOriginal(tx, auth, input)
				require.Nil(t, output)
				require.ErrorIs(t, e, vm.ErrDRWADirectHolderRefused)
				unavailableArgs := owner.args
				unavailableArgs.Payable = nil
				noOwner, e := NewNativeDirectHolderOwner(unavailableArgs)
				require.Nil(t, noOwner)
				require.ErrorIs(t, e, errDirectHolderRoute)

				// Neither a successful classifier lookup nor a signed
				// original installs a source carrier. Test the native
				// accounting boundaries with no source owner or funding.
				refusing := &sp247Host{t: t, checkErr: sp247Unavailable, finishErr: sp247Unavailable}
				batch := orderedBatch{token: selected.token, source: tx.SndAddr, destination: tx.RcvAddr}
				bound := &boundNativeBatchSource{
					orderedBatchSourceHost:      refusing,
					classifier:                  owner.args.Classifier,
					nativeValueSourceAccounting: nativeValueSourceAccounting{token: selected.token, source: tx.SndAddr, destination: tx.RcvAddr},
				}
				require.False(t, bound.IsInterfaceNil())
				classified, e := bound.ClassifyToken([]byte("ORDINARY-abcdef"))
				require.NoError(t, e)
				require.False(t, classified)
				require.ErrorIs(t, bound.CheckBatch(batch), sp247Unavailable)
				differentBatch := batch
				differentBatch.destination = bytes.Clone(tx.SndAddr)
				require.ErrorIs(t, bound.CheckBatch(differentBatch), errOrderedBatch)
				require.Equal(t, batch.destination, refusing.plan.destination)
				require.ErrorIs(t, bound.FinishSourceBatch(batch, nil), sp247Unavailable)
				require.Equal(t, 1, refusing.finishes)
				bound.remote = true
				require.False(t, bound.readyToReserve())
				require.ErrorIs(t, bound.ReserveSourceBatch(batch), errOrderedBatch)
				require.ErrorIs(t, bound.FinishSourceBatch(batch, nil), errOrderedBatch)
				require.Zero(t, refusing.reservations)
				require.Equal(t, 1, refusing.finishes)
				require.ErrorIs(t, bound.verifyOpen(), errOrderedBatch)
				require.ErrorIs(t, bound.recordPendingSourceReceipt(nil, nil, selected.header), errOrderedBatch)
				require.Nil(t, bound.identity)
				require.Nil(t, bound.reservation)

				// Routing class matching alone never establishes a
				// current role, source receipt, or retained funding.
				gate := &nativeDirectFTSourceGate{
					binding:    positionTransferBinding{token: selected.token},
					accounting: &bound.nativeValueSourceAccounting,
					quantity:   big.NewInt(4),
				}
				isSelected, e := gate.Classify(core.BuiltInFunctionESDTTransfer, [][]byte{selected.token})
				require.NoError(t, e)
				require.True(t, isSelected)
				isSelected, e = gate.Classify(core.BuiltInFunctionESDTTransfer, [][]byte{[]byte("ORDINARY-abcdef")})
				require.ErrorIs(t, e, errDirectHolderRoute)
				require.False(t, isSelected)
				require.ErrorIs(t, gate.reserve(), errDirectHolderRoute)
				require.ErrorIs(t, gate.persistRecord(nil, nil), errDirectHolderRoute)
				require.Nil(t, gate.identity)
				require.Empty(t, gate.record)
			})
		})
	}
}

// Source account resolution is not admission. It resolves the existing
// ordinary source without loading or creating the remote recipient.
func TestQualR22NativeDirectFTSourceOrdinaryAccountResolution(t *testing.T) {
	f := routeOperationTransferFixture(t, core.BuiltInFunctionESDTTransfer, "source")
	root, e := f.store.RootHash()
	require.NoError(t, e)
	journal := f.store.JournalLen()
	balance := f.balance(t, f.source)
	op := f.operation(t)
	sender, receiver, e := resolveDirectFTSourceAccounts(op.accounts, f.input)
	require.NoError(t, e)
	require.NotNil(t, sender)
	require.Equal(t, f.source, sender.AddressBytes())
	require.Nil(t, receiver)
	require.NoError(t, op.guard.finish())
	unavailable := f.operation(t)
	missing := *f.input
	missing.CallerAddr = bytes.Clone(f.source)
	missing.CallerAddr[0] ^= 0x80
	_, e = f.store.GetExistingAccount(missing.CallerAddr)
	require.ErrorIs(t, e, state.ErrAccNotFound)
	sender, receiver, e = resolveDirectFTSourceAccounts(unavailable.accounts, &missing)
	require.Error(t, e)
	require.Nil(t, sender)
	require.Nil(t, receiver)
	require.ErrorIs(t, unavailable.guard.finish(), e)
	_, e = f.store.GetExistingAccount(missing.CallerAddr)
	require.ErrorIs(t, e, state.ErrAccNotFound)
	sender, receiver, e = resolveDirectFTSourceAccounts(op.accounts, nil)
	require.ErrorIs(t, e, errDirectHolderRoute)
	require.Nil(t, sender)
	require.Nil(t, receiver)
	after, e := f.store.RootHash()
	require.NoError(t, e)
	require.Equal(t, root, after)
	require.Equal(t, journal, f.store.JournalLen())
	require.Equal(t, balance, f.balance(t, f.source))
}

// These are value comparisons, not authorizations. A detached value must
// preserve each identity field without sharing mutable storage.
func TestQualR22NativeValueEffectDetachedIdentity(t *testing.T) {
	original := valueEffectIdentity{class: "DIRECT_TRANSFER", token: []byte("ordinary"), effect: []byte("effect"), commitment: []byte("commitment")}
	detached := detachNativeValueEffect(original)
	require.True(t, sameNativeValueEffect(original, detached))
	for _, change := range []func(*valueEffectIdentity){
		func(v *valueEffectIdentity) { v.class = "other" },
		func(v *valueEffectIdentity) { v.token[0] = 'x' },
		func(v *valueEffectIdentity) { v.effect[0] = 'x' },
		func(v *valueEffectIdentity) { v.commitment[0] = 'x' },
	} {
		copy := detachNativeValueEffect(original)
		change(&copy)
		require.False(t, sameNativeValueEffect(original, copy))
		require.Equal(t, detached, original)
	}
}

// The pointer is a local read, never admission. A missing or corrupt retained
// pointer must not be mistaken for a current CEB. Use the existing decoder
// fixture, which deliberately does not install an admitted profile.
func TestQualR22NativeCurrentPointerUnavailable(t *testing.T) {
	f := qualCurrentLocalNew(t)
	for _, row := range []struct {
		name  string
		value []byte
	}{
		{"absent", nil},
		{"storage damage", []byte("unreadable")},
		{"unset epoch", qualRecordFrame(make([]byte, 8), f.hash)},
	} {
		t.Run(row.name, func(t *testing.T) {
			qualRecordPut(t, f.store, f.pointerKey, row.value)
			root, e := f.store.RootHash()
			require.NoError(t, e)
			journal := f.store.JournalLen()
			epoch, hash, e := currentNativeValueBindingFromDependencies(f.r, f.token)
			require.Error(t, e)
			require.Zero(t, epoch)
			require.Nil(t, hash)
			after, e := f.store.RootHash()
			require.NoError(t, e)
			require.Equal(t, root, after)
			require.Equal(t, journal, f.store.JournalLen())
		})
	}
	epoch, hash, e := currentNativeValueBindingFromDependencies(nil, f.token)
	require.ErrorIs(t, e, errCurrentLifecycle)
	require.Zero(t, epoch)
	require.Nil(t, hash)
	epoch, hash, e = currentNativeValueBindingFromDependencies(f.r, make([]byte, f.r.codec.maxBytes+1))
	require.ErrorIs(t, e, errInvalidRegistrationRecord)
	require.Zero(t, epoch)
	require.Nil(t, hash)
}
