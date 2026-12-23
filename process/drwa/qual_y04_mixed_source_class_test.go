package drwa

import (
	"bytes"
	"errors"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
	"math/big"
	"testing"
)

// SYNTHETIC-FIXTURE: independent review of two simultaneous unavailable sources.
func TestY04LocalHeaderDominatesPendingProjection(t *testing.T) {
	qualNativeDirectHolderOwnerRefusesUnavailable(t, false, false, qualValueRemoteFTDestination, false,
		func(owner *NativeDirectHolderOwner, tx *nativeTx.Transaction) {
			headerCause := errors.New("synthetic local header unavailable")
			projectionCause := errors.New("synthetic projection pending")
			candidate := *owner
			candidate.args.Classifier = NewShardClassification(y04UnresolvedClassSource{err: errors.Join(ErrClassificationUnresolved, vm.DRWAWorkPending(projectionCause))})
			setup := *owner.args.Setup
			setup.source = sp238HIssued{err: vm.DRWALocalRecordFault("synthetic header", headerCause)}
			candidate.args.Setup = &setup
			scr := &smartContractResult.SmartContractResult{SndAddr: bytes.Clone(tx.SndAddr), RcvAddr: bytes.Clone(tx.RcvAddr), Value: new(big.Int), Data: bytes.Clone(tx.Data)}
			root, err := setup.args.Accounts.RootHash()
			require.NoError(t, err)
			journal := setup.args.Accounts.JournalLen()
			claimed, got := candidate.CheckIncomingValueSCR(scr, nil)
			require.True(t, claimed)
			require.ErrorIs(t, got, headerCause)
			require.ErrorIs(t, got, projectionCause)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(got), "local header unavailability must stop, even when projection is pending")
			require.ErrorIs(t, got, vm.ErrDRWAExecution)
			require.NotErrorIs(t, got, vm.ErrDRWANativeWorkPending)
			after, err := setup.args.Accounts.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after)
			require.Equal(t, journal, setup.args.Accounts.JournalLen())
		})
}

func TestY04IncomingSourceJoinGivesLocalFaultPriority(t *testing.T) {
	localCause := errors.New("synthetic local source failed")
	pendingCause := errors.New("synthetic pending source")
	local := vm.DRWALocalRecordFault("synthetic local source", localCause)
	pending := vm.DRWAWorkPending(pendingCause)
	for _, sources := range [][2]error{{local, pending}, {pending, local}} {
		got := joinIncomingNativeSources(sources[0], sources[1])
		require.ErrorIs(t, got, localCause)
		require.ErrorIs(t, got, pendingCause)
		require.Contains(t, got.Error(), pendingCause.Error(), "the suppressed retry marker must not suppress its diagnostic cause")
		require.ErrorIs(t, got, vm.ErrDRWAExecution)
		require.NotErrorIs(t, got, vm.ErrDRWANativeWorkPending)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(got))
	}
	got := joinIncomingNativeSources(pending, ErrClassificationUnresolved)
	require.ErrorIs(t, got, pendingCause)
	require.ErrorIs(t, got, vm.ErrDRWANativeWorkPending)
	require.Equal(t, vm.DRWAPending, vm.ClassOfDRWAError(got))
}
