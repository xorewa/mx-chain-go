package drwa

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

type y04UnresolvedClassSource struct{ err error }

func (s y04UnresolvedClassSource) ClassifyToken([]byte) (bool, error) { return false, s.err }
func (s y04UnresolvedClassSource) IsInterfaceNil() bool               { return false }

type y04ProtectedClassSource struct{}

func (y04ProtectedClassSource) ClassifyToken([]byte) (bool, error) { return true, nil }
func (y04ProtectedClassSource) IsInterfaceNil() bool               { return false }

// An absent builtin or header cannot make a classified registry fault look
// ordinary. The ordinary startup fallback is limited to the bare unresolved
// projection; pending and local causes retain their class at the SCR selector.
func TestY04UnresolvedProjectionKeepsClassAtNativeFallback(t *testing.T) {
	qualNativeDirectHolderOwnerRefusesUnavailable(t, false, false, qualValueRemoteFTDestination, false,
		func(owner *NativeDirectHolderOwner, tx *nativeTx.Transaction) {
			accounts := owner.args.Setup.args.Accounts
			root, err := accounts.RootHash()
			require.NoError(t, err)
			journal := accounts.JournalLen()
			scr := &smartContractResult.SmartContractResult{SndAddr: bytes.Clone(tx.SndAddr), RcvAddr: bytes.Clone(tx.RcvAddr),
				Value: new(big.Int), Data: bytes.Clone(tx.Data)}
			for _, tc := range []struct {
				name  string
				wrap  func(error) error
				class vm.DRWAErrorClass
			}{
				{"deterministic", func(e error) error { return e }, vm.DRWADeterministic},
				{"pending", vm.DRWAWorkPending, vm.DRWAPending},
				{"node-local", func(e error) error { return vm.DRWALocalRecordFault("test registry projection unavailable", e) }, vm.DRWANodeLocal},
			} {
				t.Run(tc.name, func(t *testing.T) {
					cause := errors.New("test registry projection cause")
					classified := errors.Join(ErrClassificationUnresolved, tc.wrap(cause))
					candidate := *owner
					candidate.args.Classifier = NewShardClassification(y04UnresolvedClassSource{err: classified})
					candidate.args.NativeContainer = &dep2Round25UnavailableBuiltins{BuiltInFunctionContainer: owner.args.NativeContainer}
					_, selectedErr := candidate.selectedOriginal(tx)
					claimed, scrErr := candidate.CheckIncomingValueSCR(scr, nil)
					if tc.class == vm.DRWADeterministic {
						require.ErrorIs(t, selectedErr, errDirectHolderRoute)
						require.False(t, claimed)
						require.NoError(t, scrErr)
					} else {
						require.ErrorIs(t, selectedErr, cause)
						require.Equal(t, tc.class, vm.ClassOfDRWAError(selectedErr))
						require.True(t, claimed)
						require.ErrorIs(t, scrErr, cause)
						require.Equal(t, tc.class, vm.ClassOfDRWAError(scrErr))
					}
					// The header-unavailable selector follows the same rule.
					setup := *owner.args.Setup
					setup.source = sp238HIssued{err: ErrInactiveHeaderTime}
					candidate.args.Setup = &setup
					claimed, scrErr = candidate.CheckIncomingValueSCR(scr, nil)
					if tc.class == vm.DRWADeterministic {
						require.False(t, claimed)
						require.NoError(t, scrErr)
					} else {
						require.True(t, claimed)
						require.ErrorIs(t, scrErr, cause)
						require.Equal(t, tc.class, vm.ClassOfDRWAError(scrErr))
					}
					after, e := accounts.RootHash()
					require.NoError(t, e)
					require.Equal(t, root, after)
					require.Equal(t, journal, accounts.JournalLen())
				})
			}
			headerCause := errors.New("test local evaluated-header read unavailable")
			candidate := *owner
			candidate.args.Classifier = NewShardClassification(y04UnresolvedClassSource{err: ErrClassificationUnresolved})
			setup := *owner.args.Setup
			setup.source = sp238HIssued{err: errors.Join(ErrInactiveHeaderTime,
				vm.DRWALocalRecordFault("test evaluated header unavailable", headerCause))}
			candidate.args.Setup = &setup
			claimed, got := candidate.CheckIncomingValueSCR(scr, nil)
			require.True(t, claimed)
			require.ErrorIs(t, got, headerCause)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(got))
		})
}

func TestY04ProtectedBuiltinLookupKeepsPendingClass(t *testing.T) {
	qualNativeDirectHolderOwnerRefusesUnavailable(t, false, false, qualValueRemoteFTDestination, false,
		func(owner *NativeDirectHolderOwner, tx *nativeTx.Transaction) {
			cause := errors.New("test native builtin load pending")
			candidate := *owner
			candidate.args.Classifier = NewShardClassification(y04ProtectedClassSource{})
			candidate.args.NativeContainer = &dep2Round25UnavailableBuiltins{BuiltInFunctionContainer: owner.args.NativeContainer,
				err: vm.DRWAWorkPending(cause)}
			_, selectedErr := candidate.selectedOriginal(tx)
			require.ErrorIs(t, selectedErr, cause)
			require.Equal(t, vm.DRWAPending, vm.ClassOfDRWAError(selectedErr))
			scr := &smartContractResult.SmartContractResult{SndAddr: bytes.Clone(tx.SndAddr), RcvAddr: bytes.Clone(tx.RcvAddr),
				Value: new(big.Int), Data: bytes.Clone(tx.Data)}
			claimed, got := candidate.CheckIncomingValueSCR(scr, nil)
			require.True(t, claimed)
			require.ErrorIs(t, got, cause)
			require.Equal(t, vm.DRWAPending, vm.ClassOfDRWAError(got))
		})
}

func TestY04NativeProbeAndProjectionCausesBothReachSelector(t *testing.T) {
	qualNativeDirectHolderOwnerRefusesUnavailable(t, false, false, qualValueRemoteFTDestination, false,
		func(owner *NativeDirectHolderOwner, tx *nativeTx.Transaction) {
			cause := errors.New("test native probe fault")
			projection := errors.New("test projected registry fault")
			candidate := *owner
			candidate.args.Classifier = NewShardClassification(y04UnresolvedClassSource{err: vm.DRWALocalRecordFault("test projection", projection)})
			candidate.args.NativeContainer = &dep2Round25UnavailableBuiltins{BuiltInFunctionContainer: owner.args.NativeContainer,
				fn: &y04ObservedProbeFunction{cause: cause}}
			scr := &smartContractResult.SmartContractResult{SndAddr: bytes.Clone(tx.SndAddr), RcvAddr: bytes.Clone(tx.RcvAddr),
				Value: new(big.Int), Data: bytes.Clone(tx.Data)}
			accounts := owner.args.Setup.args.Accounts
			root, err := accounts.RootHash()
			require.NoError(t, err)
			journal := accounts.JournalLen()
			claimed, got := candidate.CheckIncomingValueSCR(scr, nil)
			require.True(t, claimed)
			require.ErrorIs(t, got, cause)
			require.ErrorIs(t, got, projection)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(got))
			require.ErrorIs(t, got, vm.ErrDRWAExecution)
			after, err := accounts.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after)
			require.Equal(t, journal, accounts.JournalLen())
		})
}
