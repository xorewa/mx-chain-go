package drwa

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// The installed owner's available native builtin can fail after the
// identifier probe. An ordinary SCR still takes the upstream route; a
// protected one retains the probe's cause and class before V2 can credit it.
func TestY04IncomingNativeProbeFailureKeepsProtectedClass(t *testing.T) {
	qualNativeDirectHolderOwnerRefusesUnavailable(t, false, false, qualValueRemoteFTDestination, false,
		func(owner *NativeDirectHolderOwner, tx *nativeTx.Transaction) {
			ordinary := &smartContractResult.SmartContractResult{
				SndAddr: bytes.Clone(tx.SndAddr), RcvAddr: bytes.Clone(tx.RcvAddr),
				Value: new(big.Int), Data: []byte(fmt.Sprintf("ESDTTransfer@%x@01", []byte("ORDINARY-abcdef"))),
			}
			protected := *ordinary
			protected.Data = bytes.Clone(tx.Data)
			accounts := owner.args.Setup.args.Accounts
			root, err := accounts.RootHash()
			require.NoError(t, err)
			journal := accounts.JournalLen()
			for _, tc := range []struct {
				name  string
				wrap  func(error) error
				class vm.DRWAErrorClass
			}{
				{"deterministic", func(e error) error { return e }, vm.DRWADeterministic},
				{"pending", vm.DRWAWorkPending, vm.DRWAPending},
				{"node-local", func(e error) error { return vm.DRWALocalRecordFault("test native probe unavailable", e) }, vm.DRWANodeLocal},
			} {
				t.Run(tc.name, func(t *testing.T) {
					cause := errors.New("test available native builtin post-probe failure")
					candidate := *owner
					candidate.args.NativeContainer = &dep2Round25UnavailableBuiltins{
						BuiltInFunctionContainer: owner.args.NativeContainer,
						fn:                       &y04ObservedProbeFunction{cause: tc.wrap(cause)},
					}
					claimed, ordinaryErr := candidate.CheckIncomingValueSCR(ordinary, nil)
					require.False(t, claimed)
					require.NoError(t, ordinaryErr)
					claimed, got := candidate.CheckIncomingValueSCR(&protected, nil)
					require.True(t, claimed)
					require.ErrorIs(t, got, cause)
					require.Equal(t, tc.class, vm.ClassOfDRWAError(got))
					if tc.class == vm.DRWADeterministic {
						require.NotErrorIs(t, got, vm.ErrDRWAExecution)
					} else {
						require.ErrorIs(t, got, vm.ErrDRWAExecution)
					}
					if tc.class == vm.DRWAPending {
						require.ErrorIs(t, got, vm.ErrDRWANativeWorkPending)
					}
					after, err := accounts.RootHash()
					require.NoError(t, err)
					require.Equal(t, root, after)
					require.Equal(t, journal, accounts.JournalLen())
				})
			}
		})
}
