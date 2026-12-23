package drwa

import (
	"bytes"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

type y04FixedRecipientHeaderSource struct {
	HeaderTimeSource
	context *HeaderTimeContext
}

func (s *y04FixedRecipientHeaderSource) EvaluatedHeaderTimeContext() (*HeaderTimeContext, error) {
	return s.context, nil
}

// The installed native owner is V2's first selector. The same header fault
// must leave an ordinary SCR on its upstream route and stop only a protected
// SCR. An expired bound context retains its own deterministic class.
func TestY04IncomingValueHeaderReadClassAtFirstConsumer(t *testing.T) {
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
			check := func(source HeaderTimeSource, want vm.DRWAErrorClass) {
				candidate := *owner
				setup := *owner.args.Setup
				setup.source = source
				candidate.args.Setup = &setup
				selected, ordinaryErr := candidate.CheckIncomingValueSCR(ordinary, nil)
				require.False(t, selected)
				require.NoError(t, ordinaryErr)
				selected, fault := candidate.CheckIncomingValueSCR(&protected, nil)
				require.True(t, selected)
				require.ErrorIs(t, fault, ErrInactiveHeaderTime)
				require.Equal(t, want, vm.ClassOfDRWAError(fault))
				if want == vm.DRWANodeLocal {
					require.ErrorIs(t, fault, vm.ErrDRWAExecution)
				} else {
					require.NotErrorIs(t, fault, vm.ErrDRWAExecution)
				}
				after, err := accounts.RootHash()
				require.NoError(t, err)
				require.Equal(t, root, after)
				require.Equal(t, journal, accounts.JournalLen())
			}
			check(sp238HIssued{}, vm.DRWANodeLocal)
			clock := qualHeaderTimeOwner(t)
			bound, err := clock.Begin(&block.HeaderV3{Epoch: 10,
				ShardID: owner.args.Setup.args.Coordinator.SelfId(), Round: 1, TimestampMs: 1000})
			require.NoError(t, err)
			require.True(t, bound.WasBound())
			clock.End(bound)
			check(&y04FixedRecipientHeaderSource{HeaderTimeSource: owner.args.Setup.source, context: bound}, vm.DRWADeterministic)
		})
}
