package processorV2

import (
	"math"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// These are deliberately invalid detached service inputs, not native
// authenticated transaction shapes. They check the terminal's own defensive
// bounds. No accepting authorization or continuation is supplied.
func TestDep2SetupPartialTerminalInvalidServiceInputRefused(t *testing.T) {
	for _, tc := range []struct {
		name   string
		locked uint64
		value  int64
		cause  error
	}{
		{"inconsistent gas arithmetic", math.MaxUint64, 0, core.ErrAdditionOverflow},
		{"nonzero value without output accounting", 0, 1, process.ErrOverallBalanceChangeFromSC},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := claudeAcceptNewWorld(t)
			// Model only the terminal's ordinary post-payment observation.
			// The native store is genuine; no holder record or approval exists.
			a := w.account(w.sender)
			a.IncreaseNonce(1)
			require.NoError(t, w.db.SaveAccount(a))
			_, err := w.db.Commit()
			require.NoError(t, err)
			root, err := w.db.RootHash()
			require.NoError(t, err)
			post := new(big.Int).Set(a.GetBalance())
			provided := uint64(100)
			tx := &transaction.Transaction{SndAddr: w.sender, RcvAddr: w.recipient,
				Value: big.NewInt(tc.value), GasPrice: 1, GasLimit: provided, Nonce: 0}
			input := &vmcommon.ContractCallInput{RecipientAddr: w.recipient, Function: core.BuiltInFunctionESDTTransfer,
				VMInput: vmcommon.VMInput{CallerAddr: w.sender, CallValue: big.NewInt(tc.value), CallType: vmData.DirectCall,
					GasProvided: provided, GasLocked: tc.locked, GasPrice: 1}}
			out := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: 50}
			completes := 0
			err = w.sc.finishNativeHolderDecisionOriginal(tx, nil, input, nil, out, NewFailureContext(), post, big.NewInt(100), func() error {
				completes++
				return vm.ErrDRWAExecution
			})
			require.ErrorIs(t, err, tc.cause)
			require.Zero(t, completes)
			require.Empty(t, w.forwarded)
			require.Empty(t, w.fees)
			require.Empty(t, out.Logs)
			require.Zero(t, w.db.JournalLen())
			after, err := w.db.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after)
			loaded, err := w.db.GetExistingAccount(w.sender)
			require.NoError(t, err)
			require.Equal(t, uint64(1), loaded.GetNonce())
			require.Equal(t, post, loaded.(state.UserAccountHandler).GetBalance())
		})
	}
}
