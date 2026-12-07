package processorV2

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Ordinary native refund operation, real native account journal and normal
// local addresses. This does not install a regulated route or authority.
func TestQualF6LocalNativeRefundReadback(t *testing.T) {
	sc := sp280AccountingProcessor(t)
	db := qualPartialsR01Accounts(t)
	sc.accounts = db
	for _, self := range []bool{false, true} {
		t.Run(map[bool]string{false: "local-transfer", true: "local-origin"}[self], func(t *testing.T) {
			sender, receiver := bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{4}, 32)
			if self {
				receiver = sender
			}
			a, err := db.LoadAccount(sender)
			require.NoError(t, err)
			user := a.(state.UserAccountHandler)
			require.NoError(t, user.AddToBalance(big.NewInt(100)))
			require.NoError(t, db.SaveAccount(user))
			_, err = db.Commit()
			require.NoError(t, err)
			before := new(big.Int).Set(user.GetBalance())
			snapshot := db.JournalLen()
			tx := &transaction.Transaction{SndAddr: sender, RcvAddr: receiver, Value: big.NewInt(0), GasLimit: 100, GasPrice: 2}
			hash, err := core.CalculateHash(sc.marshalizer, sc.hasher, tx)
			require.NoError(t, err)
			out := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: 20}
			_, senderSCR, relayerSCR, err := sc.createSCRForSenderAndRelayerAndRefundGas(&outputDataFromCall{
				vmInput: &vmcommon.VMInput{CallType: vmData.DirectCall}, vmOutput: out, tx: tx, txHash: hash, acntSnd: user,
			})
			require.NoError(t, err)
			require.Nil(t, relayerSCR)
			results := []data.TransactionHandler{senderSCR}
			require.NoError(t, sc.verifyNativeLocalRefund(tx, hash, out, results, before))
			require.ErrorIs(t, sc.verifyNativeLocalRefund(tx, hash, out, nil, before), vm.ErrDRWAExecution)
			require.NoError(t, db.RevertToSnapshot(snapshot))
			held, err := db.GetExistingAccount(sender)
			require.NoError(t, err)
			require.Equal(t, before, held.(state.UserAccountHandler).GetBalance())
			require.ErrorIs(t, sc.verifyNativeLocalRefund(tx, hash, out, results, before), vm.ErrDRWAExecution)
		})
	}
}
