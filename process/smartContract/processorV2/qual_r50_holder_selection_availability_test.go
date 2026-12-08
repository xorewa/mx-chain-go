package processorV2

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/transaction"
	nativeTx "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// A TEST ONLY classification supplier; neither its selection nor its
// presence supplies a native source-account observation. It must never
// become an execution or payment owner.
type r50HolderSelectionSupplier struct {
	*r24UnavailableDestination
	t        *testing.T
	selected bool
	reads    int
}

func (s *r50HolderSelectionSupplier) SelectHolderDecisionOriginal(*transaction.Transaction) bool {
	s.reads++
	return s.selected
}
func (s *r50HolderSelectionSupplier) ExecuteHolderDecisionOriginal(*transaction.Transaction, *nativeTx.LeaseOriginalAuthentication,
	*vmcommon.ContractCallInput, func(*vmcommon.VMOutput, func() error) error) (*vmcommon.VMOutput, error) {
	s.t.Fatal("selection without a source observation must not execute")
	return nil, vm.ErrDRWAExecution
}

func TestQualR50HolderSelectionWithoutSourceObservation(t *testing.T) {
	sc := sp280AccountingProcessor(t)
	db := qualPartialsR01Accounts(t)
	sc.accounts = db
	payer, recipient := bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{4}, 32)
	payerAccount, err := db.LoadAccount(payer)
	require.NoError(t, err)
	payerUser := payerAccount.(state.UserAccountHandler)
	require.NoError(t, payerUser.AddToBalance(big.NewInt(1000)))
	require.NoError(t, db.SaveAccount(payerUser))
	destAccount, err := db.LoadAccount(recipient)
	require.NoError(t, err)
	require.NoError(t, db.SaveAccount(destAccount))
	root, err := db.Commit()
	require.NoError(t, err)
	tx := &transaction.Transaction{SndAddr: payer, RcvAddr: recipient, Value: new(big.Int), GasPrice: 1, GasLimit: 100}
	supplier := &r50HolderSelectionSupplier{r24UnavailableDestination: &r24UnavailableDestination{t: t}, t: t}
	sc.drwaDirectHolderOwner = supplier
	observation := &nativeTx.LeaseOriginalAuthentication{}
	require.Nil(t, observation.NativeSourceAuthorization())
	for _, selected := range []bool{false, true} {
		supplier.selected = selected
		code, e := sc.ExecuteDRWAHolderDecisionOriginal(tx, payerUser, destAccount.(state.UserAccountHandler), observation)
		require.Equal(t, vmcommon.ExecutionFailed, code)
		require.ErrorIs(t, e, vm.ErrDRWAExecution)
	}
	require.Equal(t, 2, supplier.reads)
	require.Equal(t, big.NewInt(1000), payerUser.GetBalance())
	require.Zero(t, payerUser.GetNonce())
	after, err := db.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Zero(t, db.JournalLen())
}
