package processorV2

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/transaction"
	nativeTx "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func TestDep2Round25UnboundOriginalCannotVerifyCompletion(t *testing.T) {
	sc := sp280AccountingProcessor(t)
	db := qualPartialsR01Accounts(t)
	sc.accounts = db
	root, err := db.RootHash()
	require.NoError(t, err)
	// An allocated but unbound authentication is not a native original
	// source observation. No refund, fee, or completion is published.
	tx := &transaction.Transaction{SndAddr: bytes.Repeat([]byte{2}, 32), RcvAddr: bytes.Repeat([]byte{4}, 32), Value: big.NewInt(0)}
	unbound := &nativeTx.LeaseOriginalAuthentication{}
	require.Nil(t, unbound.NativeSourceAuthorization())
	err = sc.verifyLocalDRWAOriginalCompletion(tx, nil, &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, nil, big.NewInt(0), unbound)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	after, err := db.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Zero(t, db.JournalLen())
}
