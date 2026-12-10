package systemSmartContracts

import (
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-go/vm/mock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SP2-50 R02.H ordinary control. The same file runs unchanged at the upstream
// pin 5123176d1f and at the candidate: an ordinary System-SC context whose
// persisted account read fails (or yields no account) reports a zero balance,
// exactly as upstream does. No DRWA classifier is installed, so the
// candidate's context is the ordinary one. The values are upstream's, measured
// at the pin; this test grants no DRWA credit.
func TestQualSP250OrdinarySystemContextBalanceRead(t *testing.T) {
	address := []byte("ordinary-balance-read-account-01")
	for _, tc := range []struct {
		name    string
		account vmcommon.UserAccountHandler
		err     error
	}{
		{"read-error", nil, errors.New("ordinary persisted account read failure")},
		{"nil-account", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := createDefaultEeiArgs()
			reads := 0
			args.BlockChainHook = &mock.BlockChainHookStub{GetUserAccountCalled: func(a []byte) (vmcommon.UserAccountHandler, error) {
				reads++
				require.Equal(t, address, a)
				return tc.account, tc.err
			}}
			eei, err := NewVMContext(args)
			require.NoError(t, err)
			balance := eei.GetBalance(address)
			require.Equal(t, big.NewInt(0), balance)
			require.Equal(t, 1, reads)
			t.Logf("SP250_ORDINARY_READ balance/%s %s", tc.name, balance.String())
		})
	}
}
