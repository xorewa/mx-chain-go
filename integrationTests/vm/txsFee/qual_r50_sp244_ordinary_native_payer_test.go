package txsFee

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/integrationTests/vm"
	"github.com/multiversx/mx-chain-go/integrationTests/vm/txsFee/utils"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Ordinary local transfer through the prepared native processor. The existing
// integration context starts at the post-authentication processor boundary;
// its ordinary guardian metadata and fee schedule are test-scoped. This is
// not a wire/signature or regulated holder-admission qualification.
func TestQualR50SP244OrdinaryNativePayer(t *testing.T) {
	for _, row := range []struct {
		name             string
		guarded, relayed bool
	}{
		{"plain", false, false},
		{"guarded", true, false},
		{"relayed", false, true},
		{"guarded-relayed", true, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			c := prepareTestContextForGuardedAccounts(t)
			defer c.Close()
			token := []byte("ORDINARY-abcdef")
			utils.CreateAccountWithESDTBalance(t, c.Accounts, alice, initialMint, token, 0, big.NewInt(1000), uint32(core.Fungible))
			for _, address := range [][]byte{bob, charlie, david} {
				mintAddress(t, c, address, initialMint, "ordinary fixture")
			}
			if row.guarded {
				code, err := setGuardian(c, alice, bob, uuid)
				require.NoError(t, err)
				require.Equal(t, vmcommon.Ok, code)
			}
			setNewEpochOnContext(c, vm.EpochGuardianDelay)
			if row.guarded {
				code, err := guardAccount(c, alice)
				require.NoError(t, err)
				require.Equal(t, vmcommon.Ok, code)
			}
			_, err := c.Accounts.Commit()
			require.NoError(t, err)
			c.CreateBlockStarted()
			addresses := [][]byte{alice, bob, charlie, david}
			balances := make([]*big.Int, len(addresses))
			nonces := make([]uint64, len(addresses))
			for i, address := range addresses {
				balances[i] = new(big.Int).Set(getBalance(c, address))
				nonces[i] = getNonce(c, address)
			}
			const gasLimit uint64 = 2000000
			tx := utils.CreateESDTTransferTx(nonces[0], alice, david, token, big.NewInt(10), gasPrice, gasLimit)
			if row.guarded {
				qualNativeGuardianTx(tx, bob)
			}
			payer := 0
			if row.relayed {
				tx.RelayerAddr = charlie
				payer = 2
			}
			// The native schedule and intrinsic calculation are fixture
			// inputs, independent of the resulting fee accumulator.
			baseGas := c.GasSchedule.LatestGasSchedule()[core.BuiltInCostString][core.BuiltInFunctionESDTTransfer]
			require.Positive(t, baseGas)
			expectedGas := baseGas + c.EconomicsData.ComputeGasLimit(tx)
			expectedFee := new(big.Int).Mul(new(big.Int).SetUint64(expectedGas), new(big.Int).SetUint64(gasPrice))
			code, err := c.TxProcessor.ProcessTransaction(tx)
			require.NoError(t, err)
			require.Equal(t, vmcommon.Ok, code)
			utils.CheckESDTBalance(t, c, alice, token, big.NewInt(990))
			utils.CheckESDTBalance(t, c, david, token, big.NewInt(10))
			fee := c.TxFeeHandler.GetAccumulatedFees()
			require.Equal(t, expectedFee, fee)
			require.Positive(t, fee.Sign())
			maximum := new(big.Int).Mul(new(big.Int).SetUint64(gasLimit), new(big.Int).SetUint64(gasPrice))
			require.Negative(t, fee.Cmp(maximum), "positive unused budget over this ordinary transfer")
			for i, address := range addresses {
				expected := new(big.Int).Set(balances[i])
				if i == payer {
					expected.Sub(expected, fee)
				}
				require.Equal(t, expected, getBalance(c, address), "net payer/refund accounting for %d", i)
				if i == 0 {
					nonces[i]++
				}
				require.Equal(t, nonces[i], getNonce(c, address))
			}
			_, err = c.Accounts.Commit()
			require.NoError(t, err)
			require.Zero(t, c.Accounts.JournalLen())
			t.Logf("ordinary %s net fee=%s, unused maximum=%s", row.name, fee, new(big.Int).Sub(maximum, fee))
		})
	}
}
