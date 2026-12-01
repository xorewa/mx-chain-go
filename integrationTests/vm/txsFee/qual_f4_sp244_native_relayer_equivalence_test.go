package txsFee

import (
	"bytes"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/integrationTests"
	"github.com/multiversx/mx-chain-go/integrationTests/vm"
	"github.com/multiversx/mx-chain-go/integrationTests/vm/txsFee/utils"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Native processor differential only: the existing prepared processor starts
// after interceptor authentication. Opaque holder/expiry state is a sentinel,
// not a holder codec or an admitted regulated route.
func TestQualF4SP244NativeRelayGuardianEquivalence(t *testing.T) {
	cases := []struct {
		name           string
		version        int
		guarded        bool
		cosigned       bool
		guardianPayer  bool
		guardedRelayer bool
		want           vmcommon.ReturnCode
	}{
		{"v1 unguarded", 1, false, false, false, false, vmcommon.Ok},
		{"v1 guarded", 1, true, true, false, false, vmcommon.Ok},
		{"v1 missing guardian", 1, true, false, false, false, vmcommon.UserError},
		{"v2 unguarded", 2, false, false, false, false, vmcommon.Ok},
		{"v2 guarded", 2, true, true, false, false, vmcommon.UserError},
		{"v3 unguarded", 3, false, false, false, false, vmcommon.Ok},
		{"v3 guarded", 3, true, true, false, false, vmcommon.Ok},
		{"v3 missing guardian", 3, true, false, false, false, vmcommon.UserError},
		{"v3 guardian payer", 3, true, true, true, false, vmcommon.UserError},
		{"v3 guarded payer", 3, true, true, false, true, vmcommon.UserError},
	}
	for _, marker := range [][]byte{nil, {1, 0, 0, 0, 0, 0, 0, 0, 0}, {1, 0, 0, 0, 0, 0, 0, 0, 7}} {
		for _, tc := range cases {
			t.Run(fmt.Sprintf("%x/%s", marker, tc.name), func(t *testing.T) {
				plain, marked := prepareTestContextForGuardedAccounts(t), prepareTestContextForGuardedAccounts(t)
				defer plain.Close()
				defer marked.Close()
				token := []byte("ORDINARY-abcdef")
				sentinels := map[string][]byte{
					core.ProtectedKeyPrefix + "QUAL@T24@restriction": []byte("restricted"),
					core.ProtectedKeyPrefix + "QUAL@T24@decision":    []byte("expired"),
					core.ProtectedKeyPrefix + "QUAL@T24@lifecycle":   []byte("FAIL_SAFE"),
				}
				if marker != nil {
					sentinels[core.ProtectedKeyPrefix+"QUAL@T24@HolderProfileState@"+string(alice)] = marker
				}
				qualNativeGuardianSentinels(t, plain, nil, true)
				qualNativeGuardianSentinels(t, marked, sentinels, true)
				for _, c := range []*vm.VMTestContext{plain, marked} {
					utils.CreateAccountWithESDTBalance(t, c.Accounts, alice, initialMint, token, 0, big.NewInt(1000), uint32(core.Fungible))
					for _, address := range [][]byte{bob, charlie, david} {
						mintAddress(t, c, address, initialMint, "native fixture")
					}
					if tc.guarded {
						code, err := setGuardian(c, alice, bob, uuid)
						require.NoError(t, err)
						require.Equal(t, vmcommon.Ok, code)
					}
					if tc.guardedRelayer {
						code, err := setGuardian(c, charlie, david, uuid)
						require.NoError(t, err)
						require.Equal(t, vmcommon.Ok, code)
					}
					setNewEpochOnContext(c, vm.EpochGuardianDelay)
					if tc.guarded {
						code, err := guardAccount(c, alice)
						require.NoError(t, err)
						require.Equal(t, vmcommon.Ok, code)
					}
					if tc.guardedRelayer {
						code, err := guardAccount(c, charlie)
						require.NoError(t, err)
						require.Equal(t, vmcommon.Ok, code)
					}
					_, err := c.Accounts.Commit()
					require.NoError(t, err)
					c.CreateBlockStarted()
					c.TxsLogsProcessor.Clean()
				}
				run := func(c *vm.VMTestContext) (vmcommon.ReturnCode, error) {
					inner := utils.CreateESDTTransferTx(getNonce(c, alice), alice, david, token, big.NewInt(10), gasPrice, 2000000)
					if tc.cosigned {
						qualNativeGuardianTx(inner, bob)
					}
					if tc.version == 3 {
						inner.RelayerAddr = bytes.Clone(charlie)
						if tc.guardianPayer {
							inner.RelayerAddr = bytes.Clone(bob)
						}
						return c.TxProcessor.ProcessTransaction(inner)
					}
					data := integrationTests.PrepareRelayedTxDataV1(inner)
					if tc.version == 2 {
						data = integrationTests.PrepareRelayedTxDataV2(inner)
					}
					outer := vm.CreateTransaction(getNonce(c, charlie), big.NewInt(0), charlie, alice, gasPrice,
						minGasLimit+inner.GasLimit+uint64(len(data)), data)
					return c.TxProcessor.ProcessTransaction(outer)
				}
				a, ae := run(plain)
				b, be := run(marked)
				require.Equal(t, tc.want, a)
				require.Equal(t, a, b)
				if ae == nil {
					require.NoError(t, be)
				} else {
					require.Error(t, be)
					require.Equal(t, ae.Error(), be.Error())
				}
				qualNativeGuardianCompare(t, plain, marked)
				qualNativeGuardianSentinels(t, marked, sentinels, false)
				for _, c := range []*vm.VMTestContext{plain, marked} {
					if tc.want == vmcommon.Ok {
						utils.CheckESDTBalance(t, c, alice, token, big.NewInt(990))
						utils.CheckESDTBalance(t, c, david, token, big.NewInt(10))
					} else {
						utils.CheckESDTBalance(t, c, alice, token, big.NewInt(1000))
					}
				}
			})
		}
	}
}
