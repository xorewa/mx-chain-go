package txsFee

import (
	"bytes"
	"encoding/json"
	"math/big"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/integrationTests/vm"
	"github.com/multiversx/mx-chain-go/integrationTests/vm/txsFee/utils"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The same test source is executed on both pins. This is the ordinary VM
// processor projection, not a marked/regulated B consumer or a block receipt.
// Installed-world delayed activation and expected-failure comparisons depend
// on R41 F2 (package 18.2); this test does not change that runner.
func TestQualBaseSP218OrdinaryGuardianLifecycle_MarkedRegulatedBExcluded(t *testing.T) {
	ctx := prepareTestContextForGuardedAccounts(t)
	defer ctx.Close()
	token := []byte("ORDINARY-abcdef")
	utils.CreateAccountWithESDTBalance(t, ctx.Accounts, alice, initialMint, token, 0, big.NewInt(1000), uint32(core.Fungible))
	for _, address := range [][]byte{bob, charlie, david} {
		mintAddress(t, ctx, address, initialMint, "ordinary account")
	}
	snapshot := func(t *testing.T) map[string]interface{} {
		t.Helper()
		root, err := ctx.Accounts.Commit()
		require.NoError(t, err)
		accounts := make([]map[string]interface{}, 0, 4)
		for _, address := range [][]byte{alice, bob, charlie, david} {
			account, err := ctx.Accounts.GetExistingAccount(address)
			require.NoError(t, err)
			user := account.(state.UserAccountHandler)
			raw, err := ctx.Marshalizer.Marshal(user)
			require.NoError(t, err)
			active, pending, guarded := getGuardiansData(t, ctx, address)
			tokenState, err := ctx.BlockchainHook.GetESDTToken(address, token, 0)
			require.NoError(t, err)
			encodedToken, err := ctx.Marshalizer.Marshal(tokenState)
			require.NoError(t, err)
			accounts = append(accounts, map[string]interface{}{
				"address": address, "token": encodedToken, "record": raw, "balance": user.GetBalance().String(),
				"nonce": user.GetNonce(), "active": active, "pending": pending, "guarded": guarded,
			})
		}
		return map[string]interface{}{"root": append([]byte(nil), root...), "accounts": accounts}
	}
	observations := make([]map[string]interface{}, 0)
	status := createUnGuardedAccountStatus()
	step := func(name string, epoch *uint32, expectedCode vmcommon.ReturnCode, expectedError error, operation func() (vmcommon.ReturnCode, error)) {
		require.True(t, t.Run(name, func(t *testing.T) {
			ctx.CreateBlockStarted()
			ctx.TxsLogsProcessor.Clean()
			before := snapshot(t)
			var code, observedEpoch interface{}
			var outcomeError interface{}
			if epoch != nil {
				observedEpoch = *epoch
				setNewEpochOnContext(ctx, *epoch)
			} else {
				result, err := operation()
				if expectedError != nil {
					require.ErrorIs(t, err, expectedError)
					outcomeError = err.Error()
				} else {
					require.NoError(t, err)
				}
				require.Equal(t, expectedCode, result)
				code = result
			}
			testGuardianStatus(t, ctx, alice, status)
			intermediates := make([][]byte, 0)
			for _, item := range ctx.GetIntermediateTransactions(t) {
				raw, err := ctx.Marshalizer.Marshal(item)
				require.NoError(t, err)
				intermediates = append(intermediates, raw)
			}
			logs := make([]map[string]interface{}, 0)
			for _, entry := range ctx.TxsLogsProcessor.GetAllCurrentLogs() {
				log := entry.GetLogHandler()
				events := make([]map[string]interface{}, 0)
				for _, event := range log.GetLogEvents() {
					events = append(events, map[string]interface{}{
						"address": event.GetAddress(), "identifier": event.GetIdentifier(),
						"topics": event.GetTopics(), "data": event.GetData(),
					})
				}
				logs = append(logs, map[string]interface{}{"hash": []byte(entry.GetTxHash()), "address": log.GetAddress(), "events": events})
			}
			observations = append(observations, map[string]interface{}{
				"case": name, "epoch": observedEpoch, "before": before, "after": snapshot(t), "code": code,
				"error": outcomeError, "fees": ctx.TxFeeHandler.GetAccumulatedFees().String(),
				"developerFees": ctx.TxFeeHandler.GetDeveloperFees().String(),
				"gasRemaining":  ctx.GetGasRemaining(), "intermediates": intermediates,
				"logs": logs,
			})
		}))
	}
	step("guard_without_active", nil, vmcommon.UserError, process.ErrFailedTransaction, func() (vmcommon.ReturnCode, error) {
		return guardAccount(ctx, alice)
	})
	status.pending = &guardianInfo{address: bob, uuid: uuid, epoch: vm.EpochGuardianDelay}
	step("setup", nil, vmcommon.Ok, nil, func() (vmcommon.ReturnCode, error) { return setGuardian(ctx, alice, bob, uuid) })
	step("guard_before_activation", nil, vmcommon.UserError, process.ErrFailedTransaction, func() (vmcommon.ReturnCode, error) {
		return guardAccount(ctx, alice)
	})
	status.active, status.pending = status.pending, nil
	epoch := uint32(vm.EpochGuardianDelay)
	step("epoch_activation", &epoch, vmcommon.Ok, nil, nil)
	step("insufficient_guard_gas", nil, vmcommon.UserError, process.ErrInsufficientGasLimitInTx, func() (vmcommon.ReturnCode, error) {
		tx := vm.CreateTransaction(getNonce(ctx, alice), big.NewInt(0), alice, alice, gasPrice, 1, []byte("GuardAccount"))
		return ctx.TxProcessor.ProcessTransaction(tx)
	})
	status.isGuarded = true
	step("guard", nil, vmcommon.Ok, nil, func() (vmcommon.ReturnCode, error) { return guardAccount(ctx, alice) })
	status.active = &guardianInfo{address: charlie, uuid: uuid, epoch: vm.EpochGuardianDelay}
	step("immediate_replacement", nil, vmcommon.Ok, nil, func() (vmcommon.ReturnCode, error) {
		return setGuardianCoSigned(ctx, alice, bob, charlie, uuid)
	})
	step("guarded_ordinary_esdt", nil, vmcommon.Ok, nil, func() (vmcommon.ReturnCode, error) {
		tx := utils.CreateESDTTransferTx(getNonce(ctx, alice), alice, david, token, big.NewInt(10), gasPrice, 2000000)
		tx.Version = txWithOptionVersion
		tx.Options |= transaction.MaskGuardedTransaction
		tx.GuardianAddr = charlie
		return ctx.TxProcessor.ProcessTransaction(tx)
	})
	status.isGuarded = false
	step("unguard", nil, vmcommon.Ok, nil, func() (vmcommon.ReturnCode, error) { return removeGuardiansCoSigned(ctx, alice, charlie) })
	status.pending = &guardianInfo{address: bob, uuid: uuid, epoch: 2 * vm.EpochGuardianDelay}
	step("delayed_replacement", nil, vmcommon.Ok, nil, func() (vmcommon.ReturnCode, error) { return setGuardian(ctx, alice, bob, uuid) })
	status.active, status.pending = status.pending, nil
	epoch = 2 * vm.EpochGuardianDelay
	step("replacement_activation", &epoch, vmcommon.Ok, nil, nil)
	step("ordinary_esdt_after_unguard", nil, vmcommon.Ok, nil, func() (vmcommon.ReturnCode, error) {
		tx := utils.CreateESDTTransferTx(getNonce(ctx, alice), alice, david, token, big.NewInt(10), gasPrice, 2000000)
		return ctx.TxProcessor.ProcessTransaction(tx)
	})
	utils.CheckESDTBalance(t, ctx, alice, token, big.NewInt(980))
	utils.CheckESDTBalance(t, ctx, david, token, big.NewInt(20))
	require.Len(t, observations, 12)
	raw, err := json.MarshalIndent(observations, "", "  ")
	require.NoError(t, err)
	if path := os.Getenv("BASE_SP218_ORDINARY_GUARDIAN_REFERENCE"); path != "" {
		reference, err := os.ReadFile(path)
		require.NoError(t, err)
		require.True(t, bytes.Equal(reference, raw), "ordinary guardian lifecycle projection differs from reference")
	}
	if path := os.Getenv("BASE_SP218_ORDINARY_GUARDIAN_OBSERVATION"); path != "" {
		require.NoError(t, os.WriteFile(path, raw, 0600))
	}
}
