package txsFee

import (
	"bytes"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	crypto "github.com/multiversx/mx-chain-crypto-go"
	"github.com/multiversx/mx-chain-crypto-go/signing"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519/singlesig"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/integrationTests"
	"github.com/multiversx/mx-chain-go/integrationTests/vm"
	"github.com/multiversx/mx-chain-go/integrationTests/vm/txsFee/utils"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	txowner "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/testscommon"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Ordinary source/destination processor controls; the original native signed
// transaction is processed by each of the two owning shards. This is not a
// consensus scheduler, a locally deployed network or a regulated route.
func TestQualF4SP244SignedOrdinaryCrossShard(t *testing.T) {
	cfg, err := common.LoadEpochConfig("../../../cmd/node/config/enableEpochs.toml")
	require.NoError(t, err)
	epochs := cfg.EnableEpochs
	at := max(epochs.RelayedTransactionsV3EnableEpoch, epochs.RelayedTransactionsV3FixESDTTransferEnableEpoch,
		epochs.FixRelayedBaseCostEnableEpoch, epochs.FixRelayedMoveBalanceToNonPayableSCEnableEpoch,
		epochs.SetGuardianEnableEpoch, epochs.SCProcessorV2EnableEpoch)
	for _, relayed := range []bool{false, true} {
		t.Run(fmt.Sprintf("relayed=%t", relayed), func(t *testing.T) {
			src, err := vm.CreatePreparedTxProcessorWithVMsMultiShard(0, epochs, 1)
			require.NoError(t, err)
			defer src.Close()
			dst, err := vm.CreatePreparedTxProcessorWithVMsMultiShard(1, epochs, 1)
			require.NoError(t, err)
			defer dst.Close()
			keyGen := signing.NewKeyGenerator(ed25519.NewEd25519())
			signer := &singlesig.Ed25519Signer{}
			account := func(c *vm.VMTestContext) (crypto.PrivateKey, []byte) {
				for {
					key, pub := keyGen.GeneratePair()
					address, e := pub.ToByteArray()
					require.NoError(t, e)
					if c.ShardCoordinator.ComputeId(address) == c.ShardCoordinator.SelfId() &&
						!core.IsSmartContractAddress(address) && !core.IsSystemAccountAddress(address) {
						return key, address
					}
				}
			}
			ownerKey, owner := account(src)
			guardianKey, guardian := account(src)
			payerKey, payer := account(src)
			_, recipient := account(dst)
			_, recipientGuardian := account(dst)
			token := []byte("ORDINARY-abcdef")
			utils.CreateAccountWithESDTBalance(t, src.Accounts, owner, initialMint, token, 0, big.NewInt(1000), uint32(core.Fungible))
			for _, addr := range [][]byte{guardian, payer} {
				mintAddress(t, src, addr, initialMint, "ordinary source control")
			}
			for _, addr := range [][]byte{recipient, recipientGuardian} {
				mintAddress(t, dst, addr, initialMint, "ordinary destination control")
			}
			// Both native wallets are guarded. The incoming credit is not an
			// outgoing transaction from the recipient and carries no recipient signature.
			prepareGuardian := func(c *vm.VMTestContext, wallet, active []byte) {
				setNewEpochOnContext(c, at)
				code, e := setGuardian(c, wallet, active, uuid)
				require.NoError(t, e)
				require.Equal(t, vmcommon.Ok, code)
				setNewEpochOnContext(c, at+vm.EpochGuardianDelay)
				code, e = guardAccount(c, wallet)
				require.NoError(t, e)
				require.Equal(t, vmcommon.Ok, code)
				require.True(t, qualNativeGuardianAccount(t, c, wallet).IsGuarded())
				_, e = c.Accounts.Commit()
				require.NoError(t, e)
				c.CreateBlockStarted()
				c.TxsLogsProcessor.Clean()
			}
			prepareGuardian(src, owner, guardian)
			prepareGuardian(dst, recipient, recipientGuardian)
			for _, succeeds := range []bool{false, true} {
				amount := big.NewInt(1001)
				if succeeds {
					amount = big.NewInt(10)
				}
				senderNonce := getNonce(src, owner)
				payerNonce := getNonce(src, payer)
				recipientNonce := getNonce(dst, recipient)
				senderBefore := new(big.Int).Set(qualNativeGuardianAccount(t, src, owner).GetBalance())
				payerBefore := new(big.Int).Set(qualNativeGuardianAccount(t, src, payer).GetBalance())
				recipientBefore := new(big.Int).Set(qualNativeGuardianAccount(t, dst, recipient).GetBalance())
				tx := utils.CreateESDTTransferTx(senderNonce, owner, recipient, token, amount, src.EconomicsData.MinGasPrice(), 2000000)
				tx.ChainID = integrationTests.ChainID
				qualNativeGuardianTx(tx, guardian)
				if relayed {
					tx.RelayerAddr = payer
				}
				message, err := tx.GetDataForSigning(integrationTests.TestAddressPubkeyConverter, integrationTests.TestTxSignMarshalizer, integrationTests.TestTxSignHasher)
				require.NoError(t, err)
				tx.Signature, err = signer.Sign(ownerKey, message)
				require.NoError(t, err)
				tx.GuardianSignature, err = signer.Sign(guardianKey, message)
				require.NoError(t, err)
				if relayed {
					tx.RelayerSignature, err = signer.Sign(payerKey, message)
					require.NoError(t, err)
				}
				raw, err := src.Marshalizer.Marshal(tx)
				require.NoError(t, err)
				for _, c := range []*vm.VMTestContext{src, dst} {
					intercepted, e := txowner.NewInterceptedTransaction(raw, c.Marshalizer, integrationTests.TestTxSignMarshalizer,
						integrationTests.TestHasher, keyGen, signer, integrationTests.TestAddressPubkeyConverter, c.ShardCoordinator,
						c.EconomicsData, &testscommon.WhiteListHandlerStub{}, smartContract.NewArgumentParser(), integrationTests.ChainID,
						c.EnableEpochsHandler.IsFlagEnabled(common.TransactionSignedWithTxHashFlag), integrationTests.TestTxSignHasher,
						versioning.NewTxVersionChecker(core.InitialVersionOfTransaction), c.EnableEpochsHandler)
					require.NoError(t, e)
					require.NoError(t, intercepted.CheckValidity())
				}
				require.NoError(t, src.TxProcessor.VerifyTransaction(tx))
				code, err := src.TxProcessor.ProcessTransaction(tx)
				sourceFee := src.TxFeeHandler.GetAccumulatedFees()
				require.Equal(t, src.EconomicsData.ComputeTxFee(tx), sourceFee, "cross-shard ordinary fixture charges native full fee")
				if succeeds {
					require.NoError(t, err)
					require.Equal(t, vmcommon.Ok, code)
					require.Empty(t, src.GetIntermediateTransactions(t), "ordinary FT crosses in its native original transaction")
					utils.CheckESDTBalance(t, src, owner, token, big.NewInt(990))
					// Execute the ordinary original in the destination processor only
					// after the native source debit; no constructed or altered carrier.
					dstTx := &transaction.Transaction{}
					require.NoError(t, dst.Marshalizer.Unmarshal(dstTx, raw))
					code, err = dst.TxProcessor.ProcessTransaction(dstTx)
					require.NoError(t, err)
					require.Equal(t, vmcommon.Ok, code)
					utils.CheckESDTBalance(t, dst, recipient, token, amount)
					require.Empty(t, dst.GetIntermediateTransactions(t))
				} else {
					require.ErrorIs(t, err, process.ErrFailedTransaction)
					require.Equal(t, vmcommon.UserError, code)
					outputs := src.GetIntermediateTransactions(t)
					require.Len(t, outputs, 1)
					failed, ok := outputs[0].(*transaction.Transaction)
					require.True(t, ok)
					failedRaw, e := src.Marshalizer.Marshal(failed)
					require.NoError(t, e)
					require.Equal(t, raw, failedRaw, "native failed original, not a destination value leg")
					require.Zero(t, failed.Value.Sign())
					utils.CheckESDTBalance(t, src, owner, token, big.NewInt(1000))
					utils.CheckESDTBalance(t, dst, recipient, token, big.NewInt(0))
					require.Zero(t, dst.Accounts.JournalLen())
					require.Empty(t, dst.GetIntermediateTransactions(t))
				}
				require.Zero(t, dst.TxFeeHandler.GetAccumulatedFees().Sign(), "no duplicated cross-shard fee")
				require.Equal(t, senderNonce+1, getNonce(src, owner))
				require.Equal(t, payerNonce, getNonce(src, payer))
				require.Equal(t, recipientNonce, getNonce(dst, recipient))
				require.Equal(t, recipientBefore, qualNativeGuardianAccount(t, dst, recipient).GetBalance())
				if relayed {
					require.Equal(t, senderBefore, qualNativeGuardianAccount(t, src, owner).GetBalance())
					require.Equal(t, sourceFee, new(big.Int).Sub(payerBefore, qualNativeGuardianAccount(t, src, payer).GetBalance()))
				} else {
					require.Equal(t, payerBefore, qualNativeGuardianAccount(t, src, payer).GetBalance())
					require.Equal(t, sourceFee, new(big.Int).Sub(senderBefore, qualNativeGuardianAccount(t, src, owner).GetBalance()))
				}
				for _, c := range []*vm.VMTestContext{src, dst} {
					root, e := c.Accounts.Commit()
					require.NoError(t, e)
					require.NoError(t, c.Accounts.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
					require.Zero(t, c.Accounts.JournalLen())
					c.CreateBlockStarted()
					c.TxsLogsProcessor.Clean()
				}
				require.True(t, qualNativeGuardianAccount(t, src, owner).IsGuarded())
				require.True(t, qualNativeGuardianAccount(t, dst, recipient).IsGuarded())
				if succeeds {
					utils.CheckESDTBalance(t, src, owner, token, big.NewInt(990))
					utils.CheckESDTBalance(t, dst, recipient, token, amount)
				} else {
					utils.CheckESDTBalance(t, src, owner, token, big.NewInt(1000))
					utils.CheckESDTBalance(t, dst, recipient, token, big.NewInt(0))
				}
				require.Equal(t, senderNonce+1, getNonce(src, owner))
				require.Equal(t, recipientNonce, getNonce(dst, recipient))
				require.True(t, bytes.Equal(guardian, tx.GuardianAddr))
			}
		})
	}
}
