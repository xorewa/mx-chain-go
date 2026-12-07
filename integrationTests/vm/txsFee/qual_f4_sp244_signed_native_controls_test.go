package txsFee

import (
	"bytes"
	"fmt"
	"math/big"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	crypto "github.com/multiversx/mx-chain-crypto-go"
	"github.com/multiversx/mx-chain-crypto-go/signing"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519/singlesig"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/integrationTests"
	"github.com/multiversx/mx-chain-go/integrationTests/vm"
	"github.com/multiversx/mx-chain-go/integrationTests/vm/txsFee/utils"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	txowner "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/testscommon"
	testdb "github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Ordinary control only: loaded repository activation settings, real native
// signatures and original shard owner, with native fee/refund and persisted
// balance controls. This does not manufacture an admitted holder profile,
// selected DRWA CEB, or a regulated value-route owner.
func TestQualF4SP244SignedOrdinaryNativeControls(t *testing.T) {
	cfg, err := common.LoadEpochConfig("../../../cmd/node/config/enableEpochs.toml")
	require.NoError(t, err)
	e := cfg.EnableEpochs
	activation := map[core.EnableEpochFlag]uint32{
		common.RelayedTransactionsV3Flag:                e.RelayedTransactionsV3EnableEpoch,
		common.RelayedTransactionsV3FixESDTTransferFlag: e.RelayedTransactionsV3FixESDTTransferEnableEpoch,
		common.FixRelayedBaseCostFlag:                   e.FixRelayedBaseCostEnableEpoch,
		common.FixRelayedMoveBalanceToNonPayableSCFlag:  e.FixRelayedMoveBalanceToNonPayableSCEnableEpoch,
		common.SCProcessorV2Flag:                        e.SCProcessorV2EnableEpoch,
		common.SetGuardianFlag:                          e.SetGuardianEnableEpoch,
	}
	epoch := uint32(0)
	for _, at := range activation {
		epoch = max(epoch, at)
	}
	for _, guarded := range []bool{false, true} {
		for _, relayed := range []bool{false, true} {
			t.Run(fmt.Sprintf("guarded=%t/relayed=%t", guarded, relayed), func(t *testing.T) {
				coord, er := sharding.NewMultiShardCoordinator(2, 0)
				require.NoError(t, er)
				scheduleDir := "../../../cmd/node/config/gasSchedules"
				schedule, er := forking.NewGasScheduleNotifier(forking.ArgsNewGasScheduleNotifier{
					GasScheduleConfig: config.GasScheduleConfig{GasScheduleByEpochs: []config.GasScheduleByEpochs{{StartEpoch: 0, FileName: getLatestGasScheduleVersion(t, scheduleDir)}}},
					ConfigDir:         scheduleDir, EpochNotifier: forking.NewGenericEpochNotifier(), WasmVMChangeLocker: &sync.RWMutex{},
				})
				require.NoError(t, er)
				c, er := vm.CreatePreparedTxProcessorWithVMsWithShardCoordinatorDBAndGasAndRoundConfig(e, coord,
					testdb.CreateStorer(t.TempDir()), schedule, testscommon.GetDefaultRoundsConfig(), 1)
				require.NoError(t, er)
				defer c.Close()
				setNewEpochOnContext(c, epoch)
				for flag, at := range activation {
					require.Equal(t, at, c.EnableEpochsHandler.GetActivationEpoch(flag))
					require.True(t, c.EnableEpochsHandler.IsFlagEnabled(flag), string(flag))
				}

				keyGen := signing.NewKeyGenerator(ed25519.NewEd25519())
				signer := &singlesig.Ed25519Signer{}
				newAccount := func() (crypto.PrivateKey, []byte) {
					for {
						key, pub := keyGen.GeneratePair()
						address, x := pub.ToByteArray()
						require.NoError(t, x)
						if coord.ComputeId(address) == coord.SelfId() && !core.IsSmartContractAddress(address) && !core.IsSystemAccountAddress(address) {
							return key, address
						}
					}
				}
				ownerKey, owner := newAccount()
				guardianKey, guardianAddr := newAccount()
				payerKey, payer := newAccount()
				_, recipient := newAccount()
				token := []byte("ORDINARY-abcdef")
				utils.CreateAccountWithESDTBalance(t, c.Accounts, owner, initialMint, token, 0, big.NewInt(1000), uint32(core.Fungible))
				for _, address := range [][]byte{guardianAddr, payer, recipient} {
					mintAddress(t, c, address, initialMint, "native control")
				}
				if guarded {
					code, x := setGuardian(c, owner, guardianAddr, uuid)
					require.NoError(t, x)
					require.Equal(t, vmcommon.Ok, code)
					setNewEpochOnContext(c, epoch+vm.EpochGuardianDelay)
					code, x = guardAccount(c, owner)
					require.NoError(t, x)
					require.Equal(t, vmcommon.Ok, code)
				}
				require.Equal(t, guarded, qualNativeGuardianAccount(t, c, owner).IsGuarded())
				_, er = c.Accounts.Commit()
				require.NoError(t, er)
				c.CreateBlockStarted()
				c.TxsLogsProcessor.Clean()
				for _, succeeds := range []bool{false, true} {
					quantity := int64(1001)
					if succeeds {
						quantity = 10
					}
					sender := qualNativeGuardianAccount(t, c, owner)
					receiver := qualNativeGuardianAccount(t, c, recipient)
					relayer := qualNativeGuardianAccount(t, c, payer)
					beforeSender, beforeReceiver, beforePayer := new(big.Int).Set(sender.GetBalance()), new(big.Int).Set(receiver.GetBalance()), new(big.Int).Set(relayer.GetBalance())
					senderNonce, receiverNonce, payerNonce := sender.GetNonce(), receiver.GetNonce(), relayer.GetNonce()
					senderRoot, receiverRoot := bytes.Clone(sender.GetRootHash()), bytes.Clone(receiver.GetRootHash())
					feeBefore := new(big.Int).Set(c.TxFeeHandler.GetAccumulatedFees())
					tx := utils.CreateESDTTransferTx(senderNonce, owner, recipient, token, big.NewInt(quantity), c.EconomicsData.MinGasPrice(), 2000000)
					tx.ChainID = integrationTests.ChainID
					tx.Version = core.InitialVersionOfTransaction + 1
					if guarded {
						qualNativeGuardianTx(tx, guardianAddr)
					}
					if relayed {
						tx.RelayerAddr = payer
					}
					message, x := tx.GetDataForSigning(integrationTests.TestAddressPubkeyConverter, integrationTests.TestTxSignMarshalizer, integrationTests.TestTxSignHasher)
					require.NoError(t, x)
					tx.Signature, x = signer.Sign(ownerKey, message)
					require.NoError(t, x)
					if guarded {
						tx.GuardianSignature, x = signer.Sign(guardianKey, message)
						require.NoError(t, x)
					}
					if relayed {
						tx.RelayerSignature, x = signer.Sign(payerKey, message)
						require.NoError(t, x)
					}
					raw, x := c.Marshalizer.Marshal(tx)
					require.NoError(t, x)
					intercepted, x := txowner.NewInterceptedTransaction(raw, c.Marshalizer, integrationTests.TestTxSignMarshalizer,
						integrationTests.TestHasher, keyGen, signer, integrationTests.TestAddressPubkeyConverter, coord,
						c.EconomicsData, &testscommon.WhiteListHandlerStub{}, smartContract.NewArgumentParser(),
						integrationTests.ChainID, c.EnableEpochsHandler.IsFlagEnabled(common.TransactionSignedWithTxHashFlag),
						integrationTests.TestTxSignHasher, versioning.NewTxVersionChecker(core.InitialVersionOfTransaction), c.EnableEpochsHandler)
					require.NoError(t, x)
					require.NoError(t, intercepted.CheckValidity())
					require.False(t, intercepted.RequiresDRWANativeValidationReceipt(), "ordinary transaction does not require DRWA validation receipt")
					require.NoError(t, c.TxProcessor.VerifyTransaction(tx))
					code, x := c.TxProcessor.ProcessTransaction(tx)
					if succeeds {
						require.NoError(t, x)
						require.Equal(t, vmcommon.Ok, code)
					} else {
						require.Equal(t, vmcommon.UserError, code)
						require.ErrorIs(t, x, process.ErrFailedTransaction)
					}
					sender = qualNativeGuardianAccount(t, c, owner)
					receiver = qualNativeGuardianAccount(t, c, recipient)
					relayer = qualNativeGuardianAccount(t, c, payer)
					charged := new(big.Int).Sub(c.TxFeeHandler.GetAccumulatedFees(), feeBefore)
					require.Positive(t, charged.Sign())
					maximum := c.EconomicsData.ComputeTxFee(tx)
					if succeeds {
						require.Equal(t, -1, charged.Cmp(maximum), "native unused gas returned to the original payer")
					} else {
						require.Equal(t, maximum, charged, "included ordinary failure consumes native maximum fee")
						nativeLog, readErr := c.TxsLogsProcessor.GetLog(intercepted.Hash())
						require.NoError(t, readErr)
						failure := false
						for _, event := range nativeLog.(*transaction.Log).Events {
							if bytes.Equal(event.Identifier, []byte(core.SignalErrorOperation)) {
								require.GreaterOrEqual(t, len(event.Topics), 2)
								require.Equal(t, "insufficient funds", string(event.Topics[1]))
								failure = true
							}
						}
						require.True(t, failure, "native included failure records its own ordinary reason")
					}
					results := c.GetIntermediateTransactions(t)
					if !succeeds {
						require.Len(t, results, 1)
						original, ok := results[0].(*transaction.Transaction)
						require.True(t, ok, "ordinary included failure retains its original")
						originalBytes, encodeErr := c.Marshalizer.Marshal(original)
						require.NoError(t, encodeErr)
						require.Equal(t, raw, originalBytes)
						require.Zero(t, original.GetValue().Sign(), "ordinary refusal has no value leg")
					}
					for _, result := range results {
						require.Equal(t, coord.SelfId(), coord.ComputeId(result.GetSndAddr()))
						require.Equal(t, coord.SelfId(), coord.ComputeId(result.GetRcvAddr()))
					}
					require.Equal(t, senderNonce+1, sender.GetNonce())
					require.Equal(t, receiverNonce, receiver.GetNonce())
					require.Equal(t, payerNonce, relayer.GetNonce())
					require.Equal(t, beforeReceiver, receiver.GetBalance())
					if relayed {
						require.Equal(t, beforeSender, sender.GetBalance())
						require.Equal(t, charged, new(big.Int).Sub(beforePayer, relayer.GetBalance()))
					} else {
						require.Equal(t, beforePayer, relayer.GetBalance())
						require.Equal(t, charged, new(big.Int).Sub(beforeSender, sender.GetBalance()))
					}
					if succeeds {
						utils.CheckESDTBalance(t, c, owner, token, big.NewInt(990))
						utils.CheckESDTBalance(t, c, recipient, token, big.NewInt(10))
					} else {
						require.Equal(t, senderRoot, sender.GetRootHash())
						require.Equal(t, receiverRoot, receiver.GetRootHash())
						utils.CheckESDTBalance(t, c, owner, token, big.NewInt(1000))
					}
					root, x := c.Accounts.Commit()
					require.NoError(t, x)
					require.NoError(t, c.Accounts.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
					require.Equal(t, guarded, qualNativeGuardianAccount(t, c, owner).IsGuarded())
					require.Equal(t, senderNonce+1, qualNativeGuardianAccount(t, c, owner).GetNonce())
					require.Equal(t, sender.GetBalance(), qualNativeGuardianAccount(t, c, owner).GetBalance())
					require.Equal(t, relayer.GetBalance(), qualNativeGuardianAccount(t, c, payer).GetBalance())
					if succeeds {
						utils.CheckESDTBalance(t, c, owner, token, big.NewInt(990))
						utils.CheckESDTBalance(t, c, recipient, token, big.NewInt(10))
					} else {
						utils.CheckESDTBalance(t, c, owner, token, big.NewInt(1000))
						require.Equal(t, receiverRoot, qualNativeGuardianAccount(t, c, recipient).GetRootHash())
					}
					require.Zero(t, c.Accounts.JournalLen())
					c.CreateBlockStarted()
					c.TxsLogsProcessor.Clean()
				}
			})
		}
	}
}
