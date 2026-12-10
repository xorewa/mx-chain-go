package txsFee

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	crypto "github.com/multiversx/mx-chain-crypto-go"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/integrationTests"
	"github.com/multiversx/mx-chain-go/integrationTests/vm"
	"github.com/multiversx/mx-chain-go/integrationTests/vm/txsFee/utils"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	txowner "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/testscommon"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type r57NativeDigest struct {
	Bytes  int
	SHA256 string
}

func r57NativeBytes(b []byte) r57NativeDigest {
	h := sha256.Sum256(b)
	return r57NativeDigest{len(b), hex.EncodeToString(h[:])}
}

type r57NativeStep struct {
	Case                        string
	Input, Root                 r57NativeDigest
	Outputs, Logs               []r57NativeDigest
	Fees, DeveloperFees         string
	FeeBytes, DeveloperFeeBytes r57NativeDigest
	RemainingGas                uint64
	Code                        string
}

func r57NativeCapture(t *testing.T, name string, c *vm.VMTestContext, input data.TransactionHandler, code vmcommon.ReturnCode) r57NativeStep {
	t.Helper()
	digest := func(v interface{}) r57NativeDigest {
		raw, err := c.Marshalizer.Marshal(v)
		require.NoError(t, err)
		return r57NativeBytes(raw)
	}
	root, err := c.Accounts.Commit()
	require.NoError(t, err)
	out := r57NativeStep{Case: name, Input: digest(input), Root: r57NativeBytes(root), Fees: c.TxFeeHandler.GetAccumulatedFees().String(), DeveloperFees: c.TxFeeHandler.GetDeveloperFees().String(), RemainingGas: c.GetGasRemaining(), Code: code.String()}
	out.FeeBytes = r57NativeBytes(c.TxFeeHandler.GetAccumulatedFees().Bytes())
	out.DeveloperFeeBytes = r57NativeBytes(c.TxFeeHandler.GetDeveloperFees().Bytes())
	for _, r := range c.GetIntermediateTransactions(t) {
		out.Outputs = append(out.Outputs, digest(r))
	}
	for _, l := range c.TxsLogsProcessor.GetAllCurrentLogs() {
		out.Logs = append(out.Logs, digest(l.GetLogHandler()))
	}
	return out
}

func r57NativeAccount(t *testing.T, c *vm.VMTestContext, label string) (crypto.PrivateKey, []byte) {
	t.Helper()
	for j := 0; j < 256; j++ {
		seed := sha256.Sum256([]byte(fmt.Sprintf("R57 VM ordinary test wallet %s/%d", label, j)))
		key, err := integrationTests.TestKeyGenForAccounts.PrivateKeyFromByteArray(seed[:])
		require.NoError(t, err)
		addr, err := key.GeneratePublic().ToByteArray()
		require.NoError(t, err)
		if c.ShardCoordinator.ComputeId(addr) == c.ShardCoordinator.SelfId() && !core.IsSmartContractAddress(addr) && !core.IsSystemAccountAddress(addr) {
			return key, addr
		}
	}
	t.Fatal("fixture address construction failed")
	return nil, nil
}
func r57NativeSign(t *testing.T, c *vm.VMTestContext, tx *transaction.Transaction, key, guardian crypto.PrivateKey) {
	t.Helper()
	tx.ChainID = integrationTests.ChainID
	if tx.Version == 0 {
		tx.Version = core.InitialVersionOfTransaction
	}
	message, err := tx.GetDataForSigning(integrationTests.TestAddressPubkeyConverter, integrationTests.TestTxSignMarshalizer, integrationTests.TestTxSignHasher)
	require.NoError(t, err)
	tx.Signature, err = integrationTests.TestSingleSigner.Sign(key, message)
	require.NoError(t, err)
	if guardian != nil {
		tx.GuardianSignature, err = integrationTests.TestSingleSigner.Sign(guardian, message)
		require.NoError(t, err)
	}
	raw, err := c.Marshalizer.Marshal(tx)
	require.NoError(t, err)
	intercepted, err := txowner.NewInterceptedTransaction(raw, c.Marshalizer, integrationTests.TestTxSignMarshalizer,
		integrationTests.TestHasher, integrationTests.TestKeyGenForAccounts, integrationTests.TestSingleSigner,
		integrationTests.TestAddressPubkeyConverter, c.ShardCoordinator, c.EconomicsData, &testscommon.WhiteListHandlerStub{},
		smartContract.NewArgumentParser(), integrationTests.ChainID, c.EnableEpochsHandler.IsFlagEnabled(common.TransactionSignedWithTxHashFlag),
		integrationTests.TestTxSignHasher, versioning.NewTxVersionChecker(core.InitialVersionOfTransaction), c.EnableEpochsHandler)
	require.NoError(t, err)
	require.NoError(t, intercepted.CheckValidity())
	require.False(t, intercepted.RequiresDRWANativeValidationReceipt())
}

func TestR57OrdinaryNativeVMOracle(t *testing.T) {
	var records []r57NativeStep
	t.Run("guarded", func(t *testing.T) {
		c := prepareTestContextForGuardedAccounts(t)
		defer c.Close()
		ownerKey, alice := r57NativeAccount(t, c, "owner")
		guardianKey, bob := r57NativeAccount(t, c, "guardian")
		_, david := r57NativeAccount(t, c, "recipient")
		for _, a := range [][]byte{alice, bob, david} {
			_, err := vm.CreateAccount(c.Accounts, a, 0, new(big.Int).Set(initialMint))
			require.NoError(t, err)
		}
		_, err := c.Accounts.Commit()
		require.NoError(t, err)
		do := func(name string, tx *transaction.Transaction) {
			c.CreateBlockStarted()
			c.CleanIntermediateTransactions(t)
			c.TxsLogsProcessor.Clean()
			var guardian crypto.PrivateKey
			if len(tx.GuardianAddr) != 0 {
				guardian = guardianKey
			}
			r57NativeSign(t, c, tx, ownerKey, guardian)
			rc, err := c.TxProcessor.ProcessTransaction(tx)
			require.NoError(t, err)
			require.Equal(t, vmcommon.Ok, rc)
			records = append(records, r57NativeCapture(t, name, c, tx, rc))
		}
		do("set-guardian", vm.CreateTransaction(0, big.NewInt(0), alice, alice, gasPrice, setGuardianGas+transferGas, []byte("SetGuardian@"+hex.EncodeToString(bob)+"@"+hex.EncodeToString(uuid))))
		c.EpochNotifier.CheckEpoch(&block.Header{Epoch: vm.EpochGuardianDelay})
		do("guard-account", vm.CreateTransaction(1, big.NewInt(0), alice, alice, gasPrice, guardAccountGas+transferGas, []byte("GuardAccount")))
		a := qualNativeGuardianAccount(t, c, alice)
		require.True(t, a.IsGuarded())
		tx := vm.CreateTransaction(2, big.NewInt(13), alice, david, gasPrice, guardianSigVerificationGas+transferGas, nil)
		tx.GuardianAddr = bob
		tx.Version = txWithOptionVersion
		tx.Options |= transaction.MaskGuardedTransaction
		do("guarded-transfer", tx)
		require.Equal(t, uint64(3), getNonce(c, alice))
	})
	t.Run("cross-shard-async", func(t *testing.T) {
		epochs := config.EnableEpochs{DynamicGasCostForDataTrieStorageLoadEnableEpoch: integrationTests.UnreachableEpoch}
		nodes := make([]*vm.VMTestContext, 3)
		for i := range nodes {
			c, err := vm.CreatePreparedTxProcessorWithVMsMultiShard(uint32(i), epochs, 1)
			require.NoError(t, err)
			nodes[i] = c
			defer c.Close()
		}
		sourceKey, source := r57NativeAccount(t, nodes[2], "async-source")
		owners := [][]byte{[]byte("12345678901234567890123456789010"), []byte("12345678901234567890123456789011"), source}
		for i, a := range owners {
			require.Equal(t, uint32(i), nodes[i].ShardCoordinator.ComputeId(a))
			_, err := vm.CreateAccount(nodes[i].Accounts, a, 0, big.NewInt(1000000000))
			require.NoError(t, err)
		}
		firstAcc, err := nodes[0].Accounts.LoadAccount(owners[0])
		require.NoError(t, err)
		first := utils.DoDeploySecond(t, nodes[0], "testdata/first/output/first.wasm", firstAcc, 10, 50000, nil, big.NewInt(50))
		secondAcc, err := nodes[1].Accounts.LoadAccount(owners[1])
		require.NoError(t, err)
		second := utils.DoDeploySecond(t, nodes[1], "testdata/second/output/async.wasm", secondAcc, 10, 50000, [][]byte{[]byte(hex.EncodeToString(first))}, big.NewInt(50))
		clean := func(c *vm.VMTestContext) {
			c.CreateBlockStarted()
			c.CleanIntermediateTransactions(t)
			c.TxsLogsProcessor.Clean()
		}
		tx := vm.CreateTransaction(0, big.NewInt(0), owners[2], second, 10, 5000000, []byte("doSomething"))
		r57NativeSign(t, nodes[2], tx, sourceKey, nil)
		for _, i := range []int{2, 1} {
			c := nodes[i]
			clean(c)
			rc, err := c.TxProcessor.ProcessTransaction(tx)
			require.NoError(t, err)
			require.Equal(t, vmcommon.Ok, rc)
			records = append(records, r57NativeCapture(t, fmt.Sprintf("async-transaction-shard-%d", i), c, tx, rc))
		}
		next := nodes[1].GetIntermediateTransactions(t)
		require.NotEmpty(t, next)
		call, ok := next[0].(*smartContractResult.SmartContractResult)
		require.True(t, ok)
		require.Equal(t, vmData.AsynchronousCall, call.CallType)
		clean(nodes[0])
		utils.ProcessSCRResult(t, nodes[0], call, vmcommon.Ok, nil)
		records = append(records, r57NativeCapture(t, "async-call", nodes[0], call, vmcommon.Ok))
		next = nodes[0].GetIntermediateTransactions(t)
		require.NotEmpty(t, next)
		callback, ok := next[0].(*smartContractResult.SmartContractResult)
		require.True(t, ok)
		require.Equal(t, vmData.AsynchronousCallBack, callback.CallType)
		clean(nodes[1])
		utils.ProcessSCRResult(t, nodes[1], callback, vmcommon.Ok, nil)
		records = append(records, r57NativeCapture(t, "async-callback", nodes[1], callback, vmcommon.Ok))
		require.Equal(t, big.NewInt(49837650), nodes[1].TxFeeHandler.GetAccumulatedFees(), "native callback fee")
	})
	raw, err := json.MarshalIndent(records, "", "  ")
	require.NoError(t, err)
	raw = append(raw, '\n')
	if path := os.Getenv("R57_ORACLE_VM_OUTPUT"); path != "" {
		require.NoError(t, os.WriteFile(path, raw, 0600))
	}
	t.Log(string(raw))
}
