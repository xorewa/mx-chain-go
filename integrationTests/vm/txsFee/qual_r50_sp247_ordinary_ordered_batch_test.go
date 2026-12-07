package txsFee

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/integrationTests/vm"
	"github.com/multiversx/mx-chain-go/integrationTests/vm/txsFee/utils"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/sharding"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Native ordinary P15 regression: each source processor constructs the sole
// ordinary delivery; the destination processes that exact result. No
// regulated membership, admission, authenticated DRWA outcome or new
// transport is supplied. The input schedule and balances are test-scoped.
func TestQualR50SP247OrdinaryOrderedNativeBatch(t *testing.T) {
	epochs, err := common.LoadEpochConfig(qualDRWADelayedConfigPath(t, "enableEpochs.toml"))
	require.NoError(t, err)
	rounds, err := common.LoadRoundConfig(qualDRWADelayedConfigPath(t, "enableRounds.toml"))
	require.NoError(t, err)
	aToken := []byte("FIRST-abcdef")
	bToken := []byte("SECOND-abcdef")
	type leg struct {
		asset    []byte
		quantity int64
	}
	// Distinct ordered representations of the same aggregate. The native
	// EGLD leg stays distinct from either ordinary ESDT identifier.
	legs := []leg{{aToken, 2}, {[]byte(vmcommon.EGLDIdentifier), 5}, {bToken, 4}, {aToken, 7}}
	for caseID := uint32(0); caseID < 6; caseID++ {
		from, success := caseID%3, caseID < 3
		mode := "settled"
		if !success {
			mode = "ordinary_insufficient_funds"
		}
		t.Run(fmt.Sprintf("source_%d/%s", from, mode), func(t *testing.T) {
			to := (from + 1) % 3
			third := (from + 2) % 3
			contexts := make([]*vm.VMTestContext, 3)
			for i := range contexts {
				coord, e := sharding.NewMultiShardCoordinator(3, uint32(i))
				require.NoError(t, e)
				contexts[i], e = vm.CreatePreparedTxProcessorWithVMsWithShardCoordinatorAndRoundConfig(epochs.EnableEpochs, *rounds, coord, 1)
				require.NoError(t, e)
				t.Cleanup(contexts[i].Close)
				contexts[i].EpochNotifier.CheckEpoch(&block.Header{Epoch: 1})
				require.True(t, contexts[i].EnableEpochsHandler.IsFlagEnabled(common.EGLDInESDTMultiTransferFlag))
				require.True(t, contexts[i].EnableEpochsHandler.IsFlagEnabled(common.SCProcessorV2Flag))
			}
			source, destination, untouched := contexts[from], contexts[to], contexts[third]
			sender, recipient := bytes.Repeat([]byte{0x31}, 32), bytes.Repeat([]byte{0x42}, 32)
			sender[31], recipient[31] = byte(from), byte(to)
			require.Equal(t, from, source.ShardCoordinator.ComputeId(sender))
			require.Equal(t, to, destination.ShardCoordinator.ComputeId(recipient))
			const senderEGLD, recipientEGLD = int64(100000000), int64(17)
			utils.CreateAccountWithESDTBalance(t, source.Accounts, sender, big.NewInt(senderEGLD), aToken, 0, big.NewInt(100), uint32(core.Fungible))
			bBalance := int64(200)
			if !success {
				bBalance = 2 // A routine ordinary insufficient-funds case.
			}
			utils.CreateAccountWithESDTBalance(t, source.Accounts, sender, big.NewInt(0), bToken, 0, big.NewInt(bBalance), uint32(core.Fungible))
			utils.CreateAccountWithESDTBalance(t, destination.Accounts, recipient, big.NewInt(recipientEGLD), aToken, 0, big.NewInt(10), uint32(core.Fungible))
			utils.CreateAccountWithESDTBalance(t, destination.Accounts, recipient, big.NewInt(0), bToken, 0, big.NewInt(20), uint32(core.Fungible))
			root, e := untouched.Accounts.RootHash()
			require.NoError(t, e)
			root = bytes.Clone(root)
			journal := untouched.Accounts.JournalLen()
			destinationRoot, e := destination.Accounts.RootHash()
			require.NoError(t, e)
			destinationRoot = bytes.Clone(destinationRoot)
			destinationJournal := destination.Accounts.JournalLen()

			// Rotate the ordered input across all three shard combinations.
			parts := []string{core.BuiltInFunctionMultiESDTNFTTransfer, hex.EncodeToString(recipient), "04"}
			carrierParts := []string{core.BuiltInFunctionMultiESDTNFTTransfer, "04"}
			for i := range legs {
				item := legs[(i+int(from))%len(legs)]
				triple := []string{hex.EncodeToString(item.asset), "00", hex.EncodeToString(big.NewInt(item.quantity).Bytes())}
				parts = append(parts, triple...)
				carrierParts = append(carrierParts, triple...)
			}
			tx := vm.CreateTransaction(0, big.NewInt(0), sender, sender, 10, 1000000, []byte(strings.Join(parts, "@")))
			code, e := source.TxProcessor.ProcessTransaction(tx)
			if !success {
				require.Equal(t, vmcommon.UserError, code)
				require.ErrorIs(t, e, process.ErrFailedTransaction)
				for _, item := range source.GetIntermediateTransactions(t) {
					scr, ok := item.(*smartContractResult.SmartContractResult)
					require.False(t, ok && bytes.Equal(scr.RcvAddr, recipient), "no partial batch delivery")
				}
				committed, err := source.Accounts.Commit()
				require.NoError(t, err)
				require.NoError(t, source.Accounts.RecreateTrie(holders.NewDefaultRootHashesHolder(committed)))
				require.Zero(t, source.Accounts.JournalLen())
				utils.CheckESDTBalance(t, source, sender, aToken, big.NewInt(100))
				utils.CheckESDTBalance(t, source, sender, bToken, big.NewInt(bBalance))
				utils.CheckESDTBalance(t, destination, recipient, aToken, big.NewInt(10))
				utils.CheckESDTBalance(t, destination, recipient, bToken, big.NewInt(20))
				require.Equal(t, big.NewInt(recipientEGLD), getBalance(destination, recipient))
				fees := source.TxFeeHandler.GetAccumulatedFees()
				require.Equal(t, new(big.Int).SetUint64(tx.GasLimit*tx.GasPrice), fees)
				require.Equal(t, big.NewInt(senderEGLD), new(big.Int).Add(getBalance(source, sender), fees))
				require.Equal(t, uint64(1), getNonce(source, sender))
				require.Zero(t, getNonce(destination, recipient))
				destinationAfter, err := destination.Accounts.RootHash()
				require.NoError(t, err)
				require.Equal(t, destinationRoot, destinationAfter)
				require.Equal(t, destinationJournal, destination.Accounts.JournalLen())
				require.Zero(t, destination.TxFeeHandler.GetAccumulatedFees().Sign())
				again, err := untouched.Accounts.RootHash()
				require.NoError(t, err)
				require.Equal(t, root, again)
				require.Equal(t, journal, untouched.Accounts.JournalLen())
				return
			}
			require.NoError(t, e)
			require.Equal(t, vmcommon.Ok, code)
			var delivery *smartContractResult.SmartContractResult
			for _, item := range source.GetIntermediateTransactions(t) {
				scr, ok := item.(*smartContractResult.SmartContractResult)
				if ok && bytes.Equal(scr.RcvAddr, recipient) {
					require.Nil(t, delivery, "one ordinary batch delivery")
					delivery = scr
				}
			}
			require.NotNil(t, delivery)
			require.Equal(t, strings.Join(carrierParts, "@"), string(delivery.Data))
			require.Zero(t, delivery.Value.Sign())
			// Source debit and untouched destination balances before delivery.
			utils.CheckESDTBalance(t, source, sender, aToken, big.NewInt(91))
			utils.CheckESDTBalance(t, source, sender, bToken, big.NewInt(196))
			utils.CheckESDTBalance(t, destination, recipient, aToken, big.NewInt(10))
			utils.CheckESDTBalance(t, destination, recipient, bToken, big.NewInt(20))
			require.Equal(t, big.NewInt(recipientEGLD), getBalance(destination, recipient))

			code, e = destination.ScProcessor.ProcessSmartContractResult(delivery)
			require.NoError(t, e)
			require.Equal(t, vmcommon.Ok, code)
			for _, c := range []*vm.VMTestContext{source, destination} {
				committed, e := c.Accounts.Commit()
				require.NoError(t, e)
				require.NoError(t, c.Accounts.RecreateTrie(holders.NewDefaultRootHashesHolder(committed)))
				require.Zero(t, c.Accounts.JournalLen())
			}
			utils.CheckESDTBalance(t, source, sender, aToken, big.NewInt(91))
			utils.CheckESDTBalance(t, source, sender, bToken, big.NewInt(196))
			utils.CheckESDTBalance(t, destination, recipient, aToken, big.NewInt(19))
			utils.CheckESDTBalance(t, destination, recipient, bToken, big.NewInt(24))
			require.Equal(t, big.NewInt(recipientEGLD+5), getBalance(destination, recipient))
			require.Equal(t, uint64(1), getNonce(source, sender))
			require.Zero(t, getNonce(destination, recipient))
			totalEGLD := new(big.Int).Add(getBalance(source, sender), getBalance(destination, recipient))
			totalEGLD.Add(totalEGLD, source.TxFeeHandler.GetAccumulatedFees())
			totalEGLD.Add(totalEGLD, destination.TxFeeHandler.GetAccumulatedFees())
			require.Equal(t, big.NewInt(senderEGLD+recipientEGLD), totalEGLD)
			again, e := untouched.Accounts.RootHash()
			require.NoError(t, e)
			require.Equal(t, root, again)
			require.Equal(t, journal, untouched.Accounts.JournalLen())
		})
	}
}
