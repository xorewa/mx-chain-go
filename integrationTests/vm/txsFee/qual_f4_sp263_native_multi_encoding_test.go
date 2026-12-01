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
	"github.com/multiversx/mx-chain-go/integrationTests/vm"
	"github.com/multiversx/mx-chain-go/integrationTests/vm/txsFee/utils"
	"github.com/multiversx/mx-chain-go/sharding"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Ordinary native multi-transfer encoding and accounting across the actual
// V1/V2 selection with a native multi-transfer-enabled V1 fixture. Delivery uses the processor-produced SCR. No
// protected carrier, authority, or regulated effect is fabricated.
func TestQualF4SP263OrdinaryMultiEncodingAcrossProcessors(t *testing.T) {
	epochs, err := common.LoadEpochConfig(qualDRWADelayedConfigPath(t, "enableEpochs.toml"))
	require.NoError(t, err)
	// The loaded candidate activates multi-transfer at the same epoch as
	// V2. For a separate compatibility experiment enable that ordinary
	// upstream operation one epoch earlier, in this test copy only.
	epochs.EnableEpochs.ESDTMultiTransferEnableEpoch = 0
	epochs.EnableEpochs.ESDTEnableEpoch = 0
	rounds, err := common.LoadRoundConfig(qualDRWADelayedConfigPath(t, "enableRounds.toml"))
	require.NoError(t, err)
	for shard := uint32(0); shard < 3; shard++ {
		for _, sourceEpoch := range []uint32{0, 1} {
			t.Run(fmt.Sprintf("shard_%d/epoch_%d", shard, sourceEpoch), func(t *testing.T) {
				recipientShard := (shard + 1) % 3
				contexts := make([]*vm.VMTestContext, 3)
				for i := range contexts {
					coordinator, e := sharding.NewMultiShardCoordinator(3, uint32(i))
					require.NoError(t, e)
					contexts[i], e = vm.CreatePreparedTxProcessorWithVMsWithShardCoordinatorAndRoundConfig(
						epochs.EnableEpochs, *rounds, coordinator, 1)
					require.NoError(t, e)
					t.Cleanup(contexts[i].Close)
				}
				source, destination, untouched := contexts[shard], contexts[recipientShard], contexts[(shard+2)%3]
				source.EpochNotifier.CheckEpoch(&block.Header{Epoch: sourceEpoch})
				destination.EpochNotifier.CheckEpoch(&block.Header{Epoch: sourceEpoch + 1})
				require.Equal(t, sourceEpoch >= 1, source.EnableEpochsHandler.IsFlagEnabled(common.SCProcessorV2Flag))
				require.True(t, destination.EnableEpochsHandler.IsFlagEnabled(common.SCProcessorV2Flag))
				sender, recipient := bytes.Repeat([]byte{0x31}, 32), bytes.Repeat([]byte{0x42}, 32)
				sender[31], recipient[31] = byte(shard), byte(recipientShard)
				require.Equal(t, shard, source.ShardCoordinator.ComputeId(sender))
				require.Equal(t, recipientShard, destination.ShardCoordinator.ComputeId(recipient))
				tokens := [][]byte{[]byte("FIRST-abcdef"), []byte("SECOND-abcdef")}
				for i, token := range tokens {
					utils.CreateAccountWithESDTBalance(t, source.Accounts, sender, big.NewInt(100000000),
						token, 0, big.NewInt(int64(100*(i+1))), uint32(core.Fungible))
					utils.CreateAccountWithESDTBalance(t, destination.Accounts, recipient, big.NewInt(0),
						token, 0, big.NewInt(int64(i+1)), uint32(core.Fungible))
				}
				root, e := untouched.Accounts.RootHash()
				require.NoError(t, e)
				journal := untouched.Accounts.JournalLen()
				parts := []string{core.BuiltInFunctionMultiESDTNFTTransfer, hex.EncodeToString(recipient), "02"}
				for i, token := range tokens {
					parts = append(parts, hex.EncodeToString(token), "00", hex.EncodeToString(big.NewInt(int64(10*(i+1))).Bytes()))
				}
				tx := vm.CreateTransaction(0, big.NewInt(0), sender, sender, 10, 1000000, []byte(strings.Join(parts, "@")))
				code, e := source.TxProcessor.ProcessTransaction(tx)
				require.NoError(t, e)
				require.Equal(t, vmcommon.Ok, code)
				var delivery *smartContractResult.SmartContractResult
				for _, item := range source.GetIntermediateTransactions(t) {
					scr, ok := item.(*smartContractResult.SmartContractResult)
					if ok && bytes.Equal(scr.RcvAddr, recipient) {
						require.Nil(t, delivery)
						delivery = scr
					}
				}
				require.NotNil(t, delivery)
				require.True(t, bytes.HasPrefix(delivery.Data, []byte(core.BuiltInFunctionMultiESDTNFTTransfer)))
				require.Zero(t, delivery.Value.Sign())
				code, e = destination.ScProcessor.ProcessSmartContractResult(delivery)
				require.NoError(t, e)
				require.Equal(t, vmcommon.Ok, code)
				for i, token := range tokens {
					utils.CheckESDTBalance(t, source, sender, token, big.NewInt(int64(90*(i+1))))
					utils.CheckESDTBalance(t, destination, recipient, token, big.NewInt(int64(11*(i+1))))
				}
				again, e := untouched.Accounts.RootHash()
				require.NoError(t, e)
				require.Equal(t, root, again)
				require.Equal(t, journal, untouched.Accounts.JournalLen())
			})
		}
	}
}
