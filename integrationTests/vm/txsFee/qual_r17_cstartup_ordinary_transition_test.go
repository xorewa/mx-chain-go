package txsFee

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"testing"

	nativeCore "github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/integrationTests"
	"github.com/multiversx/mx-chain-go/integrationTests/vm"
	"github.com/multiversx/mx-chain-go/integrationTests/vm/txsFee/utils"
	"github.com/multiversx/mx-chain-go/sharding"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type r17OrdinaryTransitionObservation struct {
	Phase     string
	Roots     [2]string
	Journals  [2]int
	Forwarded [2][]string
	Outcome   string
}

// FUNCTIONAL: ordinary-token control using the existing upstream VM test
// initializer and the shipped activation configuration. The trace contains
// committed account roots and exact serialized intermediate results, in
// forwarder order. The identical test is replayed on upstream 5123176d1f.
// These are not authenticated cross-shard receipts or admitted runtime data.
func TestQualR17CStartupOrdinaryTransition(t *testing.T) {
	epochs, err := common.LoadEpochConfig("../../../cmd/node/config/enableEpochs.toml")
	require.NoError(t, err)
	rounds, err := common.LoadRoundConfig("../../../cmd/node/config/enableRounds.toml")
	require.NoError(t, err)
	transition := epochs.EnableEpochs.SCProcessorV2EnableEpoch
	require.Positive(t, transition)

	var contexts [2]*vm.VMTestContext
	for shard := uint32(0); shard < uint32(len(contexts)); shard++ {
		coordinator, createErr := sharding.NewMultiShardCoordinator(3, shard)
		require.NoError(t, createErr)
		contexts[shard], createErr = vm.CreatePreparedTxProcessorWithVMsWithShardCoordinatorAndRoundConfig(
			epochs.EnableEpochs, *rounds, coordinator, 1)
		require.NoError(t, createErr)
		t.Cleanup(contexts[shard].Close)
		contexts[shard].EpochNotifier.CheckEpoch(&block.Header{Epoch: transition - 1})
		require.False(t, contexts[shard].EnableEpochsHandler.IsFlagEnabled(common.SCProcessorV2Flag))
	}
	source, destination := contexts[0], contexts[1]

	// The same ordinary synthetic account and transfer values as the retained
	// TestQualDRWADelayedNativeEffects experiment, not deployment parameters.
	sender, receiver := bytes.Repeat([]byte{0x31}, 32), bytes.Repeat([]byte{0x31}, 32)
	sender[31], receiver[31] = 0, 1
	require.Equal(t, uint32(0), source.ShardCoordinator.ComputeId(sender))
	require.Equal(t, uint32(1), source.ShardCoordinator.ComputeId(receiver))
	token := []byte("QUAL-ababab")
	utils.CreateAccountWithESDTBalance(t, source.Accounts, sender, big.NewInt(100000000), token, 0, big.NewInt(1000), uint32(nativeCore.Fungible))
	utils.CreateAccountWithESDTBalance(t, destination.Accounts, receiver, big.NewInt(0), token, 0, big.NewInt(10), uint32(nativeCore.Fungible))

	observe := func(phase, outcome string) r17OrdinaryTransitionObservation {
		t.Helper()
		observation := r17OrdinaryTransitionObservation{Phase: phase, Outcome: outcome}
		for i, ctx := range contexts {
			root, rootErr := ctx.Accounts.RootHash()
			require.NoError(t, rootErr)
			require.NotEmpty(t, root)
			observation.Roots[i] = hex.EncodeToString(root)
			observation.Journals[i] = ctx.Accounts.JournalLen()
			require.Zero(t, observation.Journals[i], phase)
			observation.Forwarded[i] = []string{}
			for _, intermediate := range ctx.GetIntermediateTransactions(t) {
				raw, marshalErr := integrationTests.TestMarshalizer.Marshal(intermediate)
				require.NoError(t, marshalErr)
				observation.Forwarded[i] = append(observation.Forwarded[i], hex.EncodeToString(raw))
			}
		}
		return observation
	}

	initial := observe("initial", "")
	tx := utils.CreateESDTTransferTx(0, sender, receiver, token, big.NewInt(30), 10, 100000)
	tx.Version = 1
	original, err := integrationTests.TestMarshalizer.Marshal(tx)
	require.NoError(t, err)
	code, err := source.TxProcessor.ProcessTransaction(tx)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	_, err = source.Accounts.Commit()
	require.NoError(t, err)
	utils.CheckESDTBalance(t, source, sender, token, big.NewInt(970))
	utils.CheckESDTBalance(t, destination, receiver, token, big.NewInt(10))
	debit := observe("source-debit", code.String())
	require.NotEqual(t, initial.Roots[0], debit.Roots[0])
	require.Equal(t, initial.Roots[1], debit.Roots[1])

	destination.EpochNotifier.CheckEpoch(&block.Header{Epoch: transition})
	require.True(t, destination.EnableEpochsHandler.IsFlagEnabled(common.SCProcessorV2Flag))
	afterTransition := observe("processor-transition", "")
	require.Equal(t, debit.Roots, afterTransition.Roots)
	require.Equal(t, debit.Forwarded, afterTransition.Forwarded)
	code, err = destination.TxProcessor.ProcessTransaction(tx)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	_, err = destination.Accounts.Commit()
	require.NoError(t, err)
	utils.CheckESDTBalance(t, source, sender, token, big.NewInt(970))
	utils.CheckESDTBalance(t, destination, receiver, token, big.NewInt(40))
	credit := observe("destination-credit", code.String())
	require.Equal(t, debit.Roots[0], credit.Roots[0])
	require.NotEqual(t, debit.Roots[1], credit.Roots[1])
	unchanged, err := integrationTests.TestMarshalizer.Marshal(tx)
	require.NoError(t, err)
	require.Equal(t, original, unchanged)

	trace, err := json.Marshal([]r17OrdinaryTransitionObservation{initial, debit, afterTransition, credit})
	require.NoError(t, err)
	t.Logf("CSTARTUP_ORDINARY_TRACE %s", trace)
	// The exact upstream 5123176d1f observation, measured by replaying
	// this fixture against that node with identical shipped configuration.
	// Keep the oracle fixed when the descendant is tested.
	require.Equal(t, "b1bc26c03ff2019c661675f58aaea6a431893028860a071517794f63df310ebf", fmt.Sprintf("%x", sha256.Sum256(trace)))
}
