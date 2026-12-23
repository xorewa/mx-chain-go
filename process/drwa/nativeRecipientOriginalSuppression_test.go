package drwa

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestY08PlainRecipientOriginalSuppressionSelection(t *testing.T) {
	shards, err := sharding.NewMultiShardCoordinator(3, 2)
	require.NoError(t, err)
	address := func(shard uint32) []byte {
		for i := 1; i < 256; i++ {
			candidate := bytes.Repeat([]byte{1}, len(core.SystemAccountAddress))
			candidate[len(candidate)-1] = byte(i)
			if shards.ComputeId(candidate) == shard && !core.IsSmartContractAddress(candidate) {
				return candidate
			}
		}
		t.Fatal("holder address not found")
		return nil
	}
	token := []byte("TOKEN-abcdef")
	tx := &nativeTx.Transaction{SndAddr: address(1), RcvAddr: address(2), Value: big.NewInt(0),
		Data: []byte(fmt.Sprintf("ESDTTransfer@%x@05", token))}
	parser := smartContract.NewArgumentParser()
	yes := func([]byte) (bool, error) { return true, nil }
	selected, err := selectSuppressedRecipientOriginal(tx, parser, shards, yes)
	require.NoError(t, err)
	require.True(t, selected)
	for name, mutate := range map[string]func(*nativeTx.Transaction){
		"source_shard":      func(v *nativeTx.Transaction) { v.SndAddr = tx.RcvAddr },
		"destination_shard": func(v *nativeTx.Transaction) { v.RcvAddr = tx.SndAddr },
		"guard":             func(v *nativeTx.Transaction) { v.GuardianAddr = tx.SndAddr },
		"relay":             func(v *nativeTx.Transaction) { v.RelayerAddr = tx.SndAddr },
		"value":             func(v *nativeTx.Transaction) { v.Value = big.NewInt(1) },
		"method":            func(v *nativeTx.Transaction) { v.Data = []byte("ordinary@00") },
		"zero_amount":       func(v *nativeTx.Transaction) { v.Data = []byte(fmt.Sprintf("ESDTTransfer@%x@00", token)) },
	} {
		t.Run(name, func(t *testing.T) {
			copyTx := *tx
			mutate(&copyTx)
			selected, err := selectSuppressedRecipientOriginal(&copyTx, parser, shards, yes)
			require.NoError(t, err)
			require.False(t, selected)
		})
	}
	selected, err = selectSuppressedRecipientOriginal(tx, parser, shards, func([]byte) (bool, error) { return false, nil })
	require.NoError(t, err)
	require.False(t, selected, "ordinary unclassified token keeps its native path")
	selected, err = selectSuppressedRecipientOriginal(tx, parser, shards, func([]byte) (bool, error) { return false, errors.New("store") })
	require.False(t, selected)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
}
