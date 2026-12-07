package processorV2

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Native result constructor structure only: canonical delivery, protected
// credit, resource allocation and publication are NOT satisfied by this
// bounded fixture. It never invokes the native application or adds a result.
func TestQualF4NativeDestinationSettlementBaseline(t *testing.T) {
	sc := sp280AccountingProcessor(t)
	remote, local := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	require.False(t, sc.isSelfShard(remote))
	require.True(t, sc.isSelfShard(local))
	tx := &transaction.Transaction{SndAddr: remote, RcvAddr: local, Value: big.NewInt(0),
		Nonce: 7, GasLimit: 100, GasPrice: 5}
	hash, err := core.CalculateHash(sc.marshalizer, sc.hasher, tx)
	require.NoError(t, err)
	out := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: 20}
	result, err := sc.nativeDestinationSettlementBaseline(tx, hash, out, 11)
	require.NoError(t, err)
	require.Equal(t, local, result.SndAddr)
	require.Equal(t, remote, result.RcvAddr)
	require.Equal(t, hash, result.PrevTxHash)
	require.Equal(t, hash, result.OriginalTxHash)
	require.Equal(t, uint64(8), result.Nonce)
	require.Equal(t, uint64(11), result.GasLimit)
	require.Equal(t, tx.GasPrice, result.GasPrice)
	require.Zero(t, result.Value.Sign())
	require.Equal(t, vmData.DirectCall, result.CallType)
	require.Empty(t, result.Data) // sole protected result codec owns Data
	require.Empty(t, result.RelayerAddr)
	require.Empty(t, result.ReturnMessage)
}
