//go:build drwa_y08_measurement_qualification

package drwa

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	vmdata "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/stretchr/testify/require"
)

// TEST-ONLY consumer trace: the present same-shard terminal association and
// proposed new-route holder binding disagree on PrevTxHash. It asserts the
// exact token payload a future producer must deliver; no credit is claimed.
func TestQualY08TestOnlyReturnConsumerRequiresNewRouteHandoff(t *testing.T) {
	shards, err := sharding.NewMultiShardCoordinator(3, 1)
	require.NoError(t, err)
	address := func(shard uint32) []byte {
		for i := 1; i < 256; i++ {
			candidate := bytes.Repeat([]byte{1}, len(core.SystemAccountAddress))
			candidate[len(candidate)-1] = byte(i)
			if shards.ComputeId(candidate) == shard && !core.IsSmartContractAddress(candidate) {
				return candidate
			}
		}
		t.Fatal("synthetic holder unavailable")
		return nil
	}
	source, destination := address(1), address(2)
	hasher := blake2b.NewBlake2b()
	originalHash, envelopeHash := hasher.Compute("synthetic original"), hasher.Compute("synthetic envelope")
	token, quantity := []byte("COIN-abcdef"), bytes.Repeat([]byte{0xff}, 32)
	baseline := []byte(core.BuiltInFunctionESDTTransfer + "@" + hex.EncodeToString(token) + "@" + hex.EncodeToString(quantity) + "@757365724572726f72")
	name, args, err := smartContract.NewArgumentParser().ParseCallData(string(baseline))
	require.NoError(t, err)
	require.Equal(t, core.BuiltInFunctionESDTTransfer, name)
	require.Len(t, args, 3)
	require.Equal(t, token, args[0])
	require.Equal(t, quantity, args[1])
	require.NotEmpty(t, args[2])

	original := &nativeTx.Transaction{Nonce: 7, SndAddr: source, RcvAddr: destination, Value: new(big.Int), GasPrice: 1}
	sourceRecord := &directFTSourceRecord{identity: valueEffectIdentity{class: directFTKind, effect: hasher.Compute("effect")},
		roles:       nativeValidation.NativeOriginalSourceFacts{Sender: source, FeePayer: source, OriginalHash: originalHash},
		destination: destination, contextHash: hasher.Compute("context"), origin: SourceReceiptCoordinates{Shard: 0}}
	executed := SourceReceiptCoordinates{Shard: 2, Epoch: 9, Nonce: 17, Round: 21}
	terminal := directFTTerminalRecord{kind: directFTRefundResult, effect: sourceRecord.identity.effect,
		context: sourceRecord.contextHash, destination: executed, baseline: baseline, refundTo: source}
	result := &smartContractResult.SmartContractResult{Nonce: original.Nonce, SndAddr: destination, RcvAddr: source,
		Value: new(big.Int), GasPrice: original.GasPrice, OriginalTxHash: originalHash,
		PrevTxHash: originalHash, CallType: vmdata.DirectCall}
	require.True(t, boundDirectFTTerminalOriginal(terminal, sourceRecord, original, originalHash, result, executed))
	result.PrevTxHash = envelopeHash
	require.False(t, boundDirectFTTerminalOriginal(terminal, sourceRecord, original, originalHash, result, executed))
	selected, err := bindRecipientTerminalFacts(result, recipientTerminalFacts{source: source, destination: destination,
		envelopeHash: envelopeHash, originalHash: originalHash, destinationShard: 2}, shards, hasher.Size())
	require.NoError(t, err)
	require.True(t, selected)
	t.Logf("Y08_RETURN_PROOF full_native_payload_bytes=%d cross_shard_prev_hash_selected=true existing_same_shard_consumer=false token_credit=UNPROVED", len(baseline))
}
