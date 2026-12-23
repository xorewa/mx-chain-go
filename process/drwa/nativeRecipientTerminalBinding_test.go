package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	vmdata "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestY08RecipientTerminalBindingKeepsForgedResultOnOrdinaryPath(t *testing.T) {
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
		t.Fatal("holder address not found")
		return nil
	}
	hasher := blake2b.NewBlake2b()
	facts := recipientTerminalFacts{source: address(1), destination: address(2),
		envelopeHash: hasher.Compute("synthetic envelope"), originalHash: hasher.Compute("synthetic original"), destinationShard: 2}
	scr := &smartContractResult.SmartContractResult{SndAddr: facts.destination, RcvAddr: facts.source,
		OriginalTxHash: facts.originalHash, PrevTxHash: facts.envelopeHash, Value: big.NewInt(0), CallType: vmdata.DirectCall}
	selected, err := bindRecipientTerminalFacts(scr, facts, shards, hasher.Size())
	require.NoError(t, err)
	require.True(t, selected)
	for name, mutate := range map[string]func(*smartContractResult.SmartContractResult){
		"sender":        func(s *smartContractResult.SmartContractResult) { s.SndAddr = facts.source },
		"receiver":      func(s *smartContractResult.SmartContractResult) { s.RcvAddr = facts.destination },
		"previous_hash": func(s *smartContractResult.SmartContractResult) { s.PrevTxHash = hasher.Compute("other") },
		"original_hash": func(s *smartContractResult.SmartContractResult) { s.OriginalTxHash = hasher.Compute("other") },
		"relayer":       func(s *smartContractResult.SmartContractResult) { s.RelayerAddr = facts.source },
		"value":         func(s *smartContractResult.SmartContractResult) { s.Value = big.NewInt(1) },
		"call_type":     func(s *smartContractResult.SmartContractResult) { s.CallType = vmdata.AsynchronousCall },
	} {
		t.Run(name, func(t *testing.T) {
			copyResult := *scr
			mutate(&copyResult)
			selected, err := bindRecipientTerminalFacts(&copyResult, facts, shards, hasher.Size())
			require.NoError(t, err)
			require.False(t, selected)
		})
	}
	facts.envelopeHash = nil // corrupt retained source fact, not a public forgery
	selected, err = bindRecipientTerminalFacts(scr, facts, shards, hasher.Size())
	require.False(t, selected)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
}
