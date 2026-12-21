package drwa

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Sweep S3, P0 class "name-first selection then an aborting error" (test
// only; FAILS on bfecaa63 by design). Both emergency readiness gates select a
// smart-contract result by its data alone and only then check that it is the
// authentic native result; every failed check is an error. The SCR
// preprocessor joins any gate error with vm.ErrDRWAExecution
// (preprocess/smartContractResults.go L79-81, L348-352, L652-656), the
// Supernova block abort class. A user contract's cross-shard call whose data
// names the carrier (shard gate) or carries the carrier name's hex as its
// third field (metachain callback gate) is therefore a block abort of the
// destination. The gates are installed only when an emergency route is
// selected (drwaEmergencyRoute.go); the CLI of bfecaa63 selects none
// (cmd/node/main.go L164-166).
//
// Expected (the assertion): a result that is not the authentic native result
// is not selected, or is selected without an error, so that it reaches its
// ordinary refusal.
func TestQualClaudeS3EmergencyReadinessNeverAbortsAUserMadeResult(t *testing.T) {
	local := f1EmergencyNew(t, 0, nil, qualSP227Rosters(t))
	local.o.args.ReplicaAuthority = &emergencyCanonicalSource{}
	shardGate, err := NewEmergencySCRReadiness(local.o, &x46EmergencySourceProof{}, 4096)
	require.NoError(t, err)
	metaGate, err := NewEmergencyCallbackReadiness(&EmergencyOutcome{replication: &emergencyReplication{}}, 4096)
	require.NoError(t, err)

	user := bytes.Repeat([]byte{9}, 32)
	name := hex.EncodeToString([]byte(emergencyHeadCarrierFunction))
	async := "@" + hex.EncodeToString(bytes.Repeat([]byte{1}, 32)) + "@" + hex.EncodeToString(bytes.Repeat([]byte{2}, 32)) + "@00"
	result := func(callType vmData.CallType, receiver []byte, data string) *smartContractResult.SmartContractResult {
		return &smartContractResult.SmartContractResult{Value: big.NewInt(0), SndAddr: bytes.Clone(user), RcvAddr: bytes.Clone(receiver),
			Data: []byte(data), CallType: callType, GasLimit: 1_000_000, GasPrice: 1,
			OriginalTxHash: bytes.Repeat([]byte{0x32}, 32), PrevTxHash: bytes.Repeat([]byte{0x31}, 32), OriginalSender: bytes.Clone(user)}
	}
	cases := []struct {
		label string
		gate  interface {
			Ready(*smartContractResult.SmartContractResult) (bool, bool, error)
		}
		scr *smartContractResult.SmartContractResult
	}{
		// A user contract on another shard calls a contract of the gated
		// shard with a method named after the carrier.
		{"shard: async call of a user contract", shardGate, result(vmData.AsynchronousCall, bytes.Repeat([]byte{5}, 32), emergencyHeadCarrierFunction+async)},
		{"shard: direct result of a user contract", shardGate, result(vmData.DirectCall, bytes.Repeat([]byte{5}, 32), emergencyHeadCarrierFunction)},
		{"shard: to the system account", shardGate, result(vmData.AsynchronousCall, registryDeltaSystemAddress(0), emergencyHeadCarrierFunction+async)},
		// A user contract calls the metachain ESDT system contract; the
		// third field of its data is the carrier name in hex.
		{"meta: async call to the ESDT contract", metaGate, result(vmData.AsynchronousCall, core.ESDTSCAddress, "issue@00@"+name+async)},
		{"meta: direct result to the ESDT contract", metaGate, result(vmData.DirectCall, core.ESDTSCAddress, "getTokenProperties@00@"+name)},
		{"meta: to another system contract", metaGate, result(vmData.AsynchronousCall, core.SystemAccountAddress, "x@y@"+name+async)},
	}
	for _, c := range cases {
		selected, ready, readyErr := c.gate.Ready(c.scr)
		t.Logf("S3 P0 %s %q: selected=%v ready=%v err=%v", c.label, c.scr.Data, selected, ready, readyErr)
		assert.NoError(t, readyErr, "P0 %s: a user-made result selected by name alone is refused with an error, "+
			"which the SCR preprocessor turns into vm.ErrDRWAExecution", c.label)
	}
}
