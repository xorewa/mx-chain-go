package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/stretchr/testify/require"
)

// Sweep S2 (18 Dec), route 5, the LATENT row: the destination emergency
// readiness gate of the incoming SCR preprocessor. On bfecaa63 it selects a
// result on its function name alone (emergencySCRReadiness.go L54-58) and
// only then checks its sender, receiver and call type (L60-63), so a
// contract-sent result named after the carrier is answered with
// ErrEmergencyHead, which the preprocessor joins with vm.ErrDRWAExecution for
// the block (smartContractResults.go L348-352, L652-656) and the V3 proposer
// returns from CreateMbsCrossShardDstMe (processProposal.go L104-110).
//
// The gate exists only when an emergency route is selected
// (factory/processing/drwaEmergencyRoute.go L46-67); the node binary selects
// none (cmd/node/main.go L166, node/nodeRunner.go L117-121). This test FAILS
// on bfecaa63: with the route switched on, a user-made result must not be
// selected - it takes its ordinary path - while the authentic carrier shape
// (sender the ESDT system contract, AsynchronousCall, no value, receiver this
// shard's registry system address) is still selected and checked.
func TestQualClaudeS2EmergencyReadinessIgnoresAContractResultWithTheName(t *testing.T) {
	local := f1EmergencyNew(t, 1, nil, qualSP227Rosters(t))
	local.o.args.ReplicaAuthority = &emergencyCanonicalSource{}
	ready, err := NewEmergencySCRReadiness(local.o, &x46EmergencySourceProof{}, 4096)
	require.NoError(t, err)
	contract := append(make([]byte, 8), append([]byte{0x05, 0x00}, bytes.Repeat([]byte{0xa0}, 22)...)...)
	target := append(make([]byte, 8), append([]byte{0x05, 0x00}, bytes.Repeat([]byte{0xb1}, 22)...)...)
	forged := &smartContractResult.SmartContractResult{Data: []byte(emergencyHeadCarrierFunction + "@00"),
		CallType: vmData.AsynchronousCall, Value: big.NewInt(0), SndAddr: contract, RcvAddr: target,
		OriginalTxHash: local.o.codec.hasher.Compute("claude-s2 forged emergency"), GasLimit: 1_000_000, GasPrice: 1}
	selected, available, err := ready.Ready(forged)
	t.Logf("Ready(contract-sent %s): selected=%v ready=%v err=%v", emergencyHeadCarrierFunction, selected, available, err)
	require.False(t, selected, "a contract-sent result is not the carrier")
	require.False(t, available)
	require.NoError(t, err, "no error: the result takes its ordinary path")

	authentic := *forged
	authentic.SndAddr, authentic.RcvAddr = bytes.Clone(core.ESDTSCAddress), registryDeltaSystemAddress(1)
	selected, available, err = ready.Ready(&authentic)
	require.True(t, selected, "the authentic carrier shape is still selected")
	require.False(t, available)
	require.ErrorIs(t, err, ErrEmergencyHead, "and still checked: this envelope is incomplete")

	ordinary := *forged
	ordinary.Data = []byte("ordinaryEndpoint@00")
	selected, available, err = ready.Ready(&ordinary)
	require.False(t, selected)
	require.False(t, available)
	require.NoError(t, err, "any other function name is not selected")
}

// Each state-free condition the two emergency gates now check before they
// select is required on its own: the authentic shape is selected (and then
// checked), and the same shape with exactly one condition broken is not
// selected and gives no error.
func TestQualClaudeS2EmergencyGatesEachShapeConditionIsRequired(t *testing.T) {
	local := f1EmergencyNew(t, 0, nil, qualSP227Rosters(t))
	local.o.args.ReplicaAuthority = &emergencyCanonicalSource{}
	shardGate, err := NewEmergencySCRReadiness(local.o, &x46EmergencySourceProof{}, 4096)
	require.NoError(t, err)
	metaGate, err := NewEmergencyCallbackReadiness(&EmergencyOutcome{replication: &emergencyReplication{}}, 4096)
	require.NoError(t, err)
	user := bytes.Repeat([]byte{9}, 32)
	carrier := func() *smartContractResult.SmartContractResult {
		return &smartContractResult.SmartContractResult{Data: []byte(emergencyHeadCarrierFunction + "@00"), CallType: vmData.AsynchronousCall,
			Value: big.NewInt(0), SndAddr: bytes.Clone(core.ESDTSCAddress), RcvAddr: registryDeltaSystemAddress(0),
			OriginalTxHash: local.o.codec.hasher.Compute("claude-s2 carrier"), GasLimit: 1, GasPrice: 1}
	}
	callback := func() *smartContractResult.SmartContractResult {
		return &smartContractResult.SmartContractResult{Data: []byte("@00@" + hexEncode([]byte(emergencyHeadCarrierFunction)) + "@"),
			CallType: vmData.AsynchronousCallBack, Value: big.NewInt(0), SndAddr: registryDeltaSystemAddress(0),
			RcvAddr: bytes.Clone(core.ESDTSCAddress), GasPrice: 1}
	}
	type gate interface {
		Ready(*smartContractResult.SmartContractResult) (bool, bool, error)
	}
	check := func(label string, g gate, scr *smartContractResult.SmartContractResult, wantSelected bool) {
		selected, ready, readyErr := g.Ready(scr)
		t.Logf("%s: selected=%v ready=%v err=%v", label, selected, ready, readyErr)
		require.Equal(t, wantSelected, selected, label)
		require.False(t, ready, label)
		if wantSelected {
			require.ErrorIs(t, readyErr, ErrEmergencyHead, label+": selected and checked")
		} else {
			require.NoError(t, readyErr, label)
		}
	}
	check("shard: authentic shape", shardGate, carrier(), true)
	mutate := func(base func() *smartContractResult.SmartContractResult, change func(*smartContractResult.SmartContractResult)) *smartContractResult.SmartContractResult {
		scr := base()
		change(scr)
		return scr
	}
	check("shard: direct call", shardGate, mutate(carrier, func(s *smartContractResult.SmartContractResult) { s.CallType = vmData.DirectCall }), false)
	check("shard: with value", shardGate, mutate(carrier, func(s *smartContractResult.SmartContractResult) { s.Value = big.NewInt(1) }), false)
	check("shard: nil value", shardGate, mutate(carrier, func(s *smartContractResult.SmartContractResult) { s.Value = nil }), false)
	check("shard: user sender", shardGate, mutate(carrier, func(s *smartContractResult.SmartContractResult) { s.SndAddr = bytes.Clone(user) }), false)
	check("shard: user receiver", shardGate, mutate(carrier, func(s *smartContractResult.SmartContractResult) { s.RcvAddr = bytes.Clone(user) }), false)
	check("shard: another shard's registry address", shardGate, mutate(carrier, func(s *smartContractResult.SmartContractResult) { s.RcvAddr = registryDeltaSystemAddress(1) }), false)

	check("meta: authentic shape", metaGate, callback(), true)
	check("meta: async call", metaGate, mutate(callback, func(s *smartContractResult.SmartContractResult) { s.CallType = vmData.AsynchronousCall }), false)
	check("meta: with value", metaGate, mutate(callback, func(s *smartContractResult.SmartContractResult) { s.Value = big.NewInt(1) }), false)
	check("meta: nil value", metaGate, mutate(callback, func(s *smartContractResult.SmartContractResult) { s.Value = nil }), false)
	check("meta: receiver not the ESDT contract", metaGate, mutate(callback, func(s *smartContractResult.SmartContractResult) { s.RcvAddr = bytes.Clone(core.SystemAccountAddress) }), false)
	check("meta: user sender", metaGate, mutate(callback, func(s *smartContractResult.SmartContractResult) { s.SndAddr = bytes.Clone(user) }), false)
	check("meta: empty sender", metaGate, mutate(callback, func(s *smartContractResult.SmartContractResult) { s.SndAddr = nil }), false)
	check("meta: short sender", metaGate, mutate(callback, func(s *smartContractResult.SmartContractResult) { s.SndAddr = registryDeltaSystemAddress(0)[1:] }), false)
}
