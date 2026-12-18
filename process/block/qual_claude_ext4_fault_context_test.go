package block

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Entry 323: every refused capture reaches the owner with the native save
// that refused it and the coordinates of the header being processed. The
// native writes themselves stay identical to the ordinary save owner.
func TestClaudeExt4NativeWindowFaultCarriesSaveContext(t *testing.T) {
	fixture, _ := r22NativeBlockWriterFixture(t)
	ordinary := fixture(nil)
	faulty := &r17WindowOwner{failure: vm.ErrDRWAExecution}
	var self uint32
	require.Equal(t, ordinary, fixture(func(bp *baseProcessor) {
		bp.drwaFinalityImport = &r17WindowImport{faulty}
		self = bp.shardCoordinator.SelfId()
	}))
	want := []process.DRWANativeWindowFault{
		{Operation: "pin BlockHeaderUnit", HeaderShard: 0},
		{Operation: "pin ProofsUnit", HeaderShard: 0},
		{Operation: "pin MetaBlockUnit", HeaderShard: core.MetachainShardId},
		{Operation: "pin ProofsUnit", HeaderShard: core.MetachainShardId},
		{Operation: "pin ExecutionResultsUnit", HeaderShard: self},
	}
	require.Len(t, faulty.faults, len(want))
	for i, err := range faulty.faults {
		var fault *process.DRWANativeWindowFault
		require.True(t, errors.As(err, &fault), "fault %d", i)
		require.Equal(t, want[i].Operation, fault.Operation)
		require.Equal(t, self, fault.SelfShard)
		require.Equal(t, want[i].HeaderShard, fault.HeaderShard)
		require.Equal(t, uint32(0), fault.Epoch)
		require.Equal(t, uint64(2), fault.Round)
		require.Equal(t, uint64(1), fault.Nonce)
		require.ErrorIs(t, err, vm.ErrDRWAExecution)
		require.Contains(t, err.Error(), want[i].Operation)
	}

	bp := getDefaultBaseProcessor()
	advance := &r17WindowOwner{failure: vm.ErrDRWAExecution}
	bp.drwaFinalityImport = &r17WindowImport{advance}
	settled := &block.HeaderV3{ShardID: 1, Epoch: 9, Round: 860, Nonce: 851, LastExecutionResult: &block.ExecutionResultInfo{}}
	bp.advanceNativeWindow(settled, []byte("settled"))
	require.Len(t, advance.faults, 1)
	var fault *process.DRWANativeWindowFault
	require.True(t, errors.As(advance.faults[0], &fault))
	require.Equal(t, process.DRWANativeWindowFault{Operation: "advance settled window", SelfShard: bp.shardCoordinator.SelfId(),
		HeaderShard: 1, Epoch: 9, Round: 860, Nonce: 851, Err: vm.ErrDRWAExecution}, *fault)
	require.Equal(t, "advance settled window (self shard 0, header shard 1, epoch 9, round 860, nonce 851): "+vm.ErrDRWAExecution.Error(), fault.Error())

	// A non-V3 settled header and an absent owner never reach the owner.
	bp.advanceNativeWindow(&block.Header{Nonce: 3}, []byte("legacy"))
	require.Len(t, advance.faults, 1)
}
