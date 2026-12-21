package block_test

import (
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/data/endProcess"
	"github.com/multiversx/mx-chain-go/process"
	processBlock "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/process/factory"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// N-2 follow-up: a System VM status that reports pending native work fails
// the block entry (the same block is retried) and never requests a node stop;
// a genuine status failure still stops the node (TestQualDRWAVMStatusBlockEntries).
func TestQualClaudeN2PendingStatusNeverStopsTheNode(t *testing.T) {
	pending := fmt.Errorf("%w: cursor lags", vm.ErrDRWANativeWorkPending)
	for _, chain := range []string{"meta", "shard"} {
		t.Run(chain, func(t *testing.T) {
			statusVM := &qualDRWAStatusVM{VMExecutionHandlerStub: &mock.VMExecutionHandlerStub{}, failure: pending}
			container := &mock.VMContainerMock{GetCalled: func(key []byte) (vmcommon.VMExecutionHandler, error) {
				require.Equal(t, factory.SystemVirtualMachine, key)
				return statusVM, nil
			}}
			stop := make(chan endProcess.ArgEndProcess, 1)
			var stopReads atomic.Int64
			var processor process.BlockProcessor
			var err error
			if chain == "meta" {
				args := createMockMetaArguments(createMockComponentHolders())
				args.VmContainer = container
				args.DRWARollbackEnforced = true
				qualDRWAObserveStop(&args.ArgBaseProcessor, stop, &stopReads)
				processor, err = processBlock.NewMetaProcessor(args)
			} else {
				args := CreateMockArgumentsMultiShard(createMockComponentHolders())
				args.VmContainer = container
				args.DRWARollbackEnforced = true
				qualDRWAObserveStop(&args.ArgBaseProcessor, stop, &stopReads)
				processor, err = processBlock.NewShardProcessor(args)
			}
			require.NoError(t, err)
			_, err = processor.ProcessBlockProposal(nil, nil, nil)
			require.Same(t, pending, err, "the block entry fails with the pending status")
			err = processor.ProcessBlock(nil, nil, func() time.Duration { return time.Second })
			require.Same(t, pending, err)
			require.Zero(t, stopReads.Load(), "pending never reaches the stop channel")
			require.Empty(t, stop)
		})
	}
}
