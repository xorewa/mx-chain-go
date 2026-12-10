package block_test

import (
	"bytes"
	"errors"
	"math/big"
	"sync/atomic"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/endProcess"
	blproc "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/statusHandler"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Exercise the local scheduler's status read with clean committed stores.
// The healthy control reaches the existing header hook, whose labelled sentinel
// terminates the fixture before block production. No transaction runs.
func TestQualF1CovMetaLegacyOwnedStatusRead(t *testing.T) {
	user, peer := qualSP221NewBlockStore(t), qualSP221NewBlockStore(t)
	status := statusHandler.NewProcessStatusHandler()
	core, dc, boot, sc := createMockComponentHolders()
	core.ProcessStatusHandlerField = status
	args := createMockMetaArguments(core, dc, boot, sc)
	args.AccountsDB[state.UserAccountsState], args.AccountsDB[state.PeerAccountsState] = user, peer
	args.DRWARollbackEnforced = true
	source := &r38LeaseStatusVM{VMExecutionHandlerStub: &mock.VMExecutionHandlerStub{}, healthyReads: 100}
	args.VmContainer = &mock.VMContainerMock{GetCalled: func([]byte) (vmcommon.VMExecutionHandler, error) { return source, nil }}
	stop := make(chan endProcess.ArgEndProcess, 1)
	var stopReads atomic.Int64
	qualDRWAObserveStop(&args.ArgBaseProcessor, stop, &stopReads)
	marker := errors.New("ordinary test header boundary")
	calls := 0
	args.BlockChainHook = &testscommon.BlockChainHookStub{SetCurrentHeaderCalled: func(data.HeaderHandler) error { calls++; return marker }}
	processor, err := blproc.NewMetaProcessor(args)
	require.NoError(t, err)
	header := func() *block.MetaBlock {
		return &block.MetaBlock{Nonce: 37, Round: 38, Epoch: 1, AccumulatedFeesInEpoch: big.NewInt(0), DevFeesInEpoch: big.NewInt(0)}
	}
	noTime := func() bool { t.Fatal("unexpected block production"); return false }
	checkStores := func() {
		t.Helper()
		for _, s := range []*qualSP221BlockStore{user, peer} {
			root, rootErr := s.RootHash()
			require.NoError(t, rootErr)
			require.Equal(t, bytes.Clone(s.root), root)
			require.Zero(t, s.JournalLen())
		}
		require.True(t, status.TrySetBusy("lease released on return"))
		status.SetIdle()
	}
	source.reads = 0
	h, b, err := processor.CreateBlock(header(), noTime)
	require.ErrorIs(t, err, marker)
	require.Nil(t, h)
	require.Nil(t, b)
	require.Equal(t, 2, source.reads)
	require.Equal(t, 1, calls)
	require.Empty(t, stop)
	checkStores()

	source.reads, source.healthyReads = 0, 1
	input := header()
	h, b, err = processor.CreateBlock(input, noTime)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Nil(t, h)
	require.Nil(t, b)
	require.Equal(t, header(), input)
	require.Equal(t, 2, source.reads)
	require.Equal(t, 1, calls, "owned refusal must precede the header hook")
	checkStores()
	qualDRWAAssertStop(t, stop, true)
}
