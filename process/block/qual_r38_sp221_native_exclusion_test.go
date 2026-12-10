package block_test

import (
	"bytes"
	"sync/atomic"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/endProcess"
	"github.com/multiversx/mx-chain-go/process"
	blproc "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/statusHandler"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Check the native scheduling lease with clean committed local stores; no
// concurrent execution or protected operation is part of this unit fixture.
func TestQualR38SP221NativeStateOwnerLease(t *testing.T) {
	for _, chain := range []string{"shard", "meta"} {
		t.Run(chain, func(t *testing.T) {
			user, peer := qualSP221NewBlockStore(t), qualSP221NewBlockStore(t)
			status := statusHandler.NewProcessStatusHandler()
			core, dc, boot, sc := createMockComponentHolders()
			core.ProcessStatusHandlerField = status
			notifications := []bool{}
			observer := &r38NativeCommitObserver{committed: func(committed bool) {
				notifications = append(notifications, committed)
			}}
			var processor process.BlockProcessor
			var header data.HeaderHandler
			if chain == "shard" {
				args := CreateMockArguments(core, dc, boot, sc)
				args.AccountsDB[state.UserAccountsState], args.AccountsDB[state.PeerAccountsState] = user, peer
				args.DRWAFinalityImport = observer
				p, err := blproc.NewShardProcessor(args)
				require.NoError(t, err)
				processor, header = p, &block.HeaderV3{Nonce: 1}
			} else {
				args := createMockMetaArguments(core, dc, boot, sc)
				args.AccountsDB[state.UserAccountsState], args.AccountsDB[state.PeerAccountsState] = user, peer
				args.DRWAFinalityImport = observer
				p, err := blproc.NewMetaProcessor(args)
				require.NoError(t, err)
				processor, header = p, &block.MetaBlockV3{Nonce: 1}
			}
			checkCommitted := func() {
				t.Helper()
				for _, s := range []*qualSP221BlockStore{user, peer} {
					root, err := s.RootHash()
					require.NoError(t, err)
					require.Equal(t, bytes.Clone(s.root), root)
					require.Zero(t, s.JournalLen())
				}
			}
			require.True(t, user.RollbackFailureEnforced())
			require.True(t, peer.RollbackFailureEnforced())
			require.True(t, status.TrySetBusy("ordinary scheduler lease fixture"))
			require.ErrorIs(t, processor.CommitBlockProposalState(header, []byte("ordinary local header")), process.ErrBlockProcessorBusy)
			checkCommitted()
			require.Empty(t, notifications)
			require.ErrorIs(t, processor.RevertBlockProposalState(), process.ErrBlockProcessorBusy)
			checkCommitted()
			require.Empty(t, notifications)
			processor.RevertCurrentBlock()
			checkCommitted()
			require.Empty(t, notifications)
			require.False(t, status.TrySetBusy("lease must still be held"))
			status.SetIdle()

			require.NoError(t, processor.CommitBlockProposalState(header, []byte("ordinary local header")))
			checkCommitted()
			require.Equal(t, []bool{true}, notifications)
			require.True(t, status.TrySetBusy("lease released on return"))
			status.SetIdle()
			require.NoError(t, processor.RevertBlockProposalState())
			checkCommitted()
			require.Equal(t, []bool{true, false}, notifications)
			require.True(t, status.TrySetBusy("lease released on return"))
			status.SetIdle()
			processor.RevertCurrentBlock()
			checkCommitted()
			require.Equal(t, []bool{true, false, false}, notifications)
			require.True(t, status.TrySetBusy("lease released on return"))
			status.SetIdle()
		})
	}
}

// The labelled VM status models an ordinary dependency becoming unavailable.
// These tests exercise only an idle local processor with clean committed
// account stores; they do not run another candidate.
type r38LeaseStatusVM struct {
	*mock.VMExecutionHandlerStub
	reads        int
	healthyReads int
}

func (v *r38LeaseStatusVM) DRWAExecutionError() error {
	v.reads++
	if v.reads <= v.healthyReads {
		return nil
	}
	return vm.ErrDRWAExecution
}

func TestQualR38SP221OwnedStatusRefusal(t *testing.T) {
	for _, chain := range []string{"shard", "meta"} {
		for _, entry := range []string{"process", "proposal", "commit", "commit-proposal", "scheduled"} {
			if chain == "meta" && entry == "scheduled" {
				// The upstream metachain header has no scheduled support.
				continue
			}
			t.Run(chain+"/"+entry, func(t *testing.T) {
				user, peer := qualSP221NewBlockStore(t), qualSP221NewBlockStore(t)
				status := statusHandler.NewProcessStatusHandler()
				core, dc, boot, sc := createMockComponentHolders()
				core.ProcessStatusHandlerField = status
				statusVM := &r38LeaseStatusVM{VMExecutionHandlerStub: &mock.VMExecutionHandlerStub{}, healthyReads: 1}
				if entry == "commit-proposal" {
					statusVM.healthyReads = 0
				}
				container := &mock.VMContainerMock{GetCalled: func([]byte) (vmcommon.VMExecutionHandler, error) {
					return statusVM, nil
				}}
				stop := make(chan endProcess.ArgEndProcess, 1)
				var stopReads atomic.Int64
				var processor process.BlockProcessor
				var legacy, proposal data.HeaderHandler
				if chain == "shard" {
					args := CreateMockArguments(core, dc, boot, sc)
					args.AccountsDB[state.UserAccountsState], args.AccountsDB[state.PeerAccountsState] = user, peer
					args.VmContainer = container
					args.DRWARollbackEnforced = true
					qualDRWAObserveStop(&args.ArgBaseProcessor, stop, &stopReads)
					p, err := blproc.NewShardProcessor(args)
					require.NoError(t, err)
					processor = p
					legacy, proposal = &block.HeaderV2{Header: &block.Header{Nonce: 1}}, &block.HeaderV3{Nonce: 1}
				} else {
					args := createMockMetaArguments(core, dc, boot, sc)
					args.AccountsDB[state.UserAccountsState], args.AccountsDB[state.PeerAccountsState] = user, peer
					args.VmContainer = container
					args.DRWARollbackEnforced = true
					qualDRWAObserveStop(&args.ArgBaseProcessor, stop, &stopReads)
					p, err := blproc.NewMetaProcessor(args)
					require.NoError(t, err)
					processor = p
					legacy, proposal = &block.MetaBlock{Nonce: 1}, &block.MetaBlockV3{Nonce: 1}
				}
				statusVM.reads = 0
				require.Zero(t, stopReads.Load())
				body := &block.Body{}
				haveTime := func() time.Duration { return time.Second }
				var err error
				switch entry {
				case "process":
					err = processor.ProcessBlock(legacy, body, haveTime)
				case "proposal":
					var result data.BaseExecutionResultHandler
					result, err = processor.ProcessBlockProposal(proposal, []byte("local ordinary header"), body)
					require.Nil(t, result)
				case "commit":
					err = processor.CommitBlock(legacy, body)
				case "commit-proposal":
					err = processor.CommitBlockProposalState(proposal, []byte("local ordinary header"))
				case "scheduled":
					err = processor.ProcessScheduledBlock(legacy, body, haveTime)
				}
				require.ErrorIs(t, err, vm.ErrDRWAExecution)
				require.Equal(t, statusVM.healthyReads+1, statusVM.reads)
				for _, store := range []*qualSP221BlockStore{user, peer} {
					root, rootErr := store.RootHash()
					require.NoError(t, rootErr)
					require.Equal(t, store.root, root)
					require.Zero(t, store.JournalLen())
				}
				qualDRWAAssertStop(t, stop, true)
				require.True(t, status.TrySetBusy("native lease released"))
				status.SetIdle()
			})
		}
	}
}
