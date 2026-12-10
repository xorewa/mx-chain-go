package processing_test

import (
	"bytes"
	"math/big"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/factory"
	"github.com/multiversx/mx-chain-go/factory/mock"
	processComp "github.com/multiversx/mx-chain-go/factory/processing"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/components"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/stretchr/testify/require"
)

// Observe an actual successful native acquisition, then pause the owner
// before its ordinary restoration. The original status handler decides
// every acquisition; the barrier never grants, releases or changes ownership.
type r24SP221LeaseBarrier struct {
	common.ProcessStatusHandler
	armed           atomic.Bool
	entered, resume chan struct{}
}

func (b *r24SP221LeaseBarrier) TrySetBusy(reason string) bool {
	admitted := b.ProcessStatusHandler.TrySetBusy(reason)
	if admitted && reason == "DRWA RevertBlockProposalState" && b.armed.CompareAndSwap(true, false) {
		close(b.entered)
		<-b.resume
	}
	return admitted
}

type r24SP221StatusCore struct {
	factory.CoreComponentsHolder
	status common.ProcessStatusHandler
}

func (c *r24SP221StatusCore) ProcessStatusHandler() common.ProcessStatusHandler { return c.status }

// Labelled synthetic construction fixture, no new candidate, protected
// transaction, historical proof or operational admission. This is the same
// deployed local factory path as LanetCovDeployedFactory, plus readback of
// the exact installed stores and the real native process-status owner.
func TestQualR24SP221InstalledExclusiveRestoration(t *testing.T) {
	for _, meta := range []bool{false, true} {
		name := "shard"
		if meta {
			name = "meta"
		}
		t.Run(name, func(t *testing.T) {
			coord := mock.NewMultiShardsCoordinatorMock(2)
			if meta {
				coord.CurrentShard = common.MetachainShardId
			}
			args := components.GetProcessComponentsFactoryArgs(coord)
			if meta {
				coord.ComputeIdCalled = func(address []byte) uint32 {
					protocol, err := args.CoreData.AddressPubKeyConverter().Decode(testingProtocolSustainabilityAddress)
					require.NoError(t, err)
					if bytes.Equal(protocol, address) {
						return 0
					}
					return coord.CurrentShard
				}
				fundGenesisWallets(t, args)
			}
			t.Cleanup(func() { require.NoError(t, args.State.Close()) })
			status := &r24SP221LeaseBarrier{ProcessStatusHandler: args.CoreData.ProcessStatusHandler(), entered: make(chan struct{}), resume: make(chan struct{})}
			args.CoreData = &r24SP221StatusCore{CoreComponentsHolder: args.CoreData, status: status}
			pcf, err := processComp.NewProcessComponentsFactory(args)
			require.NoError(t, err)
			pc, err := pcf.Create()
			require.NoError(t, err)
			t.Cleanup(func() { _ = pc.Close() })
			processComp.LanetCovDeploy(t, pcf)
			user, peer := processComp.R24SP221InstalledStores(pcf)
			processor, _, err := pcf.NewBlockProcessor(&testscommon.RequestHandlerStub{}, &processMocks.ForkDetectorStub{}, &mock.EpochStartTriggerStub{},
				&mock.BoostrapStorerStub{}, &testscommon.ValidatorStatisticsProcessorStub{}, &mock.HeaderValidatorStub{}, &mock.BlockTrackerStub{},
				&mock.PendingMiniBlocksHandlerStub{}, &sync.RWMutex{}, &testscommon.ScheduledTxsExecutionStub{}, &testscommon.ProcessedMiniBlocksTrackerStub{},
				&testscommon.ReceiptsRepositoryStub{}, &testscommon.BlockProcessingCutoffStub{}, &testscommon.MissingTrieNodesNotifierStub{},
				&testscommon.SentSignatureTrackerStub{}, &processMocks.ExecutionManagerMock{})
			require.NoError(t, err)
			require.NotNil(t, processor)
			t.Cleanup(func() { require.NoError(t, processor.Close()) })

			stores := []state.AccountsAdapter{user, peer}
			type image struct {
				roots    [][]byte
				journals []int
			}
			read := func() image {
				t.Helper()
				x := image{}
				for _, db := range stores {
					root, e := db.RootHash()
					require.NoError(t, e)
					x.roots = append(x.roots, bytes.Clone(root))
					x.journals = append(x.journals, db.JournalLen())
				}
				return x
			}
			for _, db := range stores {
				enforced, ok := db.(interface{ RollbackFailureEnforced() bool })
				require.True(t, ok)
				require.True(t, enforced.RollbackFailureEnforced())
			}
			committed := read()
			require.Equal(t, []int{0, 0}, committed.journals)
			address := bytes.Repeat([]byte{0x44}, 32)
			for _, db := range stores {
				acc, e := db.LoadAccount(address)
				require.NoError(t, e)
				ordinary, ok := acc.(state.UserAccountHandler)
				require.True(t, ok)
				require.NoError(t, ordinary.AddToBalance(big.NewInt(7)))
				require.NoError(t, db.SaveAccount(ordinary))
			}
			staged := read()
			for i := range stores {
				require.NotEqual(t, committed.roots[i], staged.roots[i])
				require.Positive(t, staged.journals[i])
			}
			require.True(t, status.IsIdle())

			status.armed.Store(true)
			result := make(chan error, 1)
			done := make(chan struct{})
			go func() {
				defer close(done)
				result <- processor.RevertBlockProposalState()
			}()
			var finish sync.Once
			defer func() {
				finish.Do(func() { close(status.resume) })
				select {
				case <-done:
				case <-time.After(10 * time.Second):
					t.Error("installed owner did not exit during fixture cleanup")
				}
			}()
			select {
			case <-status.entered:
			case e := <-result:
				t.Fatalf("installed restoration returned before owning lease: %v", e)
			case <-time.After(10 * time.Second):
				t.Fatal("installed restoration did not acquire lease")
			}
			require.False(t, status.IsIdle())
			require.Equal(t, staged, read())

			// These are native exclusive state entries, not the healthy V3
			// proposal-selection / header-publication paths that upstream
			// expressly permits to overlap with execution.
			var legacy, proposal data.HeaderHandler
			if meta {
				legacy, proposal = &block.MetaBlock{Nonce: 1}, &block.MetaBlockV3{Nonce: 1}
			} else {
				legacy, proposal = &block.HeaderV2{Header: &block.Header{Nonce: 1}}, &block.HeaderV3{Nonce: 1}
			}
			body := &block.Body{}
			hash := []byte("ordinary local owner fixture")
			haveTime := func() time.Duration { return time.Second }
			type outcome struct {
				err    error
				output []interface{}
			}
			entries := []struct {
				name string
				call func() outcome
			}{
				{"process", func() outcome { return outcome{err: processor.ProcessBlock(legacy, body, haveTime)} }},
				{"proposal", func() outcome {
					r, e := processor.ProcessBlockProposal(proposal, hash, body)
					return outcome{e, []interface{}{r}}
				}},
				{"create", func() outcome {
					h, b, e := processor.CreateBlock(legacy, func() bool { return true })
					return outcome{e, []interface{}{h, b}}
				}},
				{"commit", func() outcome { return outcome{err: processor.CommitBlock(legacy, body)} }},
				{"commit-proposal", func() outcome { return outcome{err: processor.CommitBlockProposalState(proposal, hash)} }},
				{"revert-proposal", func() outcome { return outcome{err: processor.RevertBlockProposalState()} }},
			}
			if !meta {
				entries = append(entries, struct {
					name string
					call func() outcome
				}{"scheduled", func() outcome { return outcome{err: processor.ProcessScheduledBlock(legacy, body, haveTime)} }})
			}
			for _, entry := range entries {
				t.Run(entry.name, func(t *testing.T) {
					r := make(chan outcome, 1)
					go func() { r <- entry.call() }()
					select {
					case got := <-r:
						require.ErrorIs(t, got.err, process.ErrBlockProcessorBusy)
						for _, v := range got.output {
							require.Nil(t, v)
						}
					case <-time.After(10 * time.Second):
						t.Fatal("exclusive entry did not return")
					}
					require.Equal(t, staged, read())
					require.False(t, status.IsIdle())
				})
			}
			if meta {
				// Metachain legacy headers have no scheduled path. Preserve
				// the upstream no-op rather than claim an exclusive refusal.
				require.False(t, legacy.HasScheduledSupport())
				require.NoError(t, processor.ProcessScheduledBlock(legacy, body, haveTime))
				require.Equal(t, staged, read())
				require.False(t, status.IsIdle())
			}
			// The legacy void cleanup call has no refusal error channel.
			// Its observable contract is no mutation and no lease release.
			processor.RevertCurrentBlock()
			require.Equal(t, staged, read())
			require.False(t, status.IsIdle())
			finish.Do(func() { close(status.resume) })
			select {
			case e := <-result:
				require.NoError(t, e)
			case <-time.After(10 * time.Second):
				t.Fatal("installed restoration failed to complete")
			}
			require.Equal(t, committed, read())
			require.True(t, status.IsIdle())
			require.NoError(t, processor.RevertBlockProposalState())
			require.Equal(t, committed, read())
			require.True(t, status.IsIdle())
		})
	}
}
