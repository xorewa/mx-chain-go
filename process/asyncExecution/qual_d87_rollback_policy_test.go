package asyncExecution

import (
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/asyncExecution/cache"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
)

type d87Processor struct {
	*processMocks.BlockProcessorStub
	revert func() error
}

func (p *d87Processor) RevertBlockProposalState() error { return p.revert() }

func TestQualD87ProposalFailureResults(t *testing.T) {
	rollback := errors.New("synthetic rollback failure")
	commit := errors.New("synthetic commit failure")
	previous, hash := []byte("previous"), []byte("proposal")
	header := &block.Header{Nonce: 1, PrevHash: previous}
	pair := cache.HeaderBodyPair{Header: header, HeaderHash: hash, Body: &block.Body{}}
	for _, enforcing := range []bool{false, true} {
		for _, failure := range []error{nil, rollback} {
			for _, route := range []struct {
				name                    string
				trigger, upstreamResult error
			}{
				{"nil_result", ErrNilExecutionResult, ErrNilExecutionResult},
				{"changed_context", ErrContextMismatch, nil},
				{"committed_conflict", ErrContextMismatch, nil},
				{"last_result_changed", ErrContextMismatch, nil},
				{"commit_failure", commit, commit},
			} {
				t.Run(fmt.Sprintf("enforcing=%t/rollback=%v/%s", enforcing, failure, route.name), func(t *testing.T) {
					args := createMockArgs()
					args.RollbackFailureEnforced = &enforcing
					var reverts, commits, reads int
					args.BlockProcessor = &d87Processor{
						BlockProcessorStub: &processMocks.BlockProcessorStub{
							ProcessBlockProposalCalled: func(data.HeaderHandler, []byte, data.BodyHandler) (data.BaseExecutionResultHandler, error) {
								if route.name == "nil_result" {
									return nil, nil
								}
								return &block.BaseExecutionResult{HeaderNonce: 1, HeaderHash: hash}, nil
							},
							CommitBlockProposalStateCalled: func(data.HeaderHandler, []byte) error {
								commits++
								return commit
							},
						},
						revert: func() error { reverts++; return failure },
					}
					args.BlockChain = &testscommon.ChainHandlerStub{
						GetLastExecutionResultCalled: func() data.BaseExecutionResultHandler {
							reads++
							if (route.name == "changed_context" && reads == 2) || (route.name == "last_result_changed" && reads == 3) {
								return &block.BaseExecutionResult{HeaderHash: []byte("different")}
							}
							return &block.BaseExecutionResult{HeaderHash: previous}
						},
						GetCurrentBlockHeaderAndHashCalled: func() (data.HeaderHandler, []byte) {
							if route.name == "committed_conflict" {
								return header, []byte("different")
							}
							return nil, nil
						},
						SetLastExecutionInfoCalled: func(data.HeaderHandler, data.BaseExecutionResultHandler) {
							t.Fatal("failed proposal must not publish")
						},
					}
					args.ExecutionTracker = &processMocks.ExecutionTrackerStub{
						AddExecutionResultCalled: func(data.BaseExecutionResultHandler) (bool, error) {
							t.Fatal("failed proposal must not track")
							return false, nil
						},
					}
					executor, err := NewHeadersExecutor(args)
					require.NoError(t, err)
					err = executor.process(pair)
					require.Equal(t, 1, reverts)
					if route.name == "commit_failure" {
						require.Equal(t, 1, commits)
					} else {
						require.Zero(t, commits)
					}
					if enforcing && failure != nil {
						require.ErrorIs(t, err, route.trigger)
						require.ErrorIs(t, err, failure)
						require.True(t, executor.retainRollbackFailure(err))
						require.True(t, executor.lanetCovRollbackFailed())
					} else {
						require.Equal(t, route.upstreamResult, err, "exact upstream result")
						require.False(t, executor.retainRollbackFailure(err))
						require.False(t, executor.lanetCovRollbackFailed())
					}
				})
			}
		}
	}
}

// Direct construction without a factory decision preserves fail-closed
// behaviour; ordinary factory construction is explicitly disabled.
func TestQualD87ConstructorMarkerBoundary(t *testing.T) {
	ordinary := errors.New("synthetic error")
	marked := lanetCovRollbackFailed{ordinary}
	for _, mode := range []struct {
		name       string
		policy     *bool
		retain     bool
		wrapNative bool
	}{
		{"direct", nil, true, true},
		{"ordinary", new(bool), false, false},
		{"enforcing", func() *bool { b := true; return &b }(), true, true},
	} {
		t.Run(mode.name, func(t *testing.T) {
			for _, err := range []error{ordinary, marked} {
				args := createMockArgs()
				args.RollbackFailureEnforced = mode.policy
				args.BlockProcessor = &d87Processor{BlockProcessorStub: &processMocks.BlockProcessorStub{}, revert: func() error { return err }}
				executor, createErr := NewHeadersExecutor(args)
				require.NoError(t, createErr)
				result := executor.finishProposalFailure(ErrNilExecutionResult, ErrNilExecutionResult)
				var marker interface{ BlockRollbackFailed() }
				require.Equal(t, mode.wrapNative || (mode.retain && err == marked), errors.As(result, &marker))
				require.Equal(t, mode.retain && err == marked, executor.retainRollbackFailure(err))
			}
		})
	}
}

// Exercise start and retry with the explicit factory decision, using only
// a synthetic processor and no persisted state.
func TestQualD87ExecutorLoopPolicy(t *testing.T) {
	for _, enforcing := range []bool{false, true} {
		for _, first := range []uint32{1, 2} {
			t.Run(fmt.Sprintf("enforcing=%t/failureAttempt=%d", enforcing, first), func(t *testing.T) {
				var calls uint32
				var reverts atomic.Uint32
				args := lanetCovExecutorArgs(func(call uint32) error {
					if call < first {
						return errors.New("synthetic processing error")
					}
					return nil
				}, &calls)
				args.RollbackFailureEnforced = &enforcing
				args.BlockProcessor = &d87Processor{
					BlockProcessorStub: args.BlockProcessor.(*processMocks.BlockProcessorStub),
					revert: func() error {
						reverts.Add(1)
						return errors.New("synthetic rollback error")
					},
				}
				executor, err := NewHeadersExecutor(args)
				require.NoError(t, err)
				executor.StartExecution()
				t.Cleanup(func() { require.NoError(t, executor.Close()) })
				if enforcing {
					require.Eventually(t, executor.lanetCovRollbackFailed, 5*time.Second, 10*time.Millisecond)
					executor.ResumeExecution()
					time.Sleep(3 * timeToSleepOnError)
					require.Equal(t, first, atomic.LoadUint32(&calls))
					require.EqualValues(t, 1, reverts.Load())
				} else {
					require.Eventually(t, func() bool { return reverts.Load() >= 2 }, 5*time.Second, 10*time.Millisecond)
					require.False(t, executor.lanetCovRollbackFailed())
				}
			})
		}
	}
}
