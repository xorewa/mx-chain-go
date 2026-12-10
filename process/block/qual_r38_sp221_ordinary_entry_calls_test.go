package block_test

import (
	"testing"
	"time"

	"github.com/multiversx/mx-chain-go/process"
	blproc "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/state"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type r38OrdinaryEntryStore struct {
	*stateMock.AccountsStub
	policyCalls, statusCalls int
}

func (s *r38OrdinaryEntryStore) RollbackFailureEnforced() bool {
	s.policyCalls++
	return false
}

func (s *r38OrdinaryEntryStore) RollbackFailure() error {
	s.statusCalls++
	return nil
}

// Both native processor constructors carry the same ordinary decision.
// Nil headers use the existing native validation result; no operation executes.
func TestQualR38SP221OrdinaryEntryStatusCalls(t *testing.T) {
	for _, chain := range []string{"shard", "meta"} {
		t.Run(chain, func(t *testing.T) {
			user := &r38OrdinaryEntryStore{AccountsStub: &stateMock.AccountsStub{}}
			peer := &r38OrdinaryEntryStore{AccountsStub: &stateMock.AccountsStub{}}
			stores := map[state.AccountsDbIdentifier]state.AccountsAdapter{state.UserAccountsState: user, state.PeerAccountsState: peer}
			vmReads := 0
			container := &mock.VMContainerMock{GetCalled: func([]byte) (vmcommon.VMExecutionHandler, error) {
				vmReads++
				return &mock.VMExecutionHandlerStub{}, nil
			}}
			var p process.BlockProcessor
			var err error
			if chain == "meta" {
				args := createMockMetaArguments(createMockComponentHolders())
				args.AccountsDB, args.VmContainer = stores, container
				p, err = blproc.NewMetaProcessor(args)
			} else {
				args := CreateMockArgumentsMultiShard(createMockComponentHolders())
				args.AccountsDB, args.VmContainer = stores, container
				p, err = blproc.NewShardProcessor(args)
			}
			require.NoError(t, err)
			require.Zero(t, user.policyCalls)
			require.Zero(t, peer.policyCalls)
			require.Zero(t, user.statusCalls)
			require.Zero(t, peer.statusCalls)

			checks := []struct {
				name string
				call func() error
			}{
				{"process", func() error { return p.ProcessBlock(nil, nil, func() time.Duration { return time.Second }) }},
				{"create", func() error { _, _, e := p.CreateBlock(nil, func() bool { return true }); return e }},
				{"commit", func() error { return p.CommitBlock(nil, nil) }},
				{"process_proposal", func() error { _, e := p.ProcessBlockProposal(nil, nil, nil); return e }},
				{"create_proposal", func() error { _, _, e := p.CreateBlockProposal(nil, func() bool { return true }); return e }},
				{"commit_proposal", func() error { return p.CommitBlockProposalState(nil, nil) }},
				{"scheduled", func() error { return p.ProcessScheduledBlock(nil, nil, func() time.Duration { return time.Second }) }},
			}
			for _, check := range checks {
				t.Run(check.name, func(t *testing.T) {
					beforeVM := vmReads
					require.ErrorIs(t, check.call(), process.ErrNilBlockHeader)
					require.Equal(t, beforeVM, vmReads)
					require.Zero(t, user.policyCalls)
					require.Zero(t, peer.policyCalls)
					require.Zero(t, user.statusCalls)
					require.Zero(t, peer.statusCalls)
				})
			}
		})
	}
}
