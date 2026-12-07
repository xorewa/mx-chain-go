package block_test

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	blproc "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/state"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/stretchr/testify/require"
)

// This observer only records the successful native commit notification.
// Account adapters below are recording doubles; native scheduler entry
// points, rather than a separate transaction runner, own their commits.
type r38NativeCommitObserver struct {
	committed func(bool)
}

func (*r38NativeCommitObserver) BeginBlock(data.HeaderHandler, []byte) error { return nil }
func (o *r38NativeCommitObserver) EndBlock(committed bool)                   { o.committed(committed) }
func (o *r38NativeCommitObserver) IsInterfaceNil() bool                      { return o == nil }

func TestQualR38SP221NativeProposalCommitOwners(t *testing.T) {
	for _, name := range []string{"shard", "meta"} {
		t.Run(name, func(t *testing.T) {
			commits := map[state.AccountsDbIdentifier]int{}
			notifications := 0
			adapters := make(map[state.AccountsDbIdentifier]state.AccountsAdapter)
			for _, id := range []state.AccountsDbIdentifier{state.UserAccountsState, state.PeerAccountsState} {
				id := id
				adapters[id] = &stateMock.AccountsStub{CommitCalled: func() ([]byte, error) {
					commits[id]++
					return []byte("committed root"), nil
				}}
			}
			observer := &r38NativeCommitObserver{committed: func(committed bool) {
				require.True(t, committed)
				require.Equal(t, 1, commits[state.UserAccountsState])
				require.Equal(t, 1, commits[state.PeerAccountsState])
				notifications++
			}}
			if name == "shard" {
				args := CreateMockArguments(createComponentHolderMocks())
				args.AccountsDB = adapters
				args.DRWAFinalityImport = observer
				processor, err := blproc.NewShardProcessor(args)
				require.NoError(t, err)
				require.NoError(t, processor.CommitBlockProposalState(&block.HeaderV3{Nonce: 1}, []byte("shard header")))
			} else {
				args := createMockMetaArguments(createMockComponentHolders())
				args.AccountsDB = adapters
				args.DRWAFinalityImport = observer
				processor, err := blproc.NewMetaProcessor(args)
				require.NoError(t, err)
				require.NoError(t, processor.CommitBlockProposalState(&block.MetaBlockV3{Nonce: 1}, []byte("meta header")))
			}
			require.Equal(t, 1, notifications)
		})
	}
}
