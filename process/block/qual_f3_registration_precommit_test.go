package block_test

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	blproc "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// This component only observes call ordering; it neither creates a
// registration selection nor attests a retained path or a committed root.
type registrationPrecommitOrderObserver struct {
	prepare func([]byte) error
	end     func(bool)
}

func (o *registrationPrecommitOrderObserver) BeginBlock(data.HeaderHandler, []byte) error {
	return nil
}
func (o *registrationPrecommitOrderObserver) EndBlock(committed bool) { o.end(committed) }
func (o *registrationPrecommitOrderObserver) IsInterfaceNil() bool    { return o == nil }
func (o *registrationPrecommitOrderObserver) PrepareRegistrationApplicationCommit(hash []byte) error {
	return o.prepare(hash)
}

type registrationPrecommitOrderAccounts struct {
	state.AccountsAdapter
	beforeCommit func()
}

func (a *registrationPrecommitOrderAccounts) Commit() ([]byte, error) {
	a.beforeCommit()
	return a.AccountsAdapter.Commit()
}

func TestQualF3RegistrationNativeProposalCommitOrdering(t *testing.T) {
	coreComponents, dataComponents, bootstrapComponents, statusComponents := createComponentHolderMocks()
	arguments := CreateMockArguments(coreComponents, dataComponents, bootstrapComponents, statusComponents)
	header, hash := &block.HeaderV3{Nonce: 1}, []byte("native proposal test coordinate")
	var order []string
	unavailable := errors.New("local retention unavailable")
	var prepareErr error = unavailable
	arguments.DRWAFinalityImport = &registrationPrecommitOrderObserver{
		prepare: func(actual []byte) error {
			require.Equal(t, hash, actual)
			order = append(order, "prepare")
			return prepareErr
		},
		end: func(committed bool) {
			require.True(t, committed)
			order = append(order, "end")
		},
	}
	arguments.AccountsDB[state.UserAccountsState] = &registrationPrecommitOrderAccounts{
		AccountsAdapter: arguments.AccountsDB[state.UserAccountsState],
		beforeCommit: func() {
			order = append(order, "account commit")
		},
	}
	sp, err := blproc.NewShardProcessor(arguments)
	require.NoError(t, err)
	require.ErrorIs(t, sp.CommitBlockProposalState(header, hash), unavailable)
	require.Equal(t, []string{"prepare"}, order)

	// This only verifies that a successful local dependency return lets
	// the ordinary native commit run in its original order.
	order, prepareErr = nil, nil
	require.NoError(t, sp.CommitBlockProposalState(header, hash))
	require.Equal(t, []string{"prepare", "account commit", "end"}, order)
}
