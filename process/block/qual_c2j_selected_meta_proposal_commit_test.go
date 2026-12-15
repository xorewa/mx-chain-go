package block_test

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	blproc "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/statusHandler"
	"github.com/stretchr/testify/require"
)

type c2jSelectedMetaCommitObserver struct {
	calls           []string
	refusal         error
	completeRefusal error
}

func (*c2jSelectedMetaCommitObserver) BeginBlock(data.HeaderHandler, []byte) error { return nil }
func (*c2jSelectedMetaCommitObserver) EndBlock(bool)                               {}
func (o *c2jSelectedMetaCommitObserver) IsInterfaceNil() bool                      { return o == nil }
func (*c2jSelectedMetaCommitObserver) SelectedMetaContextActive(data.ShardHeaderHandler) bool {
	return true
}
func (o *c2jSelectedMetaCommitObserver) CaptureValidatedMetaContext(_ data.ShardHeaderHandler, blockHash, preHash []byte, preNonce uint64) error {
	o.calls = append(o.calls, "capture")
	if len(blockHash) == 0 || len(preHash) == 0 || preNonce != 3 {
		return errors.New("wrong predecessor")
	}
	return nil
}
func (o *c2jSelectedMetaCommitObserver) PrepareSelectedMetaContext(_ data.ShardHeaderHandler, blockHash, preHash []byte, preNonce uint64,
	postHash []byte, postNonce uint64) error {
	o.calls = append(o.calls, "prepare")
	if len(blockHash) == 0 || len(preHash) == 0 || preNonce != 3 || len(postHash) == 0 || postNonce != 3 {
		return errors.New("wrong processed prefix")
	}
	return o.refusal
}
func (o *c2jSelectedMetaCommitObserver) CompleteSelectedMetaContext(_ data.ShardHeaderHandler, blockHash, postHash []byte, postNonce uint64) error {
	o.calls = append(o.calls, "complete")
	if len(blockHash) == 0 || len(postHash) == 0 || postNonce != 0 {
		return errors.New("wrong native post-commit prefix")
	}
	return o.completeRefusal
}

func TestC2JCanonicalInitialPredecessorNativeCommitRefusesUnretainedPrefix(t *testing.T) {
	refusal := errors.New("native selected prefix could not be completed")
	owner := &c2jSelectedMetaCommitObserver{completeRefusal: refusal}
	n := qualClaudeNONewNodeWithStatusAndImport(t, "shard", false, statusHandler.NewProcessStatusHandler(), owner)
	header := n.v3(1)
	before := n.blocks.GetCurrentBlockHeaderHash()
	require.ErrorIs(t, n.processor.CommitBlock(header, &block.Body{}), refusal)
	require.Equal(t, []string{"complete"}, owner.calls)
	require.Equal(t, before, n.blocks.GetCurrentBlockHeaderHash(), "failed selected record cannot publish the block")
}

func TestC2JCanonicalInitialPredecessorProposalCommitRefusesUnretainedPrefix(t *testing.T) {
	coreComponents, dataComponents, bootstrapComponents, statusComponents := createComponentHolderMocks()
	coreComponents.Hash = blake2b.NewBlake2b()
	arguments := CreateMockArguments(coreComponents, dataComponents, bootstrapComponents, statusComponents)
	meta := &block.MetaBlock{Nonce: 3, RandSeed: []byte{3}}
	arguments.BlockTracker = &mock.BlockTrackerMock{GetLastCrossNotarizedHeaderCalled: func(shard uint32) (data.HeaderHandler, []byte, error) {
		require.Equal(t, core.MetachainShardId, shard)
		return meta, nil, nil
	}}
	refusal := errors.New("selected prefix could not be retained")
	owner := &c2jSelectedMetaCommitObserver{refusal: refusal}
	arguments.DRWAFinalityImport = owner
	accounts := &registrationPrecommitOrderAccounts{AccountsAdapter: arguments.AccountsDB[state.UserAccountsState],
		beforeCommit: func() { require.FailNow(t, "accounts cannot commit before selected context retention") }}
	arguments.AccountsDB[state.UserAccountsState] = accounts
	sp, err := blproc.NewShardProcessor(arguments)
	require.NoError(t, err)
	header := &block.HeaderV3{ShardID: 0, Nonce: 4}
	require.ErrorIs(t, sp.CommitBlockProposalState(header, []byte("selected shard block")), refusal)
	require.Equal(t, []string{"prepare"}, owner.calls,
		"proposal commit cannot recreate a validation lease from the current tracker")
}
