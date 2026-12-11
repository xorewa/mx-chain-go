package drwa

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/mock"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// The existing metachain native reader uses the same selected-parent owner
// as the shard but publishes it through a separate BeginBlock caller.
func TestQualR24PublishedMetaPriorRootErrorsSYNTHETIC(t *testing.T) {
	n := newSP222Node(t, core.MetachainShardId, true)
	args := n.imp.args
	fault := &qualR24PriorRootFault{AccountsAdapter: n.store}
	args.Accounts = fault
	args.Activation = func(uint32, uint64) error { return nil }
	// Commit native local fixture DATA, not a canonical plane or authority.
	qualRecordPut(t, n.store, []byte("synthetic meta prior fixture"), []byte("committed value"))
	root, err := n.store.Commit()
	require.NoError(t, err)
	root = bytes.Clone(root)
	journal := n.store.JournalLen()
	stable := func(t *testing.T) {
		t.Helper()
		got, gotJournal := qualSP224State(t, n.store)
		require.Equal(t, root, got)
		require.Equal(t, journal, gotJournal)
	}

	chain, err := blockchain.NewMetaChain(&mock.AppStatusHandlerStub{})
	require.NoError(t, err)
	chain.SetLastExecutionInfo(n.metaTip, &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{
		BaseExecutionResult: &block.BaseExecutionResult{
			HeaderHash: n.metaHsh, HeaderNonce: n.metaTip.GetNonce(), HeaderRound: n.metaTip.GetRound(),
			HeaderEpoch: n.metaTip.GetEpoch(), RootHash: root,
		},
	}})
	h := n.next(false)
	require.NoError(t, h.SetTimeStamp(20))
	_, flags := qualHeaderTimeOwnerAndFlags(t)
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.SupernovaFlag }
	args.MetaControlPriorChain, args.MetaControlPriorFlags = chain, flags
	args.RecipientProofTrieDepth = 5

	imp, err := NewFinalityImport(args)
	require.NoError(t, err)
	require.NotNil(t, imp.metaControlPrior)
	require.Nil(t, imp.holderPrior)
	control := func(t *testing.T) {
		t.Helper()
		require.NoError(t, imp.BeginBlock(h, n.hash(h)))
		defer imp.EndBlock(false)
		require.NotNil(t, imp.metaControlPrior.active)
		require.Equal(t, root, imp.metaControlPrior.active.root)
		require.Equal(t, n.metaHsh, imp.metaControlPrior.active.predecessor)
		require.Equal(t, n.hash(h), imp.metaControlPrior.active.executing)
		stable(t)
	}
	control(t)
	for _, tc := range []struct {
		name  string
		cause error
		typed bool
	}{
		{"native root dependency fault", fmt.Errorf("synthetic meta root read: %w", storage.ErrDBIsClosed), false},
		{"native execution fault", fmt.Errorf("synthetic meta root read: %w", vm.ErrDRWAExecution), true},
		{"native missing signing set", fmt.Errorf("synthetic meta root read: %w", vm.ErrDRWAValidatorSetUnavailable), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fault.at, fault.cause, fault.hits = "live", tc.cause, 0
			defer func() { fault.at = "" }()
			e := imp.BeginBlock(h, n.hash(h))
			stable(t)
			require.Equal(t, 1, fault.hits)
			require.ErrorIs(t, e, tc.cause)
			require.NotErrorIs(t, e, ErrHolderDecisionAdmission)
			require.NotErrorIs(t, e, ErrFinalityImport)
			if tc.typed {
				require.Same(t, tc.cause, e)
			} else {
				require.ErrorIs(t, e, vm.ErrDRWAExecution)
			}
			// No context, pending owner or observations published on failure.
			require.Nil(t, imp.metaControlPrior.active)
			require.Nil(t, imp.records)
			require.Empty(t, imp.executing)
			require.Empty(t, imp.observations)
			fault.at = ""
			control(t)
		})
	}

	// Unconfigured meta prior does not change the ordinary import path.
	args.MetaControlPriorChain = nil
	ordinary, err := NewFinalityImport(args)
	require.NoError(t, err)
	require.Nil(t, ordinary.metaControlPrior)
	require.NoError(t, ordinary.BeginBlock(h, n.hash(h)))
	stable(t)
	ordinary.EndBlock(false)
}
