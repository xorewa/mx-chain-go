package processing

import (
	"bytes"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common/holders"
	processFactory "github.com/multiversx/mx-chain-go/process/factory"
	"github.com/multiversx/mx-chain-go/process/factory/containers"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/guardianMocks"
)

// SP2-21 21.3 (P-05/IA-05; tracker row SP2-21 T16/DS02 and the B3c carry
// "every DRWA path in this row that uses an affected function treats that
// failure as deny and tests it"): the DS02 public ESDT routes as metachain
// transactions on the installed SP2-68 nodes, with the account store's native
// revert failing on the transaction's failure path
// (processorV2.processIfErrorWithAddedLogs, which returns the revert error).
//
//   - Enforcing node, regulated token: the transaction returns the native
//     revert error; the store retains the failure; the store refuses to commit
//     and no partial record becomes canonical: after the permitted recovery
//     from the committed root the token record is the genesis record.
//   - Enforcing node, ordinary token: the same containment, because the store
//     of a DRWA node retains every failed revert (Part A P-05 covers base-token
//     mutation too).
//   - Node without DRWA, both tokens: upstream. The failed revert reaches the
//     caller and the store retains nothing; its commit is not refused.
type qualSixSP221FailingRevert struct {
	*state.AccountsDB
	fail    bool
	reverts int
}

func (s *qualSixSP221FailingRevert) RevertToSnapshot(snapshot int) error {
	s.reverts++
	if s.fail {
		return s.AccountsDB.RevertToSnapshot(s.AccountsDB.JournalLen() + 1)
	}
	return s.AccountsDB.RevertToSnapshot(snapshot)
}

func qualSixSP221MetaTxsOver(t *testing.T, node *qualSP225Node, accounts state.AccountsAdapter) func(*transaction.Transaction) (vmcommon.ReturnCode, error) {
	t.Helper()
	vms := containers.NewVirtualMachinesContainer()
	require.NoError(t, vms.Add(processFactory.SystemVirtualMachine, node.system))
	shards, err := sharding.NewMultiShardCoordinator(3, core.MetachainShardId)
	require.NoError(t, err)
	builtIns, found := qualLanetP43BuiltIns[node.pcf]
	require.True(t, found, "the node's built-in container")
	contracts, kinds, _ := qualLanetP43SCProcessor(t, accounts, node.hook, builtIns, vms, shards, node.pcf.gasSchedule)
	transactions, err := nativeValidation.NewMetaTxProcessor(nativeValidation.ArgsNewMetaTxProcessor{
		Hasher: blake2b.NewBlake2b(), Marshalizer: &marshal.GogoProtoMarshalizer{}, Accounts: accounts,
		PubkeyConv: testscommon.NewPubkeyConverterMock(32), ShardCoordinator: shards,
		ScProcessor: contracts, TxTypeHandler: kinds, EconomicsFee: qualLanetP43Fees(), EnableEpochsHandler: qualLanetP43Flags(),
		GuardianChecker: &guardianMocks.GuardedAccountHandlerStub{}, TxVersionChecker: &testscommon.TxVersionCheckerStub{},
	})
	require.NoError(t, err)
	return transactions.ProcessTransaction
}

// The DS02 public routes named by tracker row SP2-21 (T16/DS02): ownership
// transfer, every controlChanges property in both polarities, the NFT-create
// role transfer and stop, and the transfer-role assignment and removal.
func qualSixSP221DS02Cases() []qualSP268MetaCase {
	var cases []qualSP268MetaCase
	for _, tc := range qualSP268MetaCases() {
		switch {
		case tc.label == "transferOwnership", tc.label == "transferNFTCreateRole", tc.label == "stopNFTCreate",
			strings.HasPrefix(tc.label, "controlChanges/"), strings.HasSuffix(tc.label, "/ESDTTransferRole"):
			cases = append(cases, tc)
		}
	}
	return cases
}

type qualSixSP221RevertOutcome struct {
	code     vmcommon.ReturnCode
	err      error
	reverts  int
	retained bool
}

// qualSixSP221RunWithFailingRevert processes the call as a metachain
// transaction over a store whose native revert fails, then checks the store's
// rollback status, commit and permitted recovery for the node kind.
func qualSixSP221RunWithFailingRevert(t *testing.T, deployment bool, token string, call *vmcommon.ContractCallInput) qualSixSP221RevertOutcome {
	t.Helper()
	node := qualLanetP43MetaNodeOver(t, deployment, qualSP268MetaStore(t))
	require.NoError(t, node.pcf.enforceDRWARollbackStatus(map[state.AccountsDbIdentifier]state.AccountsAdapter{
		state.UserAccountsState: node.user, state.PeerAccountsState: node.peer}))
	require.Equal(t, deployment, node.user.RollbackFailureEnforced(), "the production installer's decision")
	if deployment {
		require.NoError(t, node.owner.BeginExecution())
	}
	start, err := node.user.RootHash()
	require.NoError(t, err)
	before := qualSP268MetaRecord(t, node, token)
	require.NotEmpty(t, before)

	failing := &qualSixSP221FailingRevert{AccountsDB: node.user, fail: true}
	code, err := qualSixSP221MetaTxsOver(t, node, failing)(qualLanetP43TxOf(call, 0))
	out := qualSixSP221RevertOutcome{code: code, err: err, reverts: failing.reverts}
	failure := node.user.RollbackFailure()
	out.retained = failure != nil
	if failing.reverts == 0 {
		// The transaction reached no revert: an accepted call whose staged
		// mutation the block commits, on either node.
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, code)
		require.NoError(t, failure)
		return out
	}
	require.ErrorIs(t, err, state.ErrSnapshotValueOutOfBounds, "the native revert error reaches the caller")
	if !deployment {
		require.NoError(t, failure, "upstream: a store of a node without DRWA retains nothing")
		_, err = node.user.Commit()
		require.NoError(t, err, "upstream: the commit is not refused")
		return out
	}
	require.ErrorIs(t, failure, state.ErrRollbackFailed)
	require.ErrorIs(t, failure, state.ErrSnapshotValueOutOfBounds, "the original revert error is retained")
	committed, commitErr := node.user.Commit()
	require.Same(t, failure, commitErr, "the enforcing store refuses to commit")
	require.Nil(t, committed)
	require.Same(t, failure, node.user.RollbackFailure(), "the identical failure stays retained")

	// The permitted recovery: recreate from the committed root.
	require.NoError(t, node.user.RecreateTrie(holders.NewDefaultRootHashesHolder(start)))
	require.NoError(t, node.user.RollbackFailure())
	root, err := node.user.RootHash()
	require.NoError(t, err)
	require.Equal(t, start, root, "no partial mutation became canonical")
	require.True(t, bytes.Equal(before, qualSP268MetaRecord(t, node, token)), "the token record is the genesis record")
	return out
}

func TestQualSixSP221MetaPublicRouteRevertFailure(t *testing.T) {
	cases := qualSixSP221DS02Cases()
	require.Len(t, cases, 1+1+1+20+2)
	deniedReverted, ordinaryReverted := 0, 0
	for _, family := range []string{"F", "S"} {
		for _, tc := range cases {
			label := family + "/" + tc.label
			t.Run(label, func(t *testing.T) {
				regulated, ordinary := qualSP268MetaToken(true, family), qualSP268MetaToken(false, family)

				// The regulated route on the enforcing node is denied, and
				// the denial is a reverted failure: with the revert failing,
				// it is contained (checked in the helper).
				denied := qualSixSP221RunWithFailingRevert(t, true, regulated, tc.call(regulated))
				require.NotEqual(t, vmcommon.Ok, denied.code, "the regulated route is denied")
				require.Positive(t, denied.reverts, "the denial reverts its work")
				require.True(t, denied.retained)
				deniedReverted++

				// The same regulated call on the node without DRWA: upstream.
				upstream := qualSixSP221RunWithFailingRevert(t, false, regulated, tc.call(regulated))
				require.False(t, upstream.retained)

				// The ordinary token: the enforcing node returns what the node
				// without DRWA returns, with the same reverts; only the
				// enforcing store retains a failed revert.
				enforced := qualSixSP221RunWithFailingRevert(t, true, ordinary, tc.call(ordinary))
				plain := qualSixSP221RunWithFailingRevert(t, false, ordinary, tc.call(ordinary))
				require.Equal(t, plain.code, enforced.code, "%s: ordinary outcome code", label)
				require.Equal(t, plain.reverts, enforced.reverts, "%s: ordinary reverts", label)
				if plain.err == nil {
					require.NoError(t, enforced.err)
				} else {
					require.EqualError(t, enforced.err, plain.err.Error(), "%s: ordinary error", label)
				}
				require.False(t, plain.retained)
				require.Equal(t, enforced.reverts > 0, enforced.retained)
				if enforced.reverts > 0 {
					ordinaryReverted++
				}
			})
		}
	}
	t.Logf("SP2-21 DS02 meta routes: %d regulated denials contained after a failed revert; %d ordinary calls reached a failing revert", deniedReverted, ordinaryReverted)
}
