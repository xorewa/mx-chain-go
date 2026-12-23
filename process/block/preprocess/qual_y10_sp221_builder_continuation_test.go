package preprocess

import (
	"errors"
	"math/big"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/txcache"
	"github.com/multiversx/mx-chain-go/vm"
)

// Both outgoing miniblock builders may skip a bad transaction and try the
// next. On a DRWA node, that is forbidden after the bad transaction's native
// account revert fails; on an ordinary node, the upstream loop is retained.
// This adapter models a native caller that has no DRWA rollback-status API.
type qualY10NoStatusStore struct{ state.AccountsAdapter }

func TestQualY10SP221OutgoingBuilderStopsAfterFailedRollback(t *testing.T) {
	for _, builder := range []string{"V1", "V2"} {
		for _, mode := range []string{"DRWA", "ordinary", "native_no_status"} {
			t.Run(builder+"/"+mode, func(t *testing.T) {
				store := &qualSP221Store{AccountsDB: integrationtests.CreateInMemoryShardAccountsDB(), failRevert: true}
				enforcing := mode == "DRWA"
				if enforcing {
					store.EnforceRollbackFailure()
				}
				store.credit(t, qualSP221Holder, 10)
				root, err := store.Commit()
				require.NoError(t, err)
				store.root = root
				primary := errors.New("first outgoing transaction failed")
				calls := 0
				p := createTransactionPreprocessor()
				p.balanceComputation = &testscommon.BalanceComputationStub{}
				p.accounts = store
				if mode == "native_no_status" {
					p.accounts = &qualY10NoStatusStore{AccountsAdapter: store}
				}
				p.txProcessor = &testscommon.TxProcessorMock{ProcessTransactionCalled: func(*transaction.Transaction) (vmcommon.ReturnCode, error) {
					calls++
					if calls == 1 {
						store.credit(t, qualSP221Marker, 5)
						return vmcommon.UserError, primary
					}
					return vmcommon.Ok, nil
				}}
				p.txTypeHandler = &testscommon.TxTypeHandlerMock{ComputeTransactionTypeCalled: func(data.TransactionHandler) (process.TransactionType, process.TransactionType, bool) {
					return process.MoveBalance, process.MoveBalance, false
				}}
				wrapped := []*txcache.WrappedTransaction{
					{Tx: &transaction.Transaction{Nonce: 0, SndAddr: qualSP221Holder, RcvAddr: qualSP221Marker, Value: big.NewInt(0), GasPrice: 1, GasLimit: 1000}, TxHash: []byte("first"), SenderShardID: 0, ReceiverShardID: 0},
					{Tx: &transaction.Transaction{Nonce: 1, SndAddr: qualSP221Holder, RcvAddr: qualSP221Marker, Value: big.NewInt(0), GasPrice: 1, GasLimit: 1000}, TxHash: []byte("second"), SenderShardID: 0, ReceiverShardID: 0},
				}
				always := func() bool { return true }
				neverStuck := func(uint32) bool { return false }
				neverFull := func(int, int) bool { return false }
				if builder == "V1" {
					_, _, err = p.createAndProcessMiniBlocksFromMeV1(always, neverStuck, neverFull, wrapped)
				} else {
					_, _, _, err = p.createAndProcessMiniBlocksFromMeV2(always, neverStuck, neverFull, wrapped)
				}
				if enforcing {
					require.Equal(t, 1, calls, "second transaction must not run on staged partial state")
					require.ErrorIs(t, err, vm.ErrDRWAExecution)
					require.ErrorIs(t, err, primary)
					require.ErrorIs(t, err, state.ErrRollbackFailed)
					require.ErrorIs(t, err, state.ErrSnapshotValueOutOfBounds)
					require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
					failure := store.RollbackFailure()
					committed, commitErr := store.Commit()
					require.Nil(t, committed)
					require.Same(t, failure, commitErr)
					require.NoError(t, store.RecreateTrie(holders.NewDefaultRootHashesHolder(store.root)))
					require.Zero(t, store.balance(t, qualSP221Marker))
					return
				}
				require.NoError(t, err)
				require.Equal(t, 2, calls, "ordinary builder keeps upstream skip-and-continue")
				require.NoError(t, store.RollbackFailure())
				require.EqualValues(t, 5, store.balance(t, qualSP221Marker))
			})
		}
	}
}

// A caller can enter an outgoing builder after another native owner has
// already failed a revert. The builder must reject that store before its
// first transaction, even when the eventual block commit would also refuse.
func TestQualY10SP221OutgoingBuilderRejectsPriorFailedRollback(t *testing.T) {
	for _, builder := range []string{"V1", "V2"} {
		for _, mode := range []string{"DRWA", "ordinary", "DRWA_persisted"} {
			enforcing := mode != "ordinary"
			persisted := mode == "DRWA_persisted"
			label := builder + "/" + mode
			t.Run(label, func(t *testing.T) {
				store := &qualSP221Store{AccountsDB: integrationtests.CreateInMemoryShardAccountsDB(), failRevert: true}
				storeDir := t.TempDir()
				if persisted {
					store.AccountsDB = integrationtests.CreateAccountsDB(
						integrationtests.CreateStorer(filepath.Join(storeDir, "user")),
						&enableEpochsHandlerMock.EnableEpochsHandlerStub{})
				}
				if enforcing {
					store.EnforceRollbackFailure()
				}
				store.credit(t, qualSP221Holder, 10)
				root, err := store.Commit()
				require.NoError(t, err)
				store.root = root
				store.credit(t, qualSP221Marker, 5)
				require.ErrorIs(t, store.RevertToSnapshot(0), state.ErrSnapshotValueOutOfBounds)
				if enforcing {
					require.ErrorIs(t, store.RollbackFailure(), state.ErrRollbackFailed)
				} else {
					require.NoError(t, store.RollbackFailure())
				}
				p := createTransactionPreprocessor()
				p.balanceComputation = &testscommon.BalanceComputationStub{}
				p.accounts = store
				calls := 0
				p.txProcessor = &testscommon.TxProcessorMock{ProcessTransactionCalled: func(*transaction.Transaction) (vmcommon.ReturnCode, error) {
					calls++
					return vmcommon.Ok, nil
				}}
				p.txTypeHandler = &testscommon.TxTypeHandlerMock{ComputeTransactionTypeCalled: func(data.TransactionHandler) (process.TransactionType, process.TransactionType, bool) {
					return process.MoveBalance, process.MoveBalance, false
				}}
				wrapped := []*txcache.WrappedTransaction{{Tx: &transaction.Transaction{
					Nonce: 0, SndAddr: qualSP221Holder, RcvAddr: qualSP221Marker,
					Value: big.NewInt(0), GasPrice: 1, GasLimit: 1000,
				}, TxHash: []byte("after failed rollback"), SenderShardID: 0, ReceiverShardID: 0}}
				always := func() bool { return true }
				neverStuck := func(uint32) bool { return false }
				neverFull := func(int, int) bool { return false }
				if builder == "V1" {
					_, _, err = p.createAndProcessMiniBlocksFromMeV1(always, neverStuck, neverFull, wrapped)
				} else {
					_, _, _, err = p.createAndProcessMiniBlocksFromMeV2(always, neverStuck, neverFull, wrapped)
				}
				if enforcing {
					require.Zero(t, calls, "prior failed rollback must refuse before native processing")
					require.ErrorIs(t, err, vm.ErrDRWAExecution)
					require.ErrorIs(t, err, state.ErrRollbackFailed)
					require.ErrorIs(t, err, state.ErrSnapshotValueOutOfBounds)
					require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
					committed, commitErr := store.Commit()
					require.Nil(t, committed)
					require.Same(t, store.RollbackFailure(), commitErr)
					require.NoError(t, store.RecreateTrie(holders.NewDefaultRootHashesHolder(store.root)))
					require.Zero(t, store.balance(t, qualSP221Marker))
					if persisted {
						root := store.root
						view, viewErr := store.GetTrie(root)
						require.NoError(t, viewErr)
						manager := view.GetStorageManager()
						require.NoError(t, view.Close())
						require.NoError(t, store.Close())
						require.NoError(t, manager.Close())
						reopened := &qualSP221Store{AccountsDB: integrationtests.CreateAccountsDB(
							integrationtests.CreateStorer(filepath.Join(storeDir, "user")),
							&enableEpochsHandlerMock.EnableEpochsHandlerStub{}), root: root}
						require.NotNil(t, reopened.AccountsDB)
						t.Cleanup(func() {
							view, err := reopened.GetTrie(root)
							require.NoError(t, err)
							manager := view.GetStorageManager()
							require.NoError(t, view.Close())
							require.NoError(t, reopened.Close())
							require.NoError(t, manager.Close())
						})
						require.NoError(t, reopened.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
						require.Zero(t, reopened.balance(t, qualSP221Marker))
						require.EqualValues(t, 10, reopened.balance(t, qualSP221Holder))
						got, rootErr := reopened.RootHash()
						require.NoError(t, rootErr)
						require.Equal(t, root, got)
					}
					return
				}
				require.NoError(t, err)
				require.Equal(t, 1, calls, "ordinary builder retains native continuation")
				require.EqualValues(t, 5, store.balance(t, qualSP221Marker))
			})
		}
	}
}

func TestQualY10SP221RollbackFailureOverridesPendingOperation(t *testing.T) {
	store := qualSP221NewStore(t, true)
	store.credit(t, qualSP221Marker, 5)
	require.ErrorIs(t, store.RevertToSnapshot(0), state.ErrSnapshotValueOutOfBounds)
	pendingCause := errors.New("native work has not reached its target")
	p := createTransactionPreprocessor()
	p.accounts = store
	err := p.outgoingRollbackFailure(vm.DRWAWorkPending(pendingCause))
	require.ErrorIs(t, err, pendingCause)
	require.ErrorIs(t, err, vm.ErrDRWANativeWorkPending)
	require.ErrorIs(t, err, state.ErrRollbackFailed)
	require.ErrorIs(t, err, state.ErrSnapshotValueOutOfBounds)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err), "failed rollback cannot be retried as pending work")
}
