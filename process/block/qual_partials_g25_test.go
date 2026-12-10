package block

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/scheduled"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	outportMock "github.com/multiversx/mx-chain-go/testscommon/outport"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Isolate retained inner barriers from the already-qualified outer entry guards.
// Unused dependencies deliberately remain absent: poison must precede them.
func TestQualPartialsG25InnerBarrierPrecedence(t *testing.T) {
	for _, route := range []string{"start", "commit_header"} {
		t.Run(route, func(t *testing.T) {
			queries := 0
			bp := &baseProcessor{drwaStateOwnerExclusive: true, vmContainer: &mock.VMContainerMock{GetCalled: func([]byte) (vmcommon.VMExecutionHandler, error) {
				return &qualFA01PoisonVM{VMExecutionHandlerStub: &mock.VMExecutionHandlerStub{}}, nil
			}}, outportHandler: &outportMock.OutportStub{HasDriversCalled: func() bool { queries++; return false }}}
			require.NotPanics(t, func() {
				if route == "start" {
					require.ErrorIs(t, bp.createBlockStarted(), vm.ErrDRWAExecution)
				} else {
					require.ErrorIs(t, bp.commitStateForHeader(&block.MetaBlock{}, nil), vm.ErrDRWAExecution)
				}
			})
			require.Zero(t, queries, "poison precedes output-driver selection")
		})
	}

	t.Run("ordinary_node", func(t *testing.T) {
		var events []string
		vmQueries := 0
		bp := &baseProcessor{
			drwaStateOwnerExclusive: false,
			vmContainer: &mock.VMContainerMock{GetCalled: func([]byte) (vmcommon.VMExecutionHandler, error) {
				vmQueries++
				return &qualFA01PoisonVM{VMExecutionHandlerStub: &mock.VMExecutionHandlerStub{}}, nil
			}},
			hdrsForCurrBlock: &testscommon.HeadersForBlockMock{ResetCalled: func() {
				events = append(events, "headers reset")
			}},
			scheduledTxsExecutionHandler: &testscommon.ScheduledTxsExecutionStub{},
			txCoordinator: &testscommon.TransactionCoordinatorMock{
				CreateBlockStartedCalled: func() { events = append(events, "tx start") },
				AddIntermediateTransactionsCalled: func(map[block.Type][]data.TransactionHandler, []byte) error {
					events = append(events, "intermediate transactions")
					return nil
				},
			},
			feeHandler: &mock.FeeAccumulatorStub{CreateBlockStartedCalled: func(scheduled.GasAndFees) {
				events = append(events, "fees start")
			}},
			outportHandler: &outportMock.OutportStub{HasDriversCalled: func() bool {
				events = append(events, "output-driver selection")
				return false
			}},
			accountsDB: map[state.AccountsDbIdentifier]state.AccountsAdapter{
				state.UserAccountsState: &stateMock.AccountsStub{CommitCalled: func() ([]byte, error) {
					events = append(events, "account commit")
					return []byte("ordinary root"), nil
				}},
			},
		}

		require.NoError(t, bp.createBlockStarted())
		require.NoError(t, bp.commitStateForHeader(&block.MetaBlock{}, nil))
		require.Zero(t, vmQueries, "ordinary deployment never queries the poisoned DRWA VM")
		require.Equal(t, []string{"headers reset", "tx start", "fees start", "intermediate transactions", "output-driver selection", "account commit"}, events)
	})
}
