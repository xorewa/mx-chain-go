package processorV2

import (
	"errors"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// laneIHookLatch is a TEST ONLY hook with the R-4 transaction latch: the
// failure stands for a DRWA hook error observed during the entry.
type laneIHookLatch struct {
	*testscommon.BlockChainHookStub
	failure      error
	begins, ends int
	depth        int
}

func (h *laneIHookLatch) BeginDRWATransaction() { h.begins++; h.depth++ }
func (h *laneIHookLatch) EndDRWATransaction() error {
	h.ends++
	h.depth--
	if h.depth != 0 {
		return nil
	}
	return h.failure
}

// REVIEW_RECHECK R-4: every top-level entry of the processor opens the hook
// latch and, when the outermost entry ends with a latched DRWA hook
// failure, returns ExecutionFailed with it (the block fails); with no latch
// the entry's own results are unchanged.
func TestQualLaneIEveryEntryReadsTheHookLatch(t *testing.T) {
	failure := fmt.Errorf("%w: TEST ONLY hook failure", vm.ErrDRWAExecution)
	tx := &transaction.Transaction{Value: big.NewInt(0), Data: []byte("TEST ONLY")}
	entries := map[string]func(sc *scProcessor) (vmcommon.ReturnCode, error){
		"smart contract call": func(sc *scProcessor) (vmcommon.ReturnCode, error) {
			return sc.ExecuteSmartContractTransaction(nil, nil, nil)
		},
		"built-in":              func(sc *scProcessor) (vmcommon.ReturnCode, error) { return sc.ExecuteBuiltInFunction(tx, nil, nil) },
		"deploy":                func(sc *scProcessor) (vmcommon.ReturnCode, error) { return sc.DeploySmartContract(nil, nil) },
		"smart contract result": func(sc *scProcessor) (vmcommon.ReturnCode, error) { return sc.ProcessSmartContractResult(nil) },
		"result with a built-in": func(sc *scProcessor) (vmcommon.ReturnCode, error) {
			return sc.ProcessSmartContractResult(&smartContractResult.SmartContractResult{Value: big.NewInt(0)})
		},
	}
	for name, entry := range entries {
		t.Run(name, func(t *testing.T) {
			for _, latched := range []bool{false, true} {
				args := createMockSmartContractProcessorArguments()
				hook := &laneIHookLatch{BlockChainHookStub: &testscommon.BlockChainHookStub{}}
				if latched {
					hook.failure = failure
				}
				args.BlockChainHook = hook
				sc, err := NewSmartContractProcessorV2(args)
				require.NoError(t, err)
				code, err := func() (code vmcommon.ReturnCode, err error) {
					defer func() {
						if r := recover(); r != nil {
							err = errors.New(fmt.Sprint("TEST ONLY panic: ", r))
						}
					}()
					return entry(sc)
				}()
				require.Equal(t, hook.begins, hook.ends, "every entry is ended")
				require.Positive(t, hook.begins)
				require.Zero(t, hook.depth)
				if latched {
					require.Equal(t, vmcommon.ExecutionFailed, code)
					require.Same(t, failure, err)
				} else {
					require.True(t, err != failure, "the entry's own error")
				}
			}
		})
	}
}

// A hook without the latch (no DRWA) leaves the entry unchanged.
func TestQualLaneIEntryWithoutTheLatchIsUnchanged(t *testing.T) {
	args := createMockSmartContractProcessorArguments()
	sc, err := NewSmartContractProcessorV2(args)
	require.NoError(t, err)
	code, err := sc.ProcessSmartContractResult(nil)
	require.Zero(t, code)
	require.Error(t, err)
	require.False(t, errors.Is(err, vm.ErrDRWAExecution))
}
