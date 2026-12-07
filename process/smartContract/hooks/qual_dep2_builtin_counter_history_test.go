package hooks_test

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks/counters"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

// Counter bookkeeping only, not an admission or an executed transfer.
// The activation predicate and installed-function marker are labelled test
// suppliers; the actual usage counter and ESDT parser are the components tested.
func TestDep2BuiltinCounterHistory(t *testing.T) {
	args := createMockBlockChainHookArgs()
	args.EnableEpochsHandler = enableEpochsHandlerMock.NewEnableEpochsHandlerStub(
		common.MaxBlockchainHookCountersFlag, common.FixCorrectSmallIntAndGasLimitsFlag)
	parser, err := parsers.NewESDTTransferParser(&marshal.GogoProtoMarshalizer{})
	require.NoError(t, err)
	counter, err := counters.NewUsageCounter(parser, args.EnableEpochsHandler)
	require.NoError(t, err)
	args.Counter = counter
	args.GasSchedule = testscommon.NewGasScheduleNotifierMock(map[string]map[string]uint64{
		common.MaxPerTransaction: {
			"MaxBuiltInCallsPerTx": 10, "MaxNumberOfTransfersPerTx": 10, "MaxNumberOfTrieReadsPerTx": 10,
		},
	})
	var events []string
	args.DRWABuiltInAdmission = &qualSP225HookAdmission{events: &events}
	args.DRWABuiltInEnforcedAt = func(epoch uint32, round uint64) bool {
		return epoch >= 12
	}
	hook, err := hooks.NewBlockChainHookImpl(args)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, hook.Close()) })
	read := func(calls, transfers uint64) {
		t.Helper()
		require.Equal(t, map[string]uint64{
			"CrtBuiltInCallsPerTx": calls, "CrtNumberOfTransfersPerTx": transfers, "CrtNumberOfTrieReadsPerTx": 0,
		}, hook.GetCounterValues())
		require.Empty(t, events, "counter bookkeeping must not invoke admission")
	}
	sender, recipient := bytes.Repeat([]byte{0x21}, 32), bytes.Repeat([]byte{0x22}, 32)
	token, nft := []byte("SAMPLE-abcdef"), []byte("ART-abcdef")
	transfer := &vmcommon.ContractCallInput{
		RecipientAddr: recipient, Function: core.BuiltInFunctionESDTTransfer,
		VMInput: vmcommon.VMInput{CallerAddr: sender, Arguments: [][]byte{token, {7}}},
	}
	batch := &vmcommon.ContractCallInput{
		RecipientAddr: sender, Function: core.BuiltInFunctionMultiESDTNFTTransfer,
		VMInput: vmcommon.VMInput{CallerAddr: sender, Arguments: [][]byte{recipient, {2}, token, {0}, {3}, nft, {1}, {1}}},
	}
	supply := &vmcommon.ContractCallInput{Function: "DRWASupplyChange"}
	require.NoError(t, hook.SetCurrentHeader(&block.Header{Epoch: 11}))
	require.ErrorIs(t, hook.CheckDRWADirectHolderBuiltinCounters(transfer), vm.ErrDRWAExecution)
	require.ErrorIs(t, hook.CheckDRWAInitialSupplyBuiltinCounters(supply), vm.ErrDRWAExecution)
	read(0, 0)

	require.NoError(t, hook.SetCurrentHeader(&block.Header{Epoch: 12}))
	require.NoError(t, hook.CheckDRWADirectHolderBuiltinCounters(transfer))
	read(1, 1)
	require.NoError(t, hook.CheckDRWADirectHolderBuiltinCounters(batch))
	read(2, 3)
	require.ErrorIs(t, hook.CheckDRWAInitialSupplyBuiltinCounters(supply), vm.ErrDRWAExecution)
	read(2, 3)

	nativeCalls := 0
	require.NoError(t, args.BuiltInFunctions.Add(supply.Function, &mock.BuiltInFunctionStub{
		ProcessBuiltinFunctionCalled: func(_, _ vmcommon.UserAccountHandler, _ *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
			nativeCalls++
			return nil, nil
		},
	}))
	require.NoError(t, hook.CheckDRWAInitialSupplyBuiltinCounters(supply))
	read(3, 3)
	require.ErrorIs(t, hook.CheckDRWADirectHolderBuiltinCounters(supply), vm.ErrDRWAExecution)
	read(3, 3)
	require.Zero(t, nativeCalls)
	require.ErrorIs(t, hook.CheckDRWADirectHolderBuiltinCounters(nil), vm.ErrDRWAExecution)
	require.ErrorIs(t, hook.CheckDRWAInitialSupplyBuiltinCounters(nil), vm.ErrDRWAExecution)
	read(3, 3)
	hook.ResetCounters()
	read(0, 0)
}
