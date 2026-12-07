package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Accounting-only unit examples. These are not selected resource values,
// owner approvals, an admitted programme or an executed protected operation.
func TestQualF6NativeLocalValueGasPartition(t *testing.T) {
	const transfer = core.BuiltInFunctionESDTTransfer
	const mint = core.BuiltInFunctionESDTLocalMint
	schedule := map[string]map[string]uint64{common.BuiltInCost: {transfer: 7, mint: 11}}
	for _, tc := range []struct {
		name           string
		function       string
		schedule       map[string]map[string]uint64
		provided, gate uint64
		output         *vmcommon.VMOutput
		ok             bool
	}{
		{"plain transfer arithmetic", transfer, schedule, 50, 13, &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: 30}, true},
		{"origin mint arithmetic", mint, schedule, 50, 13, &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: 26}, true},
		{"fully consumed", mint, schedule, 24, 13, &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, true},
		{"intrinsic unavailable", mint, nil, 50, 13, &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: 26}, false},
		{"gate unselected", mint, schedule, 50, 0, &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: 39}, false},
		{"gate not covered", mint, schedule, 12, 13, &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, false},
		{"intrinsic not covered", mint, schedule, 23, 13, &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, false},
		{"no output", mint, schedule, 50, 13, nil, false},
		{"native non-success", mint, schedule, 50, 13, &vmcommon.VMOutput{ReturnCode: vmcommon.UserError}, false},
		{"accounting disagreement", transfer, schedule, 50, 13, &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: 29}, false},
		{"different owner", core.BuiltInFunctionESDTLocalBurn, schedule, 50, 13, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := verifyNativeLocalValueGasPartition(tc.schedule, tc.function, tc.provided, tc.gate, tc.output)
			if tc.ok {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, vm.ErrDRWAExecution)
			}
		})
	}
}
