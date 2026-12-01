package factory

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/multiversx/mx-chain-go/vm/mock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Both the genesis and live system contract factories must expose the
// configured ordinary issuance price through the resulting ESDT contract.
func TestQualF4StdOrdinaryESDTFactoryConfigReadback(t *testing.T) {
	for _, genesis := range []bool{true, false} {
		name := "runtime"
		if genesis {
			name = "genesis"
		}
		t.Run(name, func(t *testing.T) {
			args := createMockNewSystemScFactoryArgs()
			args.EnableEpochsHandler = enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.ESDTFlag)
			args.SystemSCConfig.ESDTSystemSCConfig.BaseIssuingCost = "731"
			var output [][]byte
			args.SystemEI = &mock.SystemEIStub{FinishCalled: func(value []byte) { output = append(output, append([]byte(nil), value...)) }}
			f, err := NewSystemSCFactory(args)
			require.NoError(t, err)
			var c vm.SystemSCContainer
			if genesis {
				c, err = f.CreateForGenesis()
			} else {
				c, err = f.Create()
			}
			require.NoError(t, err)
			contract, err := c.Get(vm.ESDTSCAddress)
			require.NoError(t, err)
			rc := contract.Execute(&vmcommon.ContractCallInput{RecipientAddr: vm.ESDTSCAddress, Function: "getContractConfig", VMInput: vmcommon.VMInput{CallerAddr: []byte("holder"), CallValue: big.NewInt(0)}})
			require.Equal(t, vmcommon.Ok, rc)
			require.Len(t, output, 4)
			require.Equal(t, big.NewInt(731), new(big.Int).SetBytes(output[1]))
			require.Positive(t, new(big.Int).SetBytes(output[2]).Uint64())
			require.GreaterOrEqual(t, new(big.Int).SetBytes(output[3]).Uint64(), new(big.Int).SetBytes(output[2]).Uint64())
		})
	}
}

// A malformed ordinary issuance price is an error in either factory path,
// not a silently initialized system contract with a different price.
func TestQualF4StdOrdinaryESDTFactoryInvalidCost(t *testing.T) {
	for _, genesis := range []bool{true, false} {
		name := "runtime"
		if genesis {
			name = "genesis"
		}
		t.Run(name, func(t *testing.T) {
			args := createMockNewSystemScFactoryArgs()
			args.SystemSCConfig.ESDTSystemSCConfig.BaseIssuingCost = "not-a-decimal"
			f, err := NewSystemSCFactory(args)
			require.NoError(t, err)
			var c vm.SystemSCContainer
			if genesis {
				c, err = f.CreateForGenesis()
			} else {
				c, err = f.Create()
			}
			require.ErrorIs(t, err, vm.ErrInvalidBaseIssuingCost)
			require.Nil(t, c)
		})
	}
}
