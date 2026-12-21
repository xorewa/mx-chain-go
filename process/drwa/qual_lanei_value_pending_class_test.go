package drwa

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Round 56 reconcile, class 5 (BLOCKABORT L1): an incoming regulated value
// result with no destination value owner. No node of this candidate has such
// an owner, so the cause is identical on every node: deterministic (error
// class rules r1 §1.1). It must be neither vm.ErrDRWAExecution (node-local:
// every node fails the block at once, a halt) nor vm.ErrDRWANativeWorkPending
// (lagging work: also block-failing on every node). A caller passing another
// hash is an internal fault of this node and stays node-local.
func TestQualLaneIIncomingRegulatedValueWithoutOwnerIsDeterministic(t *testing.T) {
	claudeCovRelayedOriginal(t, func(t *testing.T, w *qualAR18RelayWorld, real *NativeDirectHolderOwner, tx *nativeTx.Transaction,
		auth *nativeValidation.LeaseOriginalAuthentication, input *vmcommon.ContractCallInput) {
		local, remote := claudeCovForeignAndLocalSCRAddresses(t, real)
		scr := &smartContractResult.SmartContractResult{Value: new(big.Int), SndAddr: bytes.Clone(remote), RcvAddr: bytes.Clone(local),
			Data: []byte(fmt.Sprintf("ESDTTransfer@%x@04", w.token)), CallType: vmData.DirectCall, GasLimit: 1, GasPrice: 1}
		hash, err := core.CalculateHash(real.args.Source.ProtoMarshalizer, real.args.Source.Hasher, scr)
		require.NoError(t, err)

		claimed, err := real.CheckIncomingValueSCR(scr, hash)
		require.True(t, claimed, "the regulated result is never dispatched as an ordinary result")
		require.ErrorIs(t, err, vm.ErrDRWAValueCarrierPending)
		require.False(t, errors.Is(err, vm.ErrDRWAExecution))
		require.False(t, errors.Is(err, vm.ErrDRWANativeWorkPending))
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))

		claimed, err = real.CheckIncomingValueSCR(scr, []byte("TEST ONLY not its hash"))
		require.True(t, claimed)
		require.ErrorIs(t, err, vm.ErrDRWAExecution)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	})
}
