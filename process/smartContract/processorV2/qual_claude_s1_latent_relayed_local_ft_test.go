package processorV2

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmdata "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/process"
	nativeAuth "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// LATENT (ErrDRWAExecution sweep S1, route 1). A relayed V3 same-shard
// regulated FT original is not "local" for the V2 owner
// (drwaDirectHolderOwner.go localPlainDRWAOriginal requires !Relayed), so a
// successful owner output goes to the cross-shard source finish
// (processV2.go doExecuteBuiltInFunctionWithoutFailureProcessing,
// !localDRWA && ESDTTransfer). That finish refuses a receiver on this shard
// with vm.ErrDRWAExecution after the token has moved - the block-stopping
// class. On bfecaa63cbae the owner never succeeds there: the native holder
// policy has no route-policy owner (factory test
// TestQualClaudeS1HolderRoutePolicyOwnerAbsent, which fails the moment one
// is installed). This test pins the second half: a same-shard original that
// reaches the source finish is refused with vm.ErrDRWAExecution, without a
// fee mark. Whoever installs a route-policy owner must first make the
// relayed same-shard FT local (or refuse it before the effect) and then
// change this pin and that factory guard together.
func TestQualClaudeS1LatentSameShardFTAtTheSourceFinishStopsTheBlock(t *testing.T) {
	w := claudeAcceptNewWorld(t)
	tx := w.signed(0)
	require.Equal(t, w.coord.SelfId(), w.coord.ComputeId(tx.RcvAddr), "the receiver is on this shard")
	// The real native tx processor authenticates the signed original; the
	// synthetic owner refuses it, so the original ends as an ordinary failed
	// transaction and the owner keeps the genuine native authentication.
	w.owner.selectValue = true
	w.owner.value = func(*transaction.Transaction, *nativeAuth.LeaseOriginalAuthentication,
		*vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
		return nil, vm.ErrDRWADirectHolderRefused
	}
	_, err := w.txProc.ProcessTransaction(tx)
	require.ErrorIs(t, err, process.ErrFailedTransaction)
	require.Len(t, w.owner.auths, 1)
	auth := w.owner.auths[0]
	require.True(t, auth.NativeSourceAuthorization().MatchesOriginal(tx, w.coord.SelfId()))
	hash := w.hash(tx)
	owner := &x64R50SourceEconomicFault{x40V2SourceEconomicSpecimen: &x40V2SourceEconomicSpecimen{claudeAcceptOwner: w.owner}, leg: 590}
	w.sc.drwaDirectHolderOwner = owner
	input := &vmcommon.ContractCallInput{Function: core.BuiltInFunctionESDTTransfer,
		VMInput: vmcommon.VMInput{CallType: vmdata.DirectCall, CurrentTxHash: bytes.Clone(hash)}}
	output := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: 1590}
	beforeFees := len(w.fees)
	code, finishErr := w.sc.finishNativeDirectFTSource(tx, hash, input, output, auth, 0)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, finishErr, vm.ErrDRWAExecution, "a same-shard FT at the source finish is the block-stopping class")
	require.Zero(t, owner.marks, "no source fee mark")
	require.Len(t, w.fees, beforeFees)
}

// BLOCKABORT H3 (4cf66148b6a, drwaHolderDecisionOriginal.go "input.GasProvided
// == 0"): a selected decision original signed with only its move-balance gas
// is an ordinary failed transaction refused before the native decision owner
// runs: UserError and ErrFailedTransaction, nonce consumed, exactly the
// move-balance fee charged, and the owner is never invoked (the synthetic
// owner fails the test if it is).
func TestQualClaudeS1HolderDecisionMoveGasOnlyNeverReachesTheOwner(t *testing.T) {
	w := claudeAcceptNewWorld(t)
	w.owner.selectHolder = true
	tx := w.signed(0)
	tx.GasLimit = claudeAcceptMoveGas
	signing, err := tx.GetDataForSigning(w.source.Converter, w.source.SignMarshalizer, w.source.TxSignHasher)
	require.NoError(t, err)
	tx.Signature, err = w.source.Signer.Sign(w.key, signing)
	require.NoError(t, err)
	code, err := w.txProc.ProcessTransaction(tx)
	require.Equal(t, vmcommon.UserError, code)
	require.Equal(t, process.ErrFailedTransaction, err)
	require.Empty(t, w.owner.inputs, "the native decision owner is not invoked")
	sender := w.account(w.sender)
	require.Equal(t, uint64(1), sender.GetNonce())
	fee := new(big.Int).SetUint64(claudeAcceptMoveGas * claudeAcceptGasPrice)
	require.Equal(t, new(big.Int).Sub(big.NewInt(claudeAcceptBalance), fee), sender.GetBalance())
}
