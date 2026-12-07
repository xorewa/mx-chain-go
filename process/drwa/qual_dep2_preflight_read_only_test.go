package drwa

import (
	"math/big"
	"testing"

	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	vmdata "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Classification only: the native writer has no class proof owners and the
// workset consists solely of inert namespace labels, with no encoded records
// or evidence. No preflight, promotion, authority or transaction is executed.
func TestDep2NativeHolderPreflightRequirement(t *testing.T) {
	_, _, shards := sp238SShards(t, "preserve-and-close")
	n := shards[0]
	setup := n.withSetup()
	admission, err := NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{
		Accounts: n.store, Coordinator: n.coord, RecordBytes: 4096,
		Marshaller: setup.args.Marshaller, Hasher: setup.args.Hasher,
		Dependencies: n.gate, Setup: setup,
	})
	require.NoError(t, err)
	writer, err := NewHolderNativeWriter(admission)
	require.NoError(t, err)
	root, journal := qualSP224State(t, n.store)
	host := &finalityHost{}
	ordinary := preparedFinalPromotion{candidate: pendingFinalCandidate{key: []byte("unrelated test namespace")}}
	profile := preparedFinalPromotion{candidate: pendingFinalCandidate{key: []byte(holderProfileKeyPrefix)}}
	decision := preparedFinalPromotion{candidate: pendingFinalCandidate{key: []byte(HolderDecisionKeyPrefix)}}
	require.False(t, host.requiresHolderSuccessPreflight([]preparedFinalPromotion{profile}))
	host.args.Classes = writer.FinalityClasses()
	require.False(t, host.requiresHolderSuccessPreflight([]preparedFinalPromotion{decision}))
	require.NoError(t, admission.SetAuthority(writer))
	require.False(t, host.requiresHolderSuccessPreflight(nil))
	require.False(t, host.requiresHolderSuccessPreflight([]preparedFinalPromotion{ordinary}))
	require.True(t, host.requiresHolderSuccessPreflight([]preparedFinalPromotion{ordinary, profile}))
	require.True(t, host.requiresHolderSuccessPreflight([]preparedFinalPromotion{ordinary, decision}))
	after, afterJournal := qualSP224State(t, n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

// The detached generic call shape is not authentication; these specimens
// have no real addresses, signatures, DRWA function or transaction processor.
func TestDep2NativeValueShapeMetadata(t *testing.T) {
	tx := &nativeTx.Transaction{Value: new(big.Int), GasPrice: 2, GasLimit: 10,
		SndAddr: []byte("test sender label"), RcvAddr: []byte("test recipient label")}
	input := &vmcommon.ContractCallInput{
		VMInput: vmcommon.VMInput{
			CallerAddr: tx.SndAddr, CallType: vmdata.DirectCall, CallValue: new(big.Int),
			GasPrice: 2, GasProvided: 9,
		},
		RecipientAddr: tx.RcvAddr,
	}
	require.ErrorIs(t, checkNativeValueOriginalShape(nil, input), errDirectHolderRoute)
	require.ErrorIs(t, checkNativeValueOriginalShape(tx, input), errDirectHolderRoute)
	for _, async := range []*vmcommon.AsyncArguments{
		{CallID: []byte("test metadata")},
		{CallerCallID: []byte("test metadata")},
		{CallbackAsyncInitiatorCallID: []byte("test metadata")},
		{GasAccumulated: 1},
	} {
		input.AsyncArguments = async
		require.ErrorIs(t, checkNativeValueOriginalShape(tx, input), errDirectHolderRoute)
	}
	input.AsyncArguments = &vmcommon.AsyncArguments{}
	require.NoError(t, checkNativeValueOriginalShape(tx, input))
}
