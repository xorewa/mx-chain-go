package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/testscommon"
)

// Option C (owner entry 331): the native-carrier classifier. Every input
// keeps the inner classifier's answer in both entry points, except the
// native delivery of an installed carrier (metachain ESDT system contract,
// asynchronous call), which is the carrier's built-in call.
func TestQualClaudeSixNativeCarrierTxTypes(t *testing.T) {
	builtIns := nativeBuiltins.NewBuiltInFunctionContainer()
	_, err := NewNativeCarrierTxTypes(nil, builtIns)
	require.ErrorIs(t, err, ErrInvalidRegistryDelta)
	inner := &testscommon.TxTypeHandlerMock{
		ComputeTransactionTypeCalled: func(data.TransactionHandler) (process.TransactionType, process.TransactionType, bool) {
			return process.MoveBalance, process.MoveBalance, true
		},
		ComputeTransactionTypeInEpochCalled: func(data.TransactionHandler, uint32) (process.TransactionType, process.TransactionType, bool) {
			return process.SCInvoking, process.SCInvoking, false
		},
	}
	_, err = NewNativeCarrierTxTypes(inner, nil)
	require.ErrorIs(t, err, ErrInvalidRegistryDelta)

	registry, err := NewShardRegistry(qualContainmentStore(t), 0)
	require.NoError(t, err)
	require.NoError(t, builtIns.Add(RegistryDeltaFunctionName, registry.DeltaFunction()))
	require.NoError(t, builtIns.Add("ordinaryBuiltIn", &metachainCarrierName{}))
	kinds, err := NewNativeCarrierTxTypes(inner, builtIns)
	require.NoError(t, err)
	require.False(t, kinds.IsInterfaceNil())
	require.True(t, (*nativeCarrierTxTypes)(nil).IsInterfaceNil())

	delivery := func(sender []byte, callType vmData.CallType, function string) *smartContractResult.SmartContractResult {
		return &smartContractResult.SmartContractResult{Value: big.NewInt(0), SndAddr: sender, RcvAddr: registryDeltaSystemAddress(0),
			Data: []byte(function + "@00"), CallType: callType}
	}
	native := delivery(bytes.Clone(core.ESDTSCAddress), vmData.AsynchronousCall, RegistryDeltaFunctionName)
	first, second, relayed := kinds.ComputeTransactionType(native)
	require.Equal(t, []interface{}{process.BuiltInFunctionCall, process.BuiltInFunctionCall, true}, []interface{}{first, second, relayed})
	first, second, relayed = kinds.ComputeTransactionTypeInEpoch(native, 12)
	require.Equal(t, []interface{}{process.BuiltInFunctionCall, process.BuiltInFunctionCall, false}, []interface{}{first, second, relayed})

	for label, tx := range map[string]data.TransactionHandler{
		"ordinary sender":        delivery(bytes.Repeat([]byte{3}, 32), vmData.AsynchronousCall, RegistryDeltaFunctionName),
		"direct call":            delivery(bytes.Clone(core.ESDTSCAddress), vmData.DirectCall, RegistryDeltaFunctionName),
		"not installed":          delivery(bytes.Clone(core.ESDTSCAddress), vmData.AsynchronousCall, LifecycleSealFunctionName),
		"installed, not carrier": delivery(bytes.Clone(core.ESDTSCAddress), vmData.AsynchronousCall, "ordinaryBuiltIn"),
		"user transaction":       &transaction.Transaction{SndAddr: bytes.Clone(core.ESDTSCAddress), Data: []byte(RegistryDeltaFunctionName)},
		"nil result":             (*smartContractResult.SmartContractResult)(nil),
	} {
		first, second, relayed = kinds.ComputeTransactionType(tx)
		require.Equal(t, []interface{}{process.MoveBalance, process.MoveBalance, true}, []interface{}{first, second, relayed}, label)
		first, second, relayed = kinds.ComputeTransactionTypeInEpoch(tx, 12)
		require.Equal(t, []interface{}{process.SCInvoking, process.SCInvoking, false}, []interface{}{first, second, relayed}, label)
	}
	var _ vmcommon.BuiltinFunction = registry.DeltaFunction()
}
