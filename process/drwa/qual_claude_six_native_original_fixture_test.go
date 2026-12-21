package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// qualSixOriginalTypes gives a fixture's native transaction classifier the
// execution classification newShardBlockProcessor gives the shard's
// transaction and smart-contract processors (factory drwaNativeCarrierTxTypes
// and drwaExecutionTxTypes), with the selector bound as
// newDRWANativeDirectHolderOwner binds the original owner (owner entry 331,
// option E').
func qualSixOriginalTypes(t *testing.T, inner process.TxTypeHandler, container vmcommon.BuiltInFunctionContainer,
	selector NativeOriginalSelector) process.TxTypeHandler {
	t.Helper()
	types, err := NewNativeCarrierTxTypes(inner, container)
	require.NoError(t, err)
	require.NoError(t, types.(*nativeCarrierTxTypes).BindNativeOriginals(selector))
	return types
}

// qualSixRegistered is a SYNTHETIC shard registry classification: exactly
// the given token is a member. It stands in for the one precondition that the
// fixture's original names a registered token; an in-process world produces
// no canonical final registration record (registrySettlement.go L99-127).
func qualSixRegistered(token []byte) *ShardClassification {
	return NewShardClassification(claudeDirectFTRegistry{regulated: token})
}

// qualSixOriginalSelector is the production selector (the original owner's
// RegulatedOriginalCall / NamesOriginalToken) over the fixture's setup,
// holder admission, validation source and SYNTHETIC registry.
func qualSixOriginalSelector(setup *SetupShard, holder *HolderDecisionAdmission, source nativeValidation.NativeValidationSource,
	registered []byte) *NativeDirectHolderOwner {
	return &NativeDirectHolderOwner{args: ArgsNativeDirectHolderOwner{Classifier: qualSixRegistered(registered),
		Setup: setup, Holder: holder, Source: source}}
}
