package processing_test

import (
	"reflect"
	"testing"
	"unsafe"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process"
)

// claudeSixEField reads (test only) an unexported field.
func claudeSixEField(t *testing.T, holder reflect.Value, name string) reflect.Value {
	t.Helper()
	for holder.Kind() == reflect.Pointer || holder.Kind() == reflect.Interface {
		holder = holder.Elem()
	}
	field := holder.FieldByName(name)
	require.True(t, field.IsValid(), "field %s", name)
	return reflect.NewAt(field.Type(), unsafe.Pointer(field.UnsafeAddr())).Elem()
}

// Owner entry 331, option E': the shard creator (newShardBlockProcessor)
// gives its transaction processor and smart-contract processor the retained
// execution classification, and its gas computation - which also feeds the
// proposal's gasConsumption - the state-free one. On the node without DRWA
// all three are the same upstream classifier.
func TestQualClaudeSixEPrimeCreatorInstallsBothClassifications(t *testing.T) {
	// The transaction coordinator's and the transaction preprocessor's own
	// classifiers (blockProcessorCreator.go:563, :486).
	coordination := func(n *qualSP268OriginalNode) (coordinator, preprocessor process.TxTypeHandler) {
		base := claudeSixEField(t, reflect.ValueOf(n.bp), "baseProcessor")
		tc := claudeSixEField(t, base, "txCoordinator")
		coordinator = claudeSixEField(t, tc, "txTypeHandler").Interface().(process.TxTypeHandler)
		execution := claudeSixEField(t, tc, "preProcExecution")
		preprocessors := claudeSixEField(t, execution, "txPreProcessors")
		txs := preprocessors.MapIndex(reflect.ValueOf(block.TxBlock))
		require.True(t, txs.IsValid(), "the transaction preprocessor")
		preprocessor = claudeSixEField(t, txs, "txTypeHandler").Interface().(process.TxTypeHandler)
		return coordinator, preprocessor
	}
	classifiers := func(n *qualSP268OriginalNode) (txs, contracts, gas process.TxTypeHandler) {
		base := claudeSixEField(t, reflect.ValueOf(n.txs), "baseTxProcessor")
		txs = claudeSixEField(t, base, "txTypeHandler").Interface().(process.TxTypeHandler)
		proxy := claudeSixEField(t, base, "scProcessor")
		args := claudeSixEField(t, proxy, "args")
		contracts = claudeSixEField(t, args, "TxTypeHandler").Interface().(process.TxTypeHandler)
		gasHandler := claudeSixEField(t, args, "GasHandler")
		gas = claudeSixEField(t, gasHandler, "txTypeHandler").Interface().(process.TxTypeHandler)
		return txs, contracts, gas
	}
	for _, synthetic := range []bool{false, true} {
		n := qualSP268OriginalNodeOf(t, true, synthetic)
		require.NotNil(t, n.execution)
		txs, contracts, gas := classifiers(n)
		require.True(t, txs == n.execution, "the transaction processor classifies as execution")
		require.True(t, contracts == n.execution, "the smart-contract processor classifies as execution")
		require.False(t, gas == n.execution, "the gas computation does not read the registry")
		_, stateFree := gas.(interface{ StateFree() process.TxTypeHandler })
		require.True(t, stateFree, "the gas computation has the shard's state-free classification")
		coordinator, preprocessor := coordination(n)
		require.True(t, coordinator == gas, "the transaction coordinator has the same state-free classification")
		require.True(t, preprocessor == gas, "the transaction preprocessor has the same state-free classification")
	}
	plain := qualSP268OriginalNodeOf(t, false, false)
	require.Nil(t, plain.execution)
	txs, contracts, gas := classifiers(plain)
	require.True(t, txs == contracts && contracts == gas, "the node without DRWA keeps one upstream classifier")
	coordinator, preprocessor := coordination(plain)
	require.True(t, coordinator == gas && preprocessor == gas, "the node without DRWA keeps one upstream classifier")
	_, wrapped := gas.(interface{ StateFree() process.TxTypeHandler })
	require.False(t, wrapped)
}
