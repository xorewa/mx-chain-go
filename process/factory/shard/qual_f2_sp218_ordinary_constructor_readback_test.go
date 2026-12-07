package shard

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core/pubkeyConverter"
	"github.com/multiversx/mx-chain-core-go/hashing/sha256"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/stretchr/testify/require"
)

// The pure container-factory constructors retain ordinary native dependency
// identities. No processing component, VM, node, or network is started.
func TestQualF2SP218OrdinaryShardFactoryDependencyReadback(t *testing.T) {
	source := createPreProcessorsContainerFactoryArgs()
	store := dataRetriever.NewChainStorer()
	codec := &marshal.GogoProtoMarshalizer{}
	hasher := sha256.NewSha256()
	converter, err := pubkeyConverter.NewBech32PubkeyConverter(32, "erd")
	require.NoError(t, err)
	source.Store, source.Marshalizer, source.Hasher, source.PubkeyConverter = store, codec, hasher, converter

	preFactory, err := NewPreProcessorsContainerFactory(source)
	require.NoError(t, err)
	require.False(t, preFactory.IsInterfaceNil())
	require.Same(t, store, preFactory.store)
	require.Same(t, codec, preFactory.marshalizer)
	require.Same(t, hasher, preFactory.hasher)
	require.Same(t, converter, preFactory.pubkeyConverter)
	require.Same(t, source.DataPool, preFactory.dataPool)

	intermediateSource := ArgsNewIntermediateProcessorsContainerFactory{
		ShardCoordinator: source.ShardCoordinator, Marshalizer: codec, Hasher: hasher,
		PubkeyConverter: converter, Store: store, PoolsHolder: source.DataPool,
		EconomicsFee: source.EconomicsFee, EnableEpochsHandler: source.EnableEpochsHandler,
		TxExecutionOrderHandler: source.TxExecutionOrderHandler,
	}
	intermediateFactory, err := NewIntermediateProcessorsContainerFactory(intermediateSource)
	require.NoError(t, err)
	require.False(t, intermediateFactory.IsInterfaceNil())
	require.Same(t, store, intermediateFactory.store)
	require.Same(t, codec, intermediateFactory.marshalizer)
	require.Same(t, hasher, intermediateFactory.hasher)
	require.Same(t, converter, intermediateFactory.pubkeyConverter)
	require.Same(t, source.DataPool, intermediateFactory.poolsHolder)
	require.Same(t, source.TxExecutionOrderHandler, intermediateFactory.executionOrderHandler)

	// An unavailable ordinary input service is an error, not a constructed
	// placeholder. This does not execute or change reporting order.
	intermediateSource.TxExecutionOrderHandler = nil
	missing, err := NewIntermediateProcessorsContainerFactory(intermediateSource)
	require.ErrorIs(t, err, process.ErrNilTxExecutionOrderHandler)
	require.Nil(t, missing)
}

// Exercise only the existing pure typed configuration table helper with the
// actual checked-in public rows. No VM factory construction or activation.
func TestQualF2SP218OrdinaryShardVersionConfigReadback(t *testing.T) {
	cfg, err := common.LoadMainConfig(filepath.Join("..", "..", "..", "cmd", "node", "config", "config.toml"))
	require.NoError(t, err)
	rows := cfg.VirtualMachine.Execution.WasmVMVersions
	require.NotEmpty(t, rows)

	holder := &vmContainerFactory{wasmVMVersions: slices.Clone(rows)}
	require.False(t, holder.IsInterfaceNil())
	holder.sortWasmVMVersions()
	require.ElementsMatch(t, rows, holder.wasmVMVersions)
	for _, row := range rows {
		// A lookup at its declared coordinate reads a label record only.
		require.Equal(t, row, holder.getMatchingVersion(row.StartEpoch))
	}
}
