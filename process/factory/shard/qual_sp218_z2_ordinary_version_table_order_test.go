package shard

import (
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/stretchr/testify/require"
)

// Check only the ordering of a detached configuration table. The labels
// are synthetic; no VM is created, selected, activated, or executed.
func TestQualSP218Z2OrdinaryVersionTableOrder(t *testing.T) {
	early := config.WasmVMVersionByEpoch{StartEpoch: 3, Version: "example-a"}
	middle := config.WasmVMVersionByEpoch{StartEpoch: 7, Version: "example-b"}
	late := config.WasmVMVersionByEpoch{StartEpoch: 10, Version: "example-c"}
	holder := &vmContainerFactory{wasmVMVersions: []config.WasmVMVersionByEpoch{late, early, middle}}

	want := []config.WasmVMVersionByEpoch{early, middle, late}
	holder.sortWasmVMVersions()
	require.Equal(t, want, holder.wasmVMVersions)
	holder.sortWasmVMVersions()
	require.Equal(t, want, holder.wasmVMVersions)
}
