package processing

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// This is the exact encoded observer1 shard header retained around the R57
// 18:01 Issue 05 stop (nonce 2493). The live log omits the reader's original
// error, so the reader below supplies its real deterministic content sentinel
// without claiming that the same sentinel caused the live stop.
func TestY09Issue05DeterministicRegistryFaultKeepsClassAtPin(t *testing.T) {
	o := newQualT4Owner(t)
	frontierRaw, err := os.ReadFile("testdata/y09_issue05_observer1_n2493.header")
	require.NoError(t, err)
	frontier, err := process.UnmarshalHeader(1, o.mar, frontierRaw)
	require.NoError(t, err)
	require.EqualValues(t, 2493, frontier.GetNonce())
	frontierHash := o.hasher.Compute(string(frontierRaw))
	require.Equal(t, "63df0f8bab0b2801d080a681f9b1e295f54ab545c9b84cc4b830e2820756ee11", hex.EncodeToString(frontierHash))
	result, err := common.GetLastBaseExecutionResultHandler(frontier)
	require.NoError(t, err)
	require.Equal(t, "4a89ab1aef9a0cc48195aa50a154fc40986a2ef0fa58bb6bc6107d1da9be3973", hex.EncodeToString(result.GetRootHash()))
	n, err := claudeExt4Open(t, t.TempDir(), true)
	require.NoError(t, err)
	defer func() { n.close() }()
	o.source.windowStore = n.e.windowStore
	o.source.retention.window = n.e.windowStore
	o.nonce, o.selected = frontier.GetNonce(), frontierHash
	originRaw, _ := o.encode(o.origin)
	require.NoError(t, o.source.PinNativeWindowRecord(dataRetriever.BlockHeaderUnit, o.origin, o.originHash, originRaw, nil, nil))
	o.source.registryOrigins = func([]byte) (map[string]struct{}, error) {
		return nil, drwa.ErrInvalidRegistryDelta
	}
	var pinErr error
	logged := claudeExt4CaptureLog(t, func() {
		pinErr = o.source.PinNativeWindowRecord(dataRetriever.BlockHeaderUnit, frontier, frontierHash, frontierRaw, frontier, frontierHash)
	})
	err = pinErr
	require.Contains(t, logged, "DRWA registry window origin read refused")
	require.Contains(t, logged, hex.EncodeToString(frontierHash), "the selected settled hash must be logged")
	require.Contains(t, logged, "invalid-registry-delta", "the public reader sentinel must be logged")
	require.Contains(t, logged, "deterministic", "the reader class must be logged")
	require.ErrorIs(t, err, drwa.ErrInvalidRegistryDelta)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	require.Contains(t, nativeWindowSteps(err), "advance frontier / reconcile registry")
	require.False(t, o.source.windowRevoked)
	registryErr := err
	_, err = o.source.windowStore.read(dataRetriever.BlockHeaderUnit, o.originHash, nil)
	require.NoError(t, err, "the refused registry read must leave the origin pin intact")
	o.source.windowStore.failure = storage.ErrKeyNotFound
	err = o.source.PinNativeWindowRecord(dataRetriever.BlockHeaderUnit, frontier, frontierHash, frontierRaw, frontier, frontierHash)
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err), "this node's retained store failure must stay local")
	require.False(t, o.source.windowRevoked)
	o.accountsUnchanged()
	o.source.windowStore.failure = nil
	o.source.RecordNativeWindowFault(registryErr)
	require.True(t, o.source.windowRevoked, "a failed native capture revokes continuity")
	require.True(t, o.source.stopRequested, "the registry read also serves block validation")
	require.ErrorIs(t, o.source.windowFault, drwa.ErrInvalidRegistryDelta)
}

// The selected hash and fixed error code remain diagnostic while an arbitrary
// underlying storage message must never expose its path or key in the log.
func TestY09Issue05RegistryDiagnosticRedactsStoreLocation(t *testing.T) {
	o := newQualT4Owner(t)
	const sensitive = "TEST_ONLY_LOCATION/customer-key-marker"
	fault := fmt.Errorf("%s: %w", sensitive, core.ErrDBIsClosed)
	o.source.registryOrigins = func([]byte) (map[string]struct{}, error) {
		return nil, errors.Join(drwa.ErrInvalidRegistryDelta, fault)
	}
	var readErr error
	logged := claudeExt4CaptureLog(t, func() {
		_, _, readErr = o.source.registryWindowSnapshot(o.frontier, o.frontierHash)
	})
	require.ErrorIs(t, readErr, drwa.ErrInvalidRegistryDelta)
	require.ErrorIs(t, readErr, core.ErrDBIsClosed, "the returned error keeps the actual store cause")
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(readErr))
	require.Contains(t, logged, hex.EncodeToString(o.frontierHash))
	require.Contains(t, logged, "invalid-registry-delta")
	require.Contains(t, logged, "node-local")
	require.NotContains(t, logged, sensitive)
	require.NotContains(t, logged, "customer-key-marker")
	o.accountsUnchanged()
}

// The final-ordinal reader is a second route from the same settled result to
// the native pin. A deterministic content refusal there keeps the original
// cause even after the separate window has reconciled its own records.
func TestY09Issue05DeterministicLastUseFaultKeepsClassAtPin(t *testing.T) {
	o := newQualT4Owner(t)
	frontierRaw, err := os.ReadFile("testdata/y09_issue05_observer1_n2493.header")
	require.NoError(t, err)
	frontier, err := process.UnmarshalHeader(1, o.mar, frontierRaw)
	require.NoError(t, err)
	frontierHash := o.hasher.Compute(string(frontierRaw))
	require.Equal(t, "63df0f8bab0b2801d080a681f9b1e295f54ab545c9b84cc4b830e2820756ee11", hex.EncodeToString(frontierHash))
	n, err := claudeExt4Open(t, t.TempDir(), true)
	require.NoError(t, err)
	defer func() { n.close() }()
	o.source.windowStore = n.e.windowStore
	o.source.retention.window = n.e.windowStore
	o.nonce, o.selected = frontier.GetNonce(), frontierHash
	originRaw, _ := o.encode(o.origin)
	require.NoError(t, o.source.PinNativeWindowRecord(dataRetriever.BlockHeaderUnit, o.origin, o.originHash, originRaw, nil, nil))
	require.NoError(t, o.source.RetainNativeRecord(dataRetriever.BlockHeaderUnit, o.origin.ShardID, o.origin.Epoch,
		o.originHash, originRaw, o.source.registryConsumer(o.originHash)))
	o.source.registryOrigins = func([]byte) (map[string]struct{}, error) { return map[string]struct{}{}, nil }
	o.source.registryLastUse = func([]byte) (map[string]struct{}, error) { return nil, drwa.ErrInvalidRegistryDelta }
	err = o.source.PinNativeWindowRecord(dataRetriever.BlockHeaderUnit, frontier, frontierHash, frontierRaw, frontier, frontierHash)
	require.ErrorIs(t, err, drwa.ErrInvalidRegistryDelta)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	require.Contains(t, nativeWindowSteps(err), "advance frontier / release registry origins")
	require.False(t, o.source.windowRevoked)
	retained, err := o.source.retention.read(dataRetriever.BlockHeaderUnit, o.origin.Epoch, o.originHash)
	require.NoError(t, err)
	require.Equal(t, originRaw, retained, "a refused final-ordinal read cannot release the registry pin")
	o.accountsUnchanged()
}

// Mutate only the selected-result shape or shard of the captured encoded
// header. These are committed-content refusals, not a missing node owner.
func TestY09Issue05MalformedOrForeignSettledHeaderIsDeterministic(t *testing.T) {
	o := newQualT4Owner(t)
	raw, err := os.ReadFile("testdata/y09_issue05_observer1_n2493.header")
	require.NoError(t, err)
	decoded, err := process.UnmarshalHeader(1, o.mar, raw)
	require.NoError(t, err)
	captured := decoded.(*block.HeaderV3)
	base, err := common.GetLastBaseExecutionResultHandler(captured)
	require.NoError(t, err)
	installed := o.source.registryOrigins
	readCalls := 0
	o.source.registryOrigins = func(root []byte) (map[string]struct{}, error) {
		readCalls++
		return installed(root)
	}
	for _, tc := range []struct {
		name string
		edit func(*block.HeaderV3)
	}{
		{"short selected root", func(h *block.HeaderV3) {
			h.LastExecutionResult = &block.ExecutionResultInfo{ExecutionResult: &block.BaseExecutionResult{
				HeaderNonce: base.GetHeaderNonce(), HeaderHash: base.GetHeaderHash(), RootHash: base.GetRootHash()[:31],
			}}
		}},
		{"foreign shard", func(h *block.HeaderV3) { h.ShardID = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := *captured
			tc.edit(&bad)
			_, hash := o.encode(&bad)
			o.nonce, o.selected = bad.Nonce, hash
			_, origins, err := o.source.registryWindowSnapshot(&bad, hash)
			require.Nil(t, origins)
			require.ErrorIs(t, err, drwa.ErrFinalityImport)
			require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
			require.NotErrorIs(t, err, vm.ErrDRWAExecution)
			require.Zero(t, readCalls, "malformed selection cannot enter the registry reader")
			o.accountsUnchanged()
		})
	}
}
