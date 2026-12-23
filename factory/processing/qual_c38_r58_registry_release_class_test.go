package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// A refused release of a retained registry origin is a fault of this node's
// own retention journal: its position, consumer and protected-consumer
// checks return the plain drwa.ErrFinalityImport (drwaFinalityEvidenceRetention
// release). It is node-local at the release, never a deterministic refusal.
func TestQualC38RegistryOriginReleaseRefusalIsNodeLocal(t *testing.T) {
	o := newQualT4Owner(t)
	originRaw, _ := o.encode(o.origin)
	require.NoError(t, o.source.RetainNativeRecord(dataRetriever.BlockHeaderUnit, o.origin.ShardID, o.origin.Epoch,
		o.originHash, originRaw, o.source.registryConsumer(o.originHash)))
	members := map[string]struct{}{string(o.originHash): {}}
	o.source.registryOrigins = func([]byte) (map[string]struct{}, error) { return members, nil }
	o.source.registryLastUse = func([]byte) (map[string]struct{}, error) { return members, nil }

	o.source.retention.failure = drwa.ErrFinalityImport
	err := o.source.releaseSettledRegistryOrigins(o.frontier, o.frontierHash)
	o.source.retention.failure = nil
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	_, err = o.source.retention.read(dataRetriever.BlockHeaderUnit, o.origin.Epoch, o.originHash)
	require.NoError(t, err, "a refused release keeps the registry pin")

	require.NoError(t, o.source.releaseSettledRegistryOrigins(o.frontier, o.frontierHash), "the same release succeeds")
	o.accountsUnchanged()
}
