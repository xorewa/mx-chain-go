package core

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The generator consumes the encoded Go source of each production driver
// installer. A selected-transition installer must remain in the P17 census.
func TestY19SP268SelectedTransitionDriversFromEncodedSource(t *testing.T) {
	generated, err := qualSP268DRWAMetaEndpoints(newQualSP268Source())
	require.NoError(t, err)
	for _, name := range []string{
		"RootAckCreditFunctionName",
		"RootGasStartFunctionName",
		"RootGasAdvanceFunctionName",
		"RootGasRetryFunctionName",
	} {
		require.Contains(t, generated, "driver:"+name)
	}
}

func TestY19SP268UnclassifiedSelectedTransitionDriverFromEncodedSource(t *testing.T) {
	base := newQualSP268Source()
	const path = "process/drwa/rootGasPhaseOwner.go"
	raw, err := base.read("node", path)
	require.NoError(t, err)
	raw = append(raw, []byte(`
func y19SP268UnclassifiedSelectedDriver(c interface {
	SetSelectedTransitionDriverOperation(string, any, any) error
}) {
	_ = c.SetSelectedTransitionDriverOperation("DRWAP17UnclassifiedSelected", nil, nil)
}
`)...)
	generated, err := qualSP268DRWAMetaEndpoints(base.with("node", path, raw))
	require.NoError(t, err)
	require.Contains(t, generated, `driver:"DRWAP17UnclassifiedSelected"`)
	require.ErrorContains(t, qualSP268Compare("drwa_meta_endpoints", generated, qualSP268AllCurated(t)), "unclassified entry")
}
