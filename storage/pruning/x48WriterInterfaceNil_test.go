package pruning_test

import (
	"testing"

	"github.com/multiversx/mx-chain-go/storage/pruning"
	"github.com/stretchr/testify/require"
)

func TestX48DRWAWriterStorerIsInterfaceNil(t *testing.T) {
	var missing *pruning.DRWAWriterStorer
	require.True(t, missing.IsInterfaceNil())
	writer, err := pruning.NewDRWAWriterStorer(x10DiskWriterArgs(t, t.TempDir(), 1), false, 0)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, writer.Close()) })
	require.False(t, writer.IsInterfaceNil())
}
