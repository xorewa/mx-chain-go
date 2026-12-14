package pruning_test

import (
	"github.com/multiversx/mx-chain-go/storage/pruning"
	"github.com/stretchr/testify/require"
	"testing"
)

type x53R3PromotedBase struct{ baseLevelDb *int }
type x53R3NilEmbedded struct{ *x53R3PromotedBase }

func TestX53R3R2PromotedNilLayoutFailsClosed(t *testing.T) {
	require.NotPanics(t, func() {
		require.Nil(t, pruning.DRWALevelDBCommittedReader(&x53R3NilEmbedded{}))
	})
}
