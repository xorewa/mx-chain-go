package pruning_test

import (
	"github.com/multiversx/mx-chain-go/storage/pruning"
	"github.com/stretchr/testify/require"
	"testing"
)

type x53PromotedBase struct{ baseLevelDb *int }
type x53NilEmbedded struct{ *x53PromotedBase }

func TestX53R2PromotedNilLayoutFailsClosed(t *testing.T) {
	require.NotPanics(t, func() {
		require.Nil(t, pruning.DRWALevelDBCommittedReader(&x53NilEmbedded{}))
	})
}
