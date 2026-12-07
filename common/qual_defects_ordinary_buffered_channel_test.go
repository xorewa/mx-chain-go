package common

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

type ordinaryChannelReportEntry struct {
	key, value []byte
}

func (entry ordinaryChannelReportEntry) Key() []byte   { return entry.key }
func (entry ordinaryChannelReportEntry) Value() []byte { return entry.value }

// Completing an ordinary detached report channel must not discard its
// remaining buffered rows. No trie, native state, node or network is involved.
func TestQualDefectsOrdinaryBufferedChannelCompletion(t *testing.T) {
	queue := make(chan core.KeyValueHolder, 2)
	first := ordinaryChannelReportEntry{key: []byte("one"), value: []byte("display-one")}
	second := ordinaryChannelReportEntry{key: []byte("two"), value: []byte("display-two")}
	queue <- first
	queue <- second
	CloseKeyValueHolderChan(queue)

	for _, want := range []ordinaryChannelReportEntry{first, second} {
		select {
		case entry, open := <-queue:
			require.True(t, open)
			require.Equal(t, want.Key(), entry.Key())
			require.Equal(t, want.Value(), entry.Value())
		default:
			t.Fatal("buffered report row unavailable")
		}
	}
	select {
	case _, open := <-queue:
		require.False(t, open)
	default:
		t.Fatal("report channel did not complete")
	}
}
