package data

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	factoryStub "github.com/multiversx/mx-chain-go/testscommon/factory"
	"github.com/stretchr/testify/require"
)

func TestX51ReplayHashSizeOnlyReadsHasherWhenRetentionEnabled(t *testing.T) {
	reads := 0
	core := &factoryStub.CoreComponentsHolderStub{HasherCalled: func() hashing.Hasher {
		reads++
		return blake2b.NewBlake2b()
	}}
	factory := &dataComponentsFactory{core: core}
	require.Zero(t, factory.drwaReplayHashSize())
	require.Zero(t, reads, "ordinary path must not acquire replay hash size")

	factory.retainDRWAReplayHistory = true
	require.Equal(t, blake2b.NewBlake2b().Size(), factory.drwaReplayHashSize())
	require.Equal(t, 1, reads)
}
