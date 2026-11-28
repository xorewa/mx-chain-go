package drwa

import (
	"math/bits"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// Check detached, valid membership representations with interleaved categories.
// These fixture dimensions are not selected release parameters. No admission,
// authorization, action execution or store mutation is exercised.
func TestQualSP228MixedCategoryRepresentation(t *testing.T) {
	const ordinary, protected = 3, 3
	g := &governedActionRecords{
		codec: &registrationRecords{marshaller: &marshal.GogoProtoMarshalizer{}, hasher: blake2b.NewBlake2b(), maxBytes: 4096},
		total: ordinary + protected, ordinary: ordinary, protected: protected,
	}
	cases := 0
	for count := 0; count <= ordinary+protected; count++ {
		for pattern := uint(0); pattern < 1<<count; pattern++ {
			p := bits.OnesCount(pattern)
			if p > protected || count-p > ordinary {
				continue
			}
			oracle := make(map[string]bool, count)
			entries := make([]governedActionMember, 0, count)
			for i := 0; i < count; i++ {
				id := make([]byte, 32)
				id[0] = byte(i + 1)
				category := pattern&(1<<i) != 0
				oracle[string(id)] = category
				entries = append(entries, governedActionMember{id: id, protected: category})
			}
			encoded, err := g.aggregate(entries)
			require.NoError(t, err)
			qualSP228CheckOccupancy(t, g, encoded, oracle)
			decoded, err := g.members(encoded)
			require.NoError(t, err)
			reencoded, err := g.aggregate(decoded)
			require.NoError(t, err)
			require.Equal(t, encoded, reencoded)
			cases++
		}
	}
	require.Equal(t, 69, cases)
	t.Logf("%d valid category layouts independently checked", cases)
}
