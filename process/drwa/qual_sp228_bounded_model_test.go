package drwa

import (
	"encoding/binary"
	"fmt"
	"sort"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// The oracle has no host, identity, authority, funding, or effect machinery.
// A map describes the accounting of benign live entries, independently of the
// production codec. Fixture capacities are not selected release parameters.
func qualSP228CheckOccupancy(t *testing.T, g *governedActionRecords, encoded []byte, want map[string]bool) {
	t.Helper()
	ordinary := 0
	for _, protected := range want {
		if !protected {
			ordinary++
		}
	}
	var retained batch.Batch
	require.NoError(t, retained.Unmarshal(encoded))
	require.Len(t, retained.Data, 4)
	require.Equal(t, uint64(len(want)), binary.BigEndian.Uint64(retained.Data[0]))
	require.Equal(t, uint64(ordinary), binary.BigEndian.Uint64(retained.Data[1]))
	members, err := g.members(encoded)
	require.NoError(t, err)
	got := make(map[string]bool, len(members))
	for _, member := range members {
		got[string(member.id)] = member.protected
	}
	require.Len(t, members, len(want))
	require.Equal(t, want, got)
}

func TestQualSP228DeterministicBoundedAccounting(t *testing.T) {
	for _, limits := range [][2]int{{0, 1}, {1, 1}, {1, 3}, {3, 1}, {2, 3}} {
		t.Run(fmt.Sprint(limits), func(t *testing.T) {
			g := &governedActionRecords{
				codec: &registrationRecords{marshaller: &marshal.GogoProtoMarshalizer{}, hasher: blake2b.NewBlake2b(), maxBytes: 4096},
				total: uint64(limits[0] + limits[1]), ordinary: uint64(limits[0]), protected: uint64(limits[1]),
			}
			for ordinary := 0; ordinary <= limits[0]; ordinary++ {
				for protected := 0; protected <= limits[1]; protected++ {
					// Enumerate only legal abstract snapshots, not admission attempts.
					oracle := make(map[string]bool)
					var entries []governedActionMember
					for i := 0; i < ordinary+protected; i++ {
						id := make([]byte, 32)
						id[0] = byte(i + 1)
						category := i < protected
						oracle[string(id)] = category
						entries = append(entries, governedActionMember{id: id, protected: category})
					}
					encoded, err := g.aggregate(entries)
					require.NoError(t, err)
					qualSP228CheckOccupancy(t, g, encoded, oracle)
					// Independently select each single ordinary/protected deletion,
					// then reconstruct the pre-existing snapshot from canonical bytes.
					keys := make([]string, 0, len(oracle))
					for key := range oracle {
						keys = append(keys, key)
					}
					sort.Strings(keys)
					for i, key := range keys {
						category := oracle[key]
						delete(oracle, key)
						remaining := append([]governedActionMember(nil), entries[:i]...)
						remaining = append(remaining, entries[i+1:]...)
						updated, err := g.aggregate(remaining)
						require.NoError(t, err)
						qualSP228CheckOccupancy(t, g, updated, oracle)
						oracle[key] = category
						qualSP228CheckOccupancy(t, g, encoded, oracle)
					}
				}
			}
		})
	}
}

func TestQualSP228BenignExpiryBothCategories(t *testing.T) {
	for _, firstProtected := range []bool{false, true} {
		t.Run(fmt.Sprint(firstProtected), func(t *testing.T) {
			f := qualGovernedActionNew(t)
			f.initialize(t)
			f.h.protected = firstProtected
			first := f.propose(t)
			firstEnvelope := append([]byte(nil), f.h.envelope...)
			f.p.nonce++
			f.h.protected = !firstProtected
			second := f.propose(t)
			secondEnvelope := append([]byte(nil), f.h.envelope...)
			oracle := map[string]bool{string(first): firstProtected, string(second): !firstProtected}
			check := func() {
				qualSP228CheckOccupancy(t, f.g, qualRegistryValue(t, f.s, string(f.activeKey())), oracle)
			}
			reconstruct := func() {
				f.commit(t)
				f.s = qualSP224Reopen(t, f.s)
				f.h.store = f.s
				f.reopen(t, f.s)
				check()
			}
			check()
			reconstruct()
			f.x = qualGovernedContext(t, f.c, core.MetachainShardId, 120)
			for _, entry := range []struct{ id, envelope []byte }{{first, firstEnvelope}, {second, secondEnvelope}} {
				f.h.envelope = entry.envelope
				require.NoError(t, f.g.cleanup(f.x, entry.id, "EXPIRED", []byte("synthetic-no-irreversible-proof")))
				delete(oracle, string(entry.id))
				check()
				reconstruct()
				record, _, _, err := f.g.load(entry.id)
				require.NoError(t, err)
				require.Equal(t, "EXPIRED", record.status)
			}
			require.Empty(t, oracle)
			require.Zero(t, f.h.effects)
		})
	}
}
