//go:build drwa_op02_qualification

package processing

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"
)

func TestQualOP02ColdSelectionFromStoppedCopy(t *testing.T) {
	mar := &marshal.GogoProtoMarshalizer{}
	hash := blake2b.NewBlake2b()
	chainID := []byte("OP02-fixture")
	genesis := &block.Header{ShardID: 0, Nonce: 0, Round: 1,
		RootHash: hash.Compute("genesis root"), RandSeed: []byte{1}, ChainID: chainID}
	encode := func(header data.HeaderHandler) ([]byte, []byte) {
		raw, err := mar.Marshal(header)
		require.NoError(t, err)
		return hash.Compute(string(raw)), raw
	}
	genesisHash, genesisRaw := encode(genesis)
	breg := &block.HeaderV3{ShardID: 0, Nonce: 1, Round: 2, ChainID: chainID,
		PrevHash: genesisHash, PrevRandSeed: genesis.RandSeed, RandSeed: []byte{2},
		LastExecutionResult: &block.ExecutionResultInfo{}}
	bregHash, bregRaw := encode(breg)
	s := &block.HeaderV3{ShardID: 0, Nonce: 2, Round: 3, ChainID: chainID,
		PrevHash: bregHash, PrevRandSeed: breg.RandSeed, RandSeed: []byte{3},
		LastExecutionResult: &block.ExecutionResultInfo{}}
	sHash, sRaw := encode(s)
	selection := op02ColdSelection{Shard: 0, ChainID: chainID, S: sHash,
		BReg: bregHash, Genesis: genesisHash, MaxReadBytes: 4096}
	write := func(t *testing.T, mutate func(map[string][]byte)) (*dataRetriever.ChainStorer, func()) {
		t.Helper()
		root := t.TempDir()
		path := filepath.Join(root, "shard-headers", "0")
		require.NoError(t, os.MkdirAll(path, 0700))
		w, err := leveldb.OpenFile(path, nil)
		require.NoError(t, err)
		items := map[string][]byte{string(genesisHash): genesisRaw, string(bregHash): bregRaw, string(sHash): sRaw}
		if mutate != nil {
			mutate(items)
		}
		for key, raw := range items {
			require.NoError(t, w.Put([]byte(key), raw, nil))
		}
		require.NoError(t, w.Close())
		storer, err := openOP02ColdStorer(root, map[uint32]string{0: path})
		require.NoError(t, err)
		service := dataRetriever.NewChainStorer()
		service.AddStorer(dataRetriever.GetHeadersDataUnit(0), storer)
		return service, func() { require.NoError(t, service.CloseAll()) }
	}
	t.Run("selected predecessor and B_reg ancestry", func(t *testing.T) {
		store, close := write(t, nil)
		defer close()
		got, err := op02ColdSelectedHeaders(store, mar, hash, selection)
		require.NoError(t, err)
		require.True(t, got.SeenBReg)
		require.Equal(t, bregHash, got.ParentHash)
		require.Equal(t, uint64(2), got.S.GetNonce())
		require.Equal(t, uint64(1), got.Parent.GetNonce())
		require.Equal(t, genesis.GetRootHash(), got.Genesis.GetRootHash())
	})
	for name, change := range map[string]func(*op02ColdSelection){
		"foreign B_reg":   func(v *op02ColdSelection) { v.BReg = hash.Compute("foreign B_reg") },
		"foreign shard":   func(v *op02ColdSelection) { v.Shard = 1 },
		"foreign chain":   func(v *op02ColdSelection) { v.ChainID = []byte("foreign") },
		"stale S":         func(v *op02ColdSelection) { v.S = v.BReg },
		"foreign genesis": func(v *op02ColdSelection) { v.Genesis = hash.Compute("foreign genesis") },
		"bounded bytes":   func(v *op02ColdSelection) { v.MaxReadBytes = len(sRaw) + len(sHash) },
	} {
		t.Run(name, func(t *testing.T) {
			store, close := write(t, nil)
			defer close()
			candidate := selection
			change(&candidate)
			_, err := op02ColdSelectedHeaders(store, mar, hash, candidate)
			require.ErrorIs(t, err, errOP02ColdCopy)
		})
	}
	t.Run("pruned parent", func(t *testing.T) {
		store, close := write(t, func(m map[string][]byte) { delete(m, string(bregHash)) })
		defer close()
		_, err := op02ColdSelectedHeaders(store, mar, hash, selection)
		require.ErrorIs(t, err, errOP02ColdCopy)
	})
	t.Run("corrupt selected header", func(t *testing.T) {
		store, close := write(t, func(m map[string][]byte) { m[string(sHash)] = bytes.Repeat([]byte{7}, len(sRaw)) })
		defer close()
		_, err := op02ColdSelectedHeaders(store, mar, hash, selection)
		require.ErrorIs(t, err, errOP02ColdCopy)
	})
}
