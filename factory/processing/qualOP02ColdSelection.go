//go:build drwa_op02_qualification

package processing

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
)

// op02ColdSelection is a selection of stored block identities, not a supplied
// predecessor or a supplied profile. The latter must be returned by the
// installed native readers after the chain has been reconstructed from the DB.
type op02ColdSelection struct {
	Shard        uint32
	ChainID      []byte
	S            []byte
	BReg         []byte
	Genesis      []byte
	MaxReadBytes int
}

type op02ColdHeaders struct {
	S          data.HeaderHandler
	Parent     data.HeaderHandler
	Genesis    data.HeaderHandler
	ParentHash []byte
	SeenBReg   bool
}

func op02ColdSelectedHeaders(store dataRetriever.StorageService, mar marshal.Marshalizer,
	hash hashing.Hasher, selection op02ColdSelection) (op02ColdHeaders, error) {
	var none op02ColdHeaders
	if store == nil || mar == nil || hash == nil || selection.MaxReadBytes <= 0 ||
		len(selection.S) != hash.Size() || len(selection.BReg) != hash.Size() ||
		len(selection.Genesis) != hash.Size() || len(selection.ChainID) == 0 ||
		bytes.Equal(selection.S, selection.BReg) {
		return none, errOP02ColdCopy
	}
	remaining := selection.MaxReadBytes
	read := func(digest []byte) (data.HeaderHandler, error) {
		if len(digest) != hash.Size() || remaining <= len(digest) {
			return nil, errOP02ColdCopy
		}
		raw, err := store.Get(dataRetriever.GetHeadersDataUnit(selection.Shard), digest)
		if err != nil || len(raw) == 0 || len(raw) > remaining-len(digest) ||
			!bytes.Equal(hash.Compute(string(raw)), digest) {
			return nil, errOP02ColdCopy
		}
		remaining -= len(digest) + len(raw)
		header, err := process.UnmarshalHeader(selection.Shard, mar, raw)
		if err != nil || header == nil || header.GetShardID() != selection.Shard ||
			!bytes.Equal(header.GetChainID(), selection.ChainID) {
			return nil, errOP02ColdCopy
		}
		return header, nil
	}
	s, err := read(selection.S)
	if err != nil || !s.IsHeaderV3() || len(s.GetPrevHash()) != hash.Size() {
		return none, errOP02ColdCopy
	}
	parentHash := bytes.Clone(s.GetPrevHash())
	parent, err := read(parentHash)
	if err != nil || parent.GetNonce()+1 != s.GetNonce() || parent.GetRound() >= s.GetRound() {
		return none, errOP02ColdCopy
	}
	current, currentHash := parent, parentHash
	seenBReg := false
	for {
		if bytes.Equal(currentHash, selection.BReg) {
			seenBReg = true
		}
		if bytes.Equal(currentHash, selection.Genesis) {
			if !seenBReg || current.GetNonce() != 0 || len(current.GetPrevHash()) != 0 ||
				len(current.GetRootHash()) != hash.Size() {
				return none, errOP02ColdCopy
			}
			return op02ColdHeaders{S: s, Parent: parent, Genesis: current,
				ParentHash: parentHash, SeenBReg: true}, nil
		}
		nextHash := current.GetPrevHash()
		if len(nextHash) != hash.Size() || bytes.Equal(nextHash, currentHash) {
			return none, errOP02ColdCopy
		}
		next, err := read(nextHash)
		if err != nil || next.GetNonce()+1 != current.GetNonce() || next.GetRound() >= current.GetRound() ||
			!bytes.Equal(next.GetRandSeed(), current.GetPrevRandSeed()) {
			return none, errOP02ColdCopy
		}
		current, currentHash = next, nextHash
	}
}
