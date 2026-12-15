package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core"
)

// CanonicalDirectFTPaidIndex is an independently authenticated complete list
// as of one executed source block. Present=false requires a native absence
// proof and means a count of zero, never unavailable remote data.
type CanonicalDirectFTPaidIndex struct {
	originals [][]byte
	origin    []byte
	proof     []byte
	asOf      SourceReceiptCoordinates
	present   bool
}

// Proof is the digest of the independently authenticated index item, not a
// digest derived from a terminal-result list. Nil means proven absence.
func (i *CanonicalDirectFTPaidIndex) Proof() []byte {
	if i == nil {
		return nil
	}
	return bytes.Clone(i.proof)
}

func (i *CanonicalDirectFTPaidIndex) Snapshot() ([][]byte, []byte, SourceReceiptCoordinates, bool) {
	if i == nil {
		return nil, nil, SourceReceiptCoordinates{}, false
	}
	originals := make([][]byte, len(i.originals))
	for n, hash := range i.originals {
		originals[n] = bytes.Clone(hash)
	}
	return originals, bytes.Clone(i.origin), i.asOf, i.present
}

// ReadCanonicalDirectFTPaidIndex uses the same native source-shard S/H/M/B
// witness as SourceReceipt. The selected physical bound is explicit; a local
// index read or an unauthenticated empty list cannot stand in for this proof.
func (h *ConvergenceHost) ReadCanonicalDirectFTPaidIndex(shard uint32, token, cebHash []byte, epoch uint64,
	evidence []byte, maxBytes int) (*CanonicalDirectFTPaidIndex, error) {
	if h == nil || h.args.Records == nil || shard == core.MetachainShardId || maxBytes <= 0 ||
		maxBytes > h.args.Records.maxBytes {
		return nil, errDirectHolderRoute
	}
	codec := h.args.Records
	key, err := directFTPaidIndexKey(codec, token, cebHash, epoch)
	if err != nil {
		return nil, err
	}
	w, err := h.witness(evidence)
	if err != nil {
		return nil, err
	}
	committed, consumer, _, err := h.args.Block.ExecutingBlock()
	if err != nil {
		return nil, err
	}
	w.Consumer = consumer
	origin := codec.hasher.Compute(string(w.Account.ExecutedHeader))
	if h.cache != nil {
		h.cache.nodes = make(map[string][]byte)
	}
	projection, err := h.args.Reader.readContext(committed, core.MetachainShardId, shard,
		origin, w, h.args.EvidenceBytes)
	if err != nil {
		return nil, err
	}
	reader := h.args.Reader.accounts
	source := reader.fromAuthenticated(shard, projection.carryingHeader, projection.executedHeader, origin)
	raw, err := reader.readFrom(source, core.SystemAccountAddress, key, w.Account, h.args.EvidenceBytes)
	if err != nil {
		if reader.readAbsentFrom(source, core.SystemAccountAddress, key, w.Account, h.args.EvidenceBytes) != nil {
			return nil, err
		}
		return &CanonicalDirectFTPaidIndex{origin: bytes.Clone(origin),
			asOf: receiptCoordinatesOf(projection.executedHeader)}, nil
	}
	originals, err := decodeDirectFTPaidIndex(codec, raw, token, cebHash, epoch, maxBytes)
	if err != nil {
		return nil, err
	}
	return &CanonicalDirectFTPaidIndex{originals: originals, origin: bytes.Clone(origin),
		proof: codec.hasher.Compute(string(raw)),
		asOf:  receiptCoordinatesOf(projection.executedHeader), present: true}, nil
}
