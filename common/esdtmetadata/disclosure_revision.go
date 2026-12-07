package esdtmetadata

import (
	"encoding/binary"

	"github.com/multiversx/mx-chain-core-go/data/batch"
)

// EncodeDisclosureRevision constructs the candidate ordinary native Attributes
// bytes for one explicitly supplied public disclosure revision. The fixed
// uint64 value is encoded in the existing native Batch representation. This
// selects a development codec, not a permitted release revision range.
func EncodeDisclosureRevision(revision uint64) ([]byte, error) {
	return batch.New(binary.BigEndian.AppendUint64(nil, revision)).Marshal()
}
