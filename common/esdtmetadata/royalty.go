package esdtmetadata

import (
	"encoding/binary"
	"strconv"

	"github.com/multiversx/mx-chain-core-go/core"
)

// RoyaltyDomain describes the existing ordinary native unsigned royalty
// integer domain and its generated metadata field/display representation.
// It does not select a DRWA economic policy, mutation class, or schema.
type RoyaltyDomain struct {
	Minimum, Maximum           uint64
	MaximumProtobufValueBytes  int
	MaximumProtobufFieldBytes  int
	MaximumDisplayDecimalBytes int
	ZeroOmittedInProtobuf      bool
	ZeroDisplay                string
}

// NativeRoyaltyDomain uses the core maximum already used by the ordinary
// create, recreate, metadata update and royalty producers. The wire width
// describes the ordinary varint field (including its native one-byte tag), not
// an independent transaction-argument size or a permitted public schema.
func NativeRoyaltyDomain() RoyaltyDomain {
	maximum := uint64(core.MaxRoyalty)
	var value [binary.MaxVarintLen64]byte
	width := binary.PutUvarint(value[:], maximum)
	return RoyaltyDomain{
		Minimum: 0, Maximum: maximum,
		MaximumProtobufValueBytes: width, MaximumProtobufFieldBytes: width + 1,
		MaximumDisplayDecimalBytes: len(strconv.FormatUint(maximum, 10)),
		ZeroOmittedInProtobuf:      true, ZeroDisplay: "0",
	}
}
