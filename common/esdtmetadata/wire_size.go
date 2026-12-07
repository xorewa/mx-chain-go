package esdtmetadata

import (
	"encoding/binary"
	"math/bits"
)

// NativeMetadataWireBounds describes explicit caller-supplied upper bounds
// on raw native DTO values, not P1 logical-codec widths or public admission.
// URIBytes is the maximum raw size of each of URIEntries ordered entries.
type NativeMetadataWireBounds struct {
	Nonce                      uint64
	NameBytes, CreatorBytes    uint64
	Royalties                  uint32
	HashBytes, AttributesBytes uint64
	URIEntries, URIBytes       uint64
}

// NativeMetadataWireSize is the size of the native MetaData protobuf message,
// excluding the enclosing ESDigitalToken and its tag/length. Field sizes
// include each native tag and any length prefix. Total is an upper bound
// when the supplied individual maxima cannot all occur together.
type NativeMetadataWireSize struct {
	Nonce, Name, Creator, Royalties, Hash, Attributes, URIs, Total uint64
}

// MeasureNativeMetadataWireBounds reproduces the pinned generated MetaData.Size
// representation without materializing values or allocating a URI list.
// A false result means the size cannot be expressed in uint64; no partial
// total is returned. This is arithmetic evidence, not a schema limit.
func MeasureNativeMetadataWireBounds(b NativeMetadataWireBounds) (NativeMetadataWireSize, bool) {
	var out NativeMetadataWireSize
	out.Nonce, out.Royalties = nativeScalarSize(b.Nonce), nativeScalarSize(uint64(b.Royalties))
	for _, field := range []struct {
		size uint64
		dst  *uint64
	}{
		{b.NameBytes, &out.Name}, {b.CreatorBytes, &out.Creator},
		{b.HashBytes, &out.Hash}, {b.AttributesBytes, &out.Attributes},
	} {
		if field.size == 0 {
			continue // native singular bytes omit zero length
		}
		n, carry := bits.Add64(field.size, nativeScalarSize(field.size), 0)
		if carry != 0 {
			return NativeMetadataWireSize{}, false
		}
		*field.dst = n
	}
	if b.URIEntries != 0 {
		// Each repeated bytes element, including nil/empty, occupies a tag
		// and a length prefix; occurrence count is not inferred from bytes.
		n, carry := bits.Add64(b.URIBytes, 1+nativeVarintSize(b.URIBytes), 0)
		hi, lo := bits.Mul64(n, b.URIEntries)
		if carry != 0 || hi != 0 {
			return NativeMetadataWireSize{}, false
		}
		out.URIs = lo
	}
	for _, n := range []uint64{out.Nonce, out.Name, out.Creator, out.Royalties, out.Hash, out.Attributes, out.URIs} {
		total, carry := bits.Add64(out.Total, n, 0)
		if carry != 0 {
			return NativeMetadataWireSize{}, false
		}
		out.Total = total
	}
	return out, true
}

func nativeScalarSize(v uint64) uint64 {
	if v == 0 {
		return 0
	}
	return 1 + nativeVarintSize(v)
}

func nativeVarintSize(v uint64) uint64 {
	var dst [binary.MaxVarintLen64]byte
	return uint64(binary.PutUvarint(dst[:], v))
}
