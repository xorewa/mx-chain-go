// Package esdtmetadata owns the ordinary display projection of an already
// returned native token metadata DTO. It does not interpret public-data policy.
package esdtmetadata

import (
	"math/big"

	"github.com/multiversx/mx-chain-core-go/data/esdt"
)

// Display is the metadata portion of the existing NFT address response.
// Creator has already been converted by the node's ordinary display reader.
// The byte slices preserve the existing address response's read-only view.
type Display struct {
	Name       string
	Nonce      uint64
	Creator    string
	Royalties  string
	Hash       []byte
	Attributes []byte
	URIs       [][]byte
}

// ReadDisplay projects the native DTO without modifying it, applying exactly
// the conversions used by the address response. Absence is distinct from a
// present DTO containing empty fields and zero royalties.
func ReadDisplay(metadata *esdt.MetaData) (Display, bool) {
	if metadata == nil {
		return Display{}, false
	}
	return Display{
		Name: string(metadata.Name), Nonce: metadata.Nonce,
		Creator: string(metadata.Creator), Royalties: big.NewInt(int64(metadata.Royalties)).String(),
		Hash: metadata.Hash, Attributes: metadata.Attributes, URIs: metadata.URIs,
	}, true
}

// Field identifies the actual native Go metadata member. These are source
// field names, not release catalogue IDs.
type Field string

const (
	Name       Field = "Name"
	Creator    Field = "Creator"
	Royalties  Field = "Royalties"
	Hash       Field = "Hash"
	Attributes Field = "Attributes"
	URIs       Field = "URIs"
)

// NativeWire identifies the existing generated protobuf field representation.
// This is the ordinary DTO framing, not a selected P1 logical value codec.
type NativeWire struct {
	Number   uint32
	Encoding string
	Repeated bool
}

// DisplayWire identifies the existing address response JSON field. Encoding
// describes the ordinary Go JSON representation, not an admitted value rule.
// NullableElements records the existing treatment of nil repeated byte slices.
type DisplayWire struct {
	Name, Encoding   string
	OmitEmpty        bool
	NullableElements bool
}

// Representation describes the actual ordinary DTO and display field types.
// In particular, opaque bytes do not establish a commitment or reference rule;
// ordered byte slices do not establish a URI syntax or permitted cardinality.
type Representation struct {
	Field       Field
	NativeType  string
	DisplayType string
	Conversion  string
	Protobuf    NativeWire
	JSON        DisplayWire
}

// Representations returns the six existing native metadata display members,
// in stable source-field order. It does not describe an authorized schema.
func Representations() [6]Representation {
	return [6]Representation{
		{Name, "[]byte", "string", "byte-to-string", NativeWire{2, "bytes", false}, DisplayWire{"name", "string", true, false}},
		{Creator, "[]byte", "string", "node-address-display-then-byte-to-string", NativeWire{3, "bytes", false}, DisplayWire{"creator", "string", true, false}},
		{Royalties, "uint32", "string", "unsigned-decimal-display", NativeWire{4, "varint", false}, DisplayWire{"royalties", "string", true, false}},
		{Hash, "[]byte", "[]byte", "unchanged-bytes", NativeWire{5, "bytes", false}, DisplayWire{"hash", "base64-string", true, false}},
		{Attributes, "[]byte", "[]byte", "unchanged-bytes", NativeWire{7, "bytes", false}, DisplayWire{"attributes", "base64-string", true, false}},
		{URIs, "[][]byte", "[][]byte", "unchanged-ordered-byte-slices", NativeWire{6, "bytes", true}, DisplayWire{"uris", "base64-string-array", true, true}},
	}
}
