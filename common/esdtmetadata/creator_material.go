package esdtmetadata

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
)

// CreatorWireMaterial contains only conversion and representation measurements
// of supplied native metadata bytes. It never contains a creator identity.
type CreatorWireMaterial struct {
	ConfiguredWidth, NativeValueBytes, NativeFieldBytes, DisplayBytes uint64
	MatchesConfiguredWidth, Encoded, RoundTrip                        bool
}

// MeasureNativeCreator uses an explicitly supplied ordinary converter; it does
// not default a converter, infer an effective configuration, or admit a value.
// Encoding success and exact round-trip are separate native observations.
func MeasureNativeCreator(converter core.PubkeyConverter, raw []byte) (CreatorWireMaterial, bool) {
	if converter == nil || converter.IsInterfaceNil() || converter.Len() <= 0 {
		return CreatorWireMaterial{}, false
	}
	out := CreatorWireMaterial{
		ConfiguredWidth:        uint64(converter.Len()),
		NativeValueBytes:       uint64(len(raw)),
		NativeFieldBytes:       uint64((&esdt.MetaData{Creator: raw}).Size()),
		MatchesConfiguredWidth: len(raw) == converter.Len(),
	}
	display, err := converter.Encode(raw)
	if err != nil {
		return out, true
	}
	out.Encoded = true
	out.DisplayBytes = uint64(len(display))
	decoded, err := converter.Decode(display)
	out.RoundTrip = err == nil && bytes.Equal(raw, decoded)
	return out, true
}
