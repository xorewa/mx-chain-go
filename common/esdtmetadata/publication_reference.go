package esdtmetadata

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/data/esdt"
)

// PublicationReferenceID is an explicit logical document/reference version.
// Its values are supplied by the caller; no release domain is defaulted.
type PublicationReferenceID struct {
	ID      string
	Version uint64
}

// PublicationReferenceEntry maps a supplied identity to exact already-public
// native reference bytes. Their publication origin and semantic validity
// belong to the actual selected reference profile.
type PublicationReferenceEntry struct {
	Reference PublicationReferenceID
	NativeURI []byte
}

// PublicationReferenceVocabulary owns the candidate exact native mapping.
// It does not parse, resolve or admit URI values.
type PublicationReferenceVocabulary struct {
	values  map[PublicationReferenceID][]byte
	maximum uint64
}

func CompilePublicationReferenceVocabulary(entries []PublicationReferenceEntry) (PublicationReferenceVocabulary, bool) {
	if len(entries) == 0 {
		return PublicationReferenceVocabulary{}, false
	}
	out := PublicationReferenceVocabulary{values: make(map[PublicationReferenceID][]byte, len(entries))}
	for _, entry := range entries {
		if entry.Reference.ID == "" || len(entry.NativeURI) == 0 {
			return PublicationReferenceVocabulary{}, false
		}
		if _, found := out.values[entry.Reference]; found {
			return PublicationReferenceVocabulary{}, false
		}
		out.values[entry.Reference] = bytes.Clone(entry.NativeURI)
		out.maximum = max(out.maximum, uint64(len(entry.NativeURI)))
	}
	return out, true
}

// PublicationReferenceMaterial is an exact ordered native URI representation
// and its generated protobuf field contribution, not an admission result.
type PublicationReferenceMaterial struct {
	URIs                     [][]byte
	MaximumValueBytes        uint64
	SelectedNativeFieldBytes uint64
}

// EncodeOrdered retains the explicitly selected order, including repeat
// occurrences; no occurrence policy or release cardinality is inferred.
// Missing source identities return no partial material.
func (v PublicationReferenceVocabulary) EncodeOrdered(selected []PublicationReferenceID) (PublicationReferenceMaterial, bool) {
	if len(v.values) == 0 {
		return PublicationReferenceMaterial{}, false
	}
	out := PublicationReferenceMaterial{MaximumValueBytes: v.maximum}
	for _, ref := range selected {
		value, found := v.values[ref]
		if !found {
			return PublicationReferenceMaterial{}, false
		}
		out.URIs = append(out.URIs, bytes.Clone(value))
	}
	out.SelectedNativeFieldBytes = uint64((&esdt.MetaData{URIs: out.URIs}).Size())
	return out, true
}
