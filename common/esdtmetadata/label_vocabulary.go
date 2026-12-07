package esdtmetadata

import (
	"bytes"
	"cmp"
	"slices"
)

// NativeLabelEntry is an explicitly supplied logical enum identity and its
// exact native label bytes. No programme labels are defaulted.
type NativeLabelEntry struct {
	ID    string
	Value []byte
}

// NativeLabelVocabulary is a detached candidate codec for a closed public
// label set. It describes a bijective ordinary representation, not admission,
// native token-name validity or a selected production vocabulary.
type NativeLabelVocabulary struct {
	entries []NativeLabelEntry
	maximum uint64
}

// CompileNativeLabelVocabulary owns the supplied exact map in logical ID
// order. Empty identities/values and ambiguous mappings do not form a codec.
func CompileNativeLabelVocabulary(entries []NativeLabelEntry) (NativeLabelVocabulary, bool) {
	if len(entries) == 0 {
		return NativeLabelVocabulary{}, false
	}
	out := NativeLabelVocabulary{entries: slices.Clone(entries)}
	slices.SortFunc(out.entries, func(a, b NativeLabelEntry) int { return cmp.Compare(a.ID, b.ID) })
	seenValues := make(map[string]struct{}, len(entries))
	for i, entry := range out.entries {
		value := string(entry.Value)
		_, seen := seenValues[value]
		if entry.ID == "" || value == "" || seen || (i > 0 && out.entries[i-1].ID == entry.ID) {
			return NativeLabelVocabulary{}, false
		}
		seenValues[value] = struct{}{}
		out.entries[i].Value = bytes.Clone(entry.Value)
		out.maximum = max(out.maximum, uint64(len(entry.Value)))
	}
	return out, true
}

// IDs returns the exact logical identifiers in canonical order.
func (v NativeLabelVocabulary) IDs() []string {
	ids := make([]string, len(v.entries))
	for i, entry := range v.entries {
		ids[i] = entry.ID
	}
	return ids
}

// Encode returns owned exact bytes for the supplied logical identifier.
func (v NativeLabelVocabulary) Encode(id string) ([]byte, bool) {
	i, found := slices.BinarySearchFunc(v.entries, id, func(e NativeLabelEntry, id string) int { return cmp.Compare(e.ID, id) })
	if !found {
		return nil, false
	}
	return bytes.Clone(v.entries[i].Value), true
}

// Decode returns the logical identifier of the exact native byte sequence.
// No display normalization is performed.
func (v NativeLabelVocabulary) Decode(value []byte) (string, bool) {
	for _, entry := range v.entries {
		if bytes.Equal(entry.Value, value) {
			return entry.ID, true
		}
	}
	return "", false
}

func (v NativeLabelVocabulary) MaximumValueBytes() uint64 {
	return v.maximum
}

// Includes reports complete directed ordinary label-value inclusion: every
// source logical identity retains its exact native byte representation in
// the target. Additional target labels are permitted. An uncompiled empty
// source does not establish inclusion. This is only a finite codec comparison,
// not compatibility of whole public schemas.
func (v NativeLabelVocabulary) Includes(source NativeLabelVocabulary) bool {
	if len(source.entries) == 0 {
		return false
	}
	for _, entry := range source.entries {
		i, found := slices.BinarySearchFunc(v.entries, entry.ID, func(e NativeLabelEntry, id string) int { return cmp.Compare(e.ID, id) })
		if !found || !bytes.Equal(v.entries[i].Value, entry.Value) {
			return false
		}
	}
	return true
}
