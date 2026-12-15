package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/stretchr/testify/require"
)

// TEST-ONLY synthetic activation source. C7 owns the real activated reader;
// a returned body here establishes no admission or network activation.
type x58SyntheticActivatedCEB struct {
	raw []byte
	err error
}

func (s *x58SyntheticActivatedCEB) ReadActivatedCEB(_ []byte, _ uint64) ([]byte, error) {
	return bytes.Clone(s.raw), s.err
}
func (s *x58SyntheticActivatedCEB) IsInterfaceNil() bool { return s == nil }

func x58OuterFieldEnd(t *testing.T, raw []byte) int {
	t.Helper()
	require.Equal(t, byte(0x0a), raw[0])
	n, width := binary.Uvarint(raw[1:])
	require.Positive(t, width)
	return 1 + width + int(n)
}

func TestC2JQ02DerivedHashHostileReadback(t *testing.T) {
	w := x38D1WorldNew(t, nil)
	d1, err := w.codec.produceNativeD1AdminPreimage(w.reader, w.consent, w.body, w.selection)
	require.NoError(t, err)
	// TEST-ONLY D2 parameter. X57 owns the selected producer/profile.
	d2ID := []byte("TEST-ONLY-X57-D2-PROFILE")
	d2Fields := [][]byte{d2ID, []byte("type"), []byte("closure"), []byte("profile"), []byte("origin"),
		[]byte{0}, []byte("supply"), []byte("roles"), []byte("policy")}
	d2, err := w.codec.frameBatch(true, d2Fields...)
	require.NoError(t, err)
	d2Hash := blake2b.NewBlake2b().Compute(string(d2))
	canonical := x38P5CEB(t, w, d1.digest, d2Hash, nil)
	source := &x58SyntheticActivatedCEB{raw: canonical.raw}
	_, err = readDerivedCEBHashes(w.codec, source, w.body.token, w.body.epoch, d1.bytes, d2, d2ID)
	require.NoError(t, err)

	first := x58OuterFieldEnd(t, d2)
	second := first + x58OuterFieldEnd(t, d2[first:])
	cebFirst := x58OuterFieldEnd(t, canonical.raw)
	cebSecond := cebFirst + x58OuterFieldEnd(t, canonical.raw[cebFirst:])
	d1First := x58OuterFieldEnd(t, d1.bytes)
	d1Second := d1First + x58OuterFieldEnd(t, d1.bytes[d1First:])
	require.Less(t, d2[1], byte(0x80))
	require.Less(t, canonical.raw[1], byte(0x80))
	require.Less(t, d1.bytes[1], byte(0x80))
	for name, change := range map[string]func(*x58SyntheticActivatedCEB, *[]byte, *[]byte, *[]byte, *[]byte, *uint64){
		"wrong D1 hash": func(s *x58SyntheticActivatedCEB, _, _, _, _ *[]byte, _ *uint64) {
			s.raw = x38P5CEB(t, w, bytes.Repeat([]byte{0x31}, 32), d2Hash, nil).raw
		},
		"wrong D2 hash": func(s *x58SyntheticActivatedCEB, _, _, _, _ *[]byte, _ *uint64) {
			s.raw = x38P5CEB(t, w, d1.digest, bytes.Repeat([]byte{0x32}, 32), nil).raw
		},
		"swapped D1 D2": func(s *x58SyntheticActivatedCEB, _, _, _, _ *[]byte, _ *uint64) {
			s.raw = x38P5CEB(t, w, d2Hash, d1.digest, nil).raw
		},
		"D1 absent":              func(_ *x58SyntheticActivatedCEB, p, _, _, _ *[]byte, _ *uint64) { *p = nil },
		"D2 absent":              func(_ *x58SyntheticActivatedCEB, _, p, _, _ *[]byte, _ *uint64) { *p = nil },
		"D2 profile absent":      func(_ *x58SyntheticActivatedCEB, _, _, p, _ *[]byte, _ *uint64) { *p = nil },
		"wrong D2 profile":       func(_ *x58SyntheticActivatedCEB, _, _, p, _ *[]byte, _ *uint64) { *p = []byte("other") },
		"missing activated body": func(s *x58SyntheticActivatedCEB, _, _, _, _ *[]byte, _ *uint64) { s.raw = nil },
		"source error":           func(s *x58SyntheticActivatedCEB, _, _, _, _ *[]byte, _ *uint64) { s.err = errors.New("missing") },
		"wrong context":          func(_ *x58SyntheticActivatedCEB, _, _, _, token *[]byte, _ *uint64) { *token = []byte("BAD-abcdef") },
		"stale CEB epoch":        func(_ *x58SyntheticActivatedCEB, _, _, _, _ *[]byte, epoch *uint64) { *epoch++ },
		"stale CEB version": func(s *x58SyntheticActivatedCEB, _, _, _, _ *[]byte, _ *uint64) {
			s.raw = bytes.Replace(bytes.Clone(s.raw), []byte(CEBFormatTag), []byte("DRWA/CEB/experimental2"), 1)
		},
		"CEB unknown field": func(s *x58SyntheticActivatedCEB, _, _, _, _ *[]byte, _ *uint64) {
			s.raw = append(bytes.Clone(s.raw), 0x10, 0x00)
		},
		"CEB duplicate field": func(s *x58SyntheticActivatedCEB, _, _, _, _ *[]byte, _ *uint64) {
			s.raw = append(bytes.Clone(s.raw), canonical.raw[:cebFirst]...)
		},
		"CEB reordered": func(s *x58SyntheticActivatedCEB, _, _, _, _ *[]byte, _ *uint64) {
			s.raw = append(append(bytes.Clone(canonical.raw[cebFirst:cebSecond]), canonical.raw[:cebFirst]...), canonical.raw[cebSecond:]...)
		},
		"CEB nonminimal": func(s *x58SyntheticActivatedCEB, _, _, _, _ *[]byte, _ *uint64) {
			s.raw = append([]byte{canonical.raw[0], canonical.raw[1] | 0x80, 0}, canonical.raw[2:]...)
		},
		"D2 unknown field": func(_ *x58SyntheticActivatedCEB, _, p, _, _ *[]byte, _ *uint64) {
			*p = append(bytes.Clone(*p), 0x10, 0x00)
		},
		"D2 duplicate field": func(_ *x58SyntheticActivatedCEB, _, p, _, _ *[]byte, _ *uint64) {
			*p = append(bytes.Clone(*p), d2[:first]...)
		},
		"D2 reordered": func(_ *x58SyntheticActivatedCEB, _, p, _, _ *[]byte, _ *uint64) {
			*p = append(append(bytes.Clone(d2[first:second]), d2[:first]...), d2[second:]...)
		},
		"D2 nonminimal": func(_ *x58SyntheticActivatedCEB, _, p, _, _ *[]byte, _ *uint64) {
			*p = append([]byte{d2[0], d2[1] | 0x80, 0}, d2[2:]...)
		},
		"D1 unknown field": func(_ *x58SyntheticActivatedCEB, p, _, _, _ *[]byte, _ *uint64) {
			*p = append(bytes.Clone(*p), 0x10, 0x00)
		},
		"D1 duplicate field": func(_ *x58SyntheticActivatedCEB, p, _, _, _ *[]byte, _ *uint64) {
			*p = append(bytes.Clone(*p), d1.bytes[:d1First]...)
		},
		"D1 reordered": func(_ *x58SyntheticActivatedCEB, p, _, _, _ *[]byte, _ *uint64) {
			*p = append(append(bytes.Clone(d1.bytes[d1First:d1Second]), d1.bytes[:d1First]...), d1.bytes[d1Second:]...)
		},
		"D1 nonminimal": func(_ *x58SyntheticActivatedCEB, p, _, _, _ *[]byte, _ *uint64) {
			*p = append([]byte{d1.bytes[0], d1.bytes[1] | 0x80, 0}, d1.bytes[2:]...)
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := &x58SyntheticActivatedCEB{raw: canonical.raw}
			a, b, profile, token, epoch := bytes.Clone(d1.bytes), bytes.Clone(d2), bytes.Clone(d2ID), bytes.Clone(w.body.token), w.body.epoch
			change(s, &a, &b, &profile, &token, &epoch)
			_, e := readDerivedCEBHashes(w.codec, s, token, epoch, a, b, profile)
			require.ErrorIs(t, e, errDerivedCEBHashReadback)
		})
	}
	// Bind each hostile preimage's own hash into a canonical CEB. These
	// refusals therefore prove strict wire validation, not a hash mismatch.
	for name, altered := range map[string][]byte{
		"D2 unknown":    append(bytes.Clone(d2), 0x10, 0),
		"D2 duplicate":  append(bytes.Clone(d2), d2[:first]...),
		"D2 reordered":  append(append(bytes.Clone(d2[first:second]), d2[:first]...), d2[second:]...),
		"D2 nonminimal": append([]byte{d2[0], d2[1] | 0x80, 0}, d2[2:]...),
	} {
		t.Run("matching hostile hash/"+name, func(t *testing.T) {
			hash := blake2b.NewBlake2b().Compute(string(altered))
			s := &x58SyntheticActivatedCEB{raw: x38P5CEB(t, w, d1.digest, hash, nil).raw}
			_, e := readDerivedCEBHashes(w.codec, s, w.body.token, w.body.epoch, d1.bytes, altered, d2ID)
			require.ErrorIs(t, e, errDerivedCEBHashReadback)
		})
	}
	for name, altered := range map[string][]byte{
		"D1 unknown":    append(bytes.Clone(d1.bytes), 0x10, 0),
		"D1 duplicate":  append(bytes.Clone(d1.bytes), d1.bytes[:d1First]...),
		"D1 reordered":  append(append(bytes.Clone(d1.bytes[d1First:d1Second]), d1.bytes[:d1First]...), d1.bytes[d1Second:]...),
		"D1 nonminimal": append([]byte{d1.bytes[0], d1.bytes[1] | 0x80, 0}, d1.bytes[2:]...),
	} {
		t.Run("matching hostile hash/"+name, func(t *testing.T) {
			hash := w.codec.hasher.Compute(string(altered))
			s := &x58SyntheticActivatedCEB{raw: x38P5CEB(t, w, hash, d2Hash, nil).raw}
			_, e := readDerivedCEBHashes(w.codec, s, w.body.token, w.body.epoch, altered, d2, d2ID)
			require.ErrorIs(t, e, errDerivedCEBHashReadback)
		})
	}
	var absent *x58SyntheticActivatedCEB
	_, err = readDerivedCEBHashes(w.codec, absent, w.body.token, w.body.epoch, d1.bytes, d2, d2ID)
	require.ErrorIs(t, err, errDerivedCEBHashReadback)
}
