package core

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/stretchr/testify/require"
)

// The pin is a complete opaque multiset commitment, not a newly generated
// route classification. A sorted, length-framed sequence binds every
// occurrence, including duplicates, without expanding the identity roster.
type qualSP268OccurrencePin struct {
	distinct, total int
	digest          string
}

// Exact opaque aggregate census of the existing generated identity roster at
// 58fb65388245ca41630d6c5620c0394ca9ef36fb, with only test-side aggregation
// switched from a set to an occurrence-preserving sequence. A pin change
// requires independent inventory review; do not learn pins during the check.
var qualSP268InventoryOccurrencePins = map[string]qualSP268OccurrencePin{
	"system_sc_dispatch":    {37, 37, "7beaf4babe57ddfe91ad5ae669bb66354dbb72e70b934332b1df859f5c9f8d5b"},
	"builtin_factory":       {42, 42, "1e928894a5d559d10f0db91a4a473f8584672ede7b5025fc4b4b57b37e35aa64"},
	"system_contracts":      {6, 6, "129fcedb7524adcf2c14888477e7c7cb34d18d5701863b4927a5785b5842dc87"},
	"system_sc_effects":     {39, 41, "f8faf3db7b4e0ee0fa765ce7bbfd64ea528bc0dff83277c5b8bce0a5e729a301"},
	"vm_entry_sites":        {24, 24, "d58d3e8ac825bcd30d2f8d50de163113530991ad3ea811ac36f3a133996cf397"},
	"wasm_vm_builtin_sites": {3, 3, "0268b142fa7db500824ca933248e39dd49948810c57868533a3294450395f528"},
	"tx_type_routes":        {22, 22, "42f20a308ec514a377b76de823fa5875e46228f1f9dc77cc48d5673752e6b911"},
	"api_routes":            {91, 91, "9b7a7dc845c12aced95222d483f8111854f9ce27807e360af5ea752821742edb"},
	"drwa_named_builtins":   {7, 7, "6a107b8c159a4611c66e5676d20ff027d907b0588d1a70eadd865d6544413d11"},
	"drwa_meta_endpoints":   {23, 23, "b35acb60c9bf506b3107804cc16ab59faf50352aa6202b2c8e93556b1c4c47a2"},
}

// The separately curated anchors do not have a generator. Their exact
// roster is also pinned, so deleting a row and its anchor from the census
// cannot make the aggregate total silently smaller.
var qualSP268CuratedOccurrencePin = qualSP268OccurrencePin{7, 7, "99a879543272f5dda08f009a1641b2af889d9fd021d80d390f3674f300715405"}

func qualSP268OccurrenceSnapshot(values []string) qualSP268OccurrencePin {
	ordered := append([]string(nil), values...)
	sort.Strings(ordered)
	h := sha256.New()
	distinct := 0
	for i, value := range ordered {
		if i == 0 || value != ordered[i-1] {
			distinct++
		}
		_, _ = h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(value))))
		_, _ = h.Write([]byte(value))
	}
	return qualSP268OccurrencePin{distinct, len(ordered), fmt.Sprintf("%x", h.Sum(nil))}
}

// First retain every exact classification/identity check from the comparator,
// then compare the entire observed multiset against the independent fixed pin.
// Counts learned from the observed values are used only for set correspondence;
// they can never authorize themselves because the immutable digest and totals
// must match. Unclassified/stale/duplicate-classification errors remain intact.
func qualSP268ComparePinnedOccurrences(layer string, generated []string, rows []qualSP268Row, pin qualSP268OccurrencePin) error {
	counts := make(map[string]int)
	for _, key := range generated {
		counts[key]++
	}
	known := make(map[string]int)
	for _, row := range rows {
		if row.Layer == layer && counts[row.Key] > 0 {
			known[row.Key] = counts[row.Key]
		}
	}
	if err := qualSP268CompareOccurrences(layer, generated, rows, known); err != nil {
		return err
	}
	if pin.distinct < 1 || pin.total < pin.distinct || len(pin.digest) != 64 {
		return fmt.Errorf("%s: incomplete occurrence pin", layer)
	}
	if snapshot := qualSP268OccurrenceSnapshot(generated); snapshot != pin {
		return fmt.Errorf("%s: pinned occurrence multiset mismatch", layer)
	}
	return nil
}

// Compare the complete layer manifest rather than letting an unpinned
// generator silently fall back to single-occurrence semantics.
func qualSP268CheckOccurrencePinLayers(layers []string, pins map[string]qualSP268OccurrencePin) error {
	seen := make(map[string]bool)
	for _, layer := range layers {
		if seen[layer] {
			return fmt.Errorf("duplicate occurrence layer")
		}
		seen[layer] = true
		pin, ok := pins[layer]
		if !ok || pin.distinct < 1 || pin.total < pin.distinct || len(pin.digest) != 64 {
			return fmt.Errorf("missing or incomplete occurrence layer pin")
		}
	}
	if len(seen) != len(pins) {
		return fmt.Errorf("occurrence pin without generated layer")
	}
	return nil
}

func TestQualSP268PinLayerManifestNeutralFixture(t *testing.T) {
	pin := qualSP268OccurrenceSnapshot([]string{"fixture"})
	require.NoError(t, qualSP268CheckOccurrencePinLayers([]string{"paper"}, map[string]qualSP268OccurrencePin{"paper": pin}))
	require.ErrorContains(t, qualSP268CheckOccurrencePinLayers([]string{"paper"}, nil), "missing or incomplete")
	require.ErrorContains(t, qualSP268CheckOccurrencePinLayers([]string{"paper"}, map[string]qualSP268OccurrencePin{"paper": {}}), "missing or incomplete")
	require.ErrorContains(t, qualSP268CheckOccurrencePinLayers([]string{"paper", "paper"}, map[string]qualSP268OccurrencePin{"paper": pin}), "duplicate occurrence layer")
	require.ErrorContains(t, qualSP268CheckOccurrencePinLayers([]string{"paper"}, map[string]qualSP268OccurrencePin{"paper": pin, "unused": pin}), "without generated layer")
}

func TestQualSP268PinnedOccurrenceNeutralFixture(t *testing.T) {
	const first = "fixture.go:decorate:paint"
	const second = "fixture.go:decorate:fold"
	rows := []qualSP268Row{{Layer: "fixture", Key: first}, {Layer: "fixture", Key: second}}
	const source = "package fixture; func decorate(){paint();paint()}"
	// Fixed complete two-key history, including multiplicity, independent of
	// the observed source fixture.
	pin := qualSP268OccurrenceSnapshot([]string{first, first, second})
	values := append(qualSP268FixtureCalls(t, source), second)
	require.NoError(t, qualSP268ComparePinnedOccurrences("fixture", values, rows, pin))
	require.NoError(t, qualSP268ComparePinnedOccurrences("fixture", []string{second, first, first}, rows, pin))
	require.ErrorContains(t, qualSP268ComparePinnedOccurrences("fixture", []string{first, second}, rows, pin), "multiset mismatch")
	require.ErrorContains(t, qualSP268ComparePinnedOccurrences("fixture", []string{first, first, first, second}, rows, pin), "multiset mismatch")
	// Same total and distinct count but different distribution.
	require.ErrorContains(t, qualSP268ComparePinnedOccurrences("fixture", []string{first, second, second}, rows, pin), "multiset mismatch")
	require.ErrorContains(t, qualSP268ComparePinnedOccurrences("fixture", []string{first, first}, rows, pin), "no longer generated")
	require.ErrorContains(t, qualSP268ComparePinnedOccurrences("fixture", []string{first, first, second, "fixture.go:other:fold"}, rows, pin), "unclassified entry")
	require.ErrorContains(t, qualSP268ComparePinnedOccurrences("fixture", values, append(rows, rows[0]), pin), "duplicate classification")
	require.ErrorContains(t, qualSP268ComparePinnedOccurrences("fixture", values, rows, qualSP268OccurrencePin{}), "incomplete occurrence pin")
}

// Exercise the actual generic collector against non-product source. This
// checks counting within a single function without enumerating or changing
// any real protected operation.
func TestQualSP268OccurrenceCollectorNeutralFixture(t *testing.T) {
	root := t.TempDir()
	const fixture = "package fixture; func decorate(){paint();paint();fold()}"
	require.NoError(t, os.WriteFile(filepath.Join(root, "fixture.go"), []byte(fixture), 0600))
	source := &qualSP268Source{roots: map[string]string{"fixture": root}, overlay: map[string][]byte{}}
	occurrences, err := qualSP268CallSites(source, "fixture", []string{"."}, false, map[string]bool{"paint": true, "fold": true})
	require.NoError(t, err)
	require.Equal(t, []string{"fixture.go:decorate:fold", "fixture.go:decorate:paint", "fixture.go:decorate:paint"}, occurrences)
}
