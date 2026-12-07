package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRepairReferenceOrdinaryInventoryObservation(t *testing.T) {
	a := LocalDependencyReference{Kind: []byte("kind"), ID: []byte("A"), Version: []byte("1"), Hash: []byte("a")}
	b := LocalDependencyReference{Kind: []byte("kind"), ID: []byte("B"), Version: []byte("1"), Hash: []byte("b")}
	c := LocalDependencyReference{Kind: []byte("kind"), ID: []byte("B"), Version: []byte("2"), Hash: []byte("b")}
	original := []LocalDependencyReference{a, a, b}
	// These are detached data labels, not a persisted reference list or a
	// claim that any interpretation has been authenticated or retained.
	require.Equal(t, repairReferenceObservation{3, 4, 3}, observeRepairReferenceOccurrences(original, []LocalDependencyReference{b, a, a, c}))
	require.Equal(t, repairReferenceObservation{3, 2, 2}, observeRepairReferenceOccurrences(original, []LocalDependencyReference{a, b}))
	require.Equal(t, repairReferenceObservation{3, 3, 2}, observeRepairReferenceOccurrences(original, []LocalDependencyReference{a, a, c}))
	require.Equal(t, repairReferenceObservation{}, observeRepairReferenceOccurrences(nil, nil))
	require.Equal(t, []LocalDependencyReference{a, a, b}, original)
}
