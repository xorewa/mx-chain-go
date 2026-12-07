//go:build drwa_d16_qualification

package main

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Exercise the ordinary document-decoding contract independently of any
// qualification receipt, state, manifest, or authority.
func TestQualM8OrdinaryEditorialJSON(t *testing.T) {
	type displayNote struct {
		Label string `json:"label"`
	}
	var note displayNote
	require.NoError(t, decodeOne(strings.NewReader(`{"label":"Example catalogue"}`), &note))
	require.Equal(t, displayNote{Label: "Example catalogue"}, note)

	for _, tc := range []struct {
		name string
		text string
	}{
		{"draft label not finished", `{"label":`},
		{"mistyped column", `{"title":"Example catalogue"}`},
		{"two separate notes", `{"label":"One"} {"label":"Two"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var draft displayNote
			require.Error(t, decodeOne(strings.NewReader(tc.text), &draft))
		})
	}
}
