//go:build drwa_d16_qualification

package drwa

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"
)

// This exercises ordinary presentation drafts, not the retained Decision222
// artifact, its authorities, or any installed public schema.
func TestQualM8OrdinaryPreparationEditorialShape(t *testing.T) {
	enum := m8Field{ID: "fixture_label", Type: "closed_enum", MaxBytes: 8, MaxCount: 1,
		Mutation: "PROGRAM_ADMIN_MUTABLE", Enum: []string{"OPEN", "CLOSED"}}
	maximum := uint64(100)
	number := m8Field{ID: "fixture_count", Type: "uint64", MaxBytes: 8, MaxCount: 1,
		Mutation: "IMMUTABLE", MaxUnsigned: &maximum}
	require.True(t, m8FieldShape(enum))
	require.True(t, m8FieldShape(number))

	for _, draft := range []m8Field{
		{Type: "closed_enum"},
		{ID: "fixture_label", Type: "closed_enum", MaxBytes: 8, MaxCount: 1, Mutation: "PROGRAM_ADMIN_MUTABLE"},
		{ID: "fixture_label", Type: "closed_enum", MaxBytes: 2, MaxCount: 1, Mutation: "PROGRAM_ADMIN_MUTABLE", Enum: []string{"OPEN"}},
		{ID: "fixture_label", MaxBytes: 8, MaxCount: 1, Mutation: "PROGRAM_ADMIN_MUTABLE"}, // type not chosen
	} {
		require.False(t, m8FieldShape(draft))
	}
	a := m8Schema{ID: "fixture-a", Version: 1, Construction: "fixture", MaxFields: 1,
		UnlistedProhibited: true, Fields: []m8Field{enum}}
	b := m8Schema{ID: "fixture-b", Version: 1, Construction: "fixture", MaxFields: 1,
		UnlistedProhibited: true, Fields: []m8Field{number}}
	complete := m8Profile{Reference: "FIXTURE-REPORT", Version: 1,
		Scope:   "DETACHED-SYNTHETIC-METADATA-AND-COARSE-DENIAL-ONLY",
		Schemas: []m8Schema{a, b}, ProhibitedCategories: []string{"fixture"}}
	require.NoError(t, m8ProfileShape(complete))
	draft := complete
	draft.Reference = ""
	require.Error(t, m8ProfileShape(draft))
	draft = complete
	draft.Schemas = []m8Schema{a, {}}
	require.Error(t, m8ProfileShape(draft))
	draft = complete
	draft.Schemas = []m8Schema{a, b}
	draft.Schemas[1].Fields = []m8Field{{ID: "fixture_count"}} // field description pending
	require.Error(t, m8ProfileShape(draft))
	require.NoError(t, m8ProfileShape(complete))
}

func TestQualM8OrdinaryPreparationSourceAvailability(t *testing.T) {
	// No proposed artifact has arrived, so an ordinary draft cannot be
	// displayed as the complete retained preparation document.
	got, err := ReadM8SyntheticPreparation(nil, "")
	require.Error(t, err)
	require.Empty(t, got)
	draft := []byte("{}")
	h := sha256.Sum256(draft)
	got, err = ReadM8SyntheticPreparation(draft, hex.EncodeToString(h[:]))
	require.Error(t, err)
	require.Empty(t, got)
}
