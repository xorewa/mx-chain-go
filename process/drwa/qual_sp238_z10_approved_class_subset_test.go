package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/config"
)

func TestQualSP238Z10ApprovedExperimentalClassSubsetReadback(t *testing.T) {
	// Entry 55's settled experimental token-subject rows 1–4, in canonical
	// name order. This subset is not a selected production registry: the
	// remaining class names, authority bindings and lifetimes are separate.
	classes := []config.DRWAActionClass{
		{Name: "ADMINISTRATIVE_TRANSFER", SubjectKind: 1, TokenAffecting: true},
		{Name: "CEB_REQUALIFICATION", SubjectKind: 1, TokenAffecting: true},
		{Name: "RETIRE_PROGRAM", SubjectKind: 1, TokenAffecting: true},
		{Name: "SAFETY_PROFILE_MIGRATION", SubjectKind: 1, TokenAffecting: true},
	}
	wantSubjects := map[string]governedClassSubject{
		"ADMINISTRATIVE_TRANSFER":  {kind: governedSubjectToken, tokenAffecting: true},
		"CEB_REQUALIFICATION":      {kind: governedSubjectToken, tokenAffecting: true},
		"RETIRE_PROGRAM":           {kind: governedSubjectToken, tokenAffecting: true},
		"SAFETY_PROFILE_MIGRATION": {kind: governedSubjectToken, tokenAffecting: true},
	}

	db, err := sp238ClassGenesis(t, classes)
	require.NoError(t, err)
	m, h := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	check := func() {
		got, readErr := CommittedActionClasses(db, m, h, 4096)
		require.NoError(t, readErr)
		require.Equal(t, classes, got)
		require.Equal(t, wantSubjects, actionClassSubjects(got))
	}
	check()
	root, err := db.Commit()
	require.NoError(t, err)
	require.NoError(t, db.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
	check()
}
