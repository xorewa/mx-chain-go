package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/stretchr/testify/require"
)

// Construction only: the native owners are node-local and the current
// policy must not infer enrollment from successful installation.
func TestQualF1C4IndependentInstallerIdentity(t *testing.T) {
	first := newF2NativeHolderPolicyFactory(t)
	second := newF2NativeHolderPolicyFactory(t)
	validator := &processMocks.HeaderValidatorMock{}
	firstOwner, err := first.pcf.newDRWAFinalityImport(first.store, validator)
	require.NoError(t, err)
	secondOwner, err := second.pcf.newDRWAFinalityImport(second.store, validator)
	require.NoError(t, err)
	require.NotSame(t, firstOwner, secondOwner)
	firstWriter, secondWriter := first.pcf.DRWAHolderNativeWriter(), second.pcf.DRWAHolderNativeWriter()
	require.NotNil(t, firstWriter)
	require.NotNil(t, secondWriter)
	require.NotSame(t, firstWriter, secondWriter)
	firstClasses, secondClasses := firstWriter.FinalityClasses(), secondWriter.FinalityClasses()
	require.Len(t, firstClasses, 2)
	require.Len(t, secondClasses, 2)
	for key, class := range firstClasses {
		require.Contains(t, secondClasses, key)
		require.NotSame(t, class, secondClasses[key])
		require.Same(t, class, firstWriter.FinalityClasses()[key])
	}
	firstAdmission, secondAdmission := first.pcf.drwaHolderDecisionAdmission, second.pcf.drwaHolderDecisionAdmission
	firstPolicy, secondPolicy := firstAdmission.NativeHolderPolicy(), secondAdmission.NativeHolderPolicy()
	require.NotNil(t, firstPolicy)
	require.NotNil(t, secondPolicy)
	require.NotSame(t, firstPolicy, secondPolicy)
	require.Same(t, firstOwner, first.pcf.drwaFinalityImport)
	require.Same(t, secondOwner, second.pcf.drwaFinalityImport)

	before, err := first.store.RootHash()
	require.NoError(t, err)
	journal := first.store.JournalLen()
	// No D01 source is installed by either construction.
	marked, epoch, eligibility, clearance, err := firstPolicy.CurrentDestinationHolderFactors([]byte(qualSP222Fresh), first.sender, 1)
	require.ErrorIs(t, err, drwa.ErrHolderDecisionAdmission)
	require.False(t, marked)
	require.Zero(t, epoch)
	require.Nil(t, eligibility)
	require.Nil(t, clearance)
	require.Same(t, firstPolicy, firstAdmission.NativeHolderPolicy())
	require.Same(t, firstOwner, first.pcf.drwaFinalityImport)
	after, err := first.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.Equal(t, journal, first.store.JournalLen())
}
